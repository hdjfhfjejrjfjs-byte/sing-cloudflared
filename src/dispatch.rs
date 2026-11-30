use crate::access::AccessValidatorCache;
use crate::config::{
    ConfigManager, OriginRequestConfig, ResolvedService, ResolvedServiceKind, parse_socksaddr_str,
    strip_port,
};
use crate::datagram::FlowLimiter;
use crate::error::{CloudflaredError, Result};
use crate::protocol::{
    ConnectRequest, ConnectResponseWriter, ConnectionType, H2_HEADER_UPGRADE,
    METADATA_HTTP_HEADER_PREFIX, METADATA_HTTP_HOST, METADATA_HTTP_METHOD, METADATA_HTTP_STATUS,
    Metadata, flow_connect_rate_limited_metadata,
};
use crate::transport::{BoxReadWrite, RawServerWsAdapter, cloudflare_root_cert_store};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures::Stream;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha1::{Digest, Sha1};
use sing::{CancelToken, Dialer, SocksHost, Socksaddr};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;
use url::Url;

const WS_ACCEPT_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const SOCKS_REPLY_SUCCESS: u8 = 0;
const SOCKS_REPLY_RULE_FAILURE: u8 = 2;
const SOCKS_REPLY_NETWORK_UNREACHABLE: u8 = 3;
const SOCKS_REPLY_HOST_UNREACHABLE: u8 = 4;
const SOCKS_REPLY_CONNECTION_REFUSED: u8 = 5;
const SOCKS_REPLY_COMMAND_NOT_SUPPORTED: u8 = 7;

pub struct RequestDispatcher {
    pub config_manager: Arc<ConfigManager>,
    pub flow_limiter: Arc<FlowLimiter>,
    pub access_cache: Arc<AccessValidatorCache>,
    pub connection_dialer: Option<Arc<dyn Dialer>>,
}

impl RequestDispatcher {
    pub async fn dispatch_request(
        &self,
        cancel: CancelToken,
        stream: BoxReadWrite,
        mut resp_writer: Box<dyn ConnectResponseWriter>,
        mut request: ConnectRequest,
    ) {
        match request.conn_type {
            ConnectionType::Tcp => {
                let destination = Socksaddr::parse(&request.dest);
                self.handle_tcp_stream(cancel, stream, &mut *resp_writer, destination)
                    .await;
            }
            ConnectionType::Http | ConnectionType::Websocket => {
                let (service, origin_url) = match self.resolve_http_service(&request.dest) {
                    Ok(pair) => pair,
                    Err(e) => {
                        let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                        return;
                    }
                };
                request.dest = origin_url;
                self.handle_http_service(cancel, stream, &mut *resp_writer, request, service)
                    .await;
            }
            other => {
                let msg = format!("unknown connection type: {}", other.as_str());
                let _ = resp_writer.write_response(Some(&msg), &[]).await;
            }
        }
    }

    fn resolve_http_service(&self, request_url: &str) -> Result<(ResolvedService, String)> {
        let parsed = Url::parse(request_url)?;
        let hostname = parsed.host_str().unwrap_or("");
        let service = self
            .config_manager
            .resolve(hostname, parsed.path())
            .ok_or_else(|| {
                CloudflaredError::Config("no ingress rule matched request host/path".to_string())
            })?;
        let origin_url = service.build_request_url(request_url)?;
        Ok((service, origin_url))
    }

    async fn handle_tcp_stream(
        &self,
        cancel: CancelToken,
        mut stream: BoxReadWrite,
        resp_writer: &mut dyn ConnectResponseWriter,
        destination: Socksaddr,
    ) {
        let snapshot = self.config_manager.snapshot();
        let limit = snapshot.warp_routing.max_active_flows;
        if !self.flow_limiter.acquire(limit) {
            let meta = flow_connect_rate_limited_metadata();
            let _ = resp_writer
                .write_response(Some("too many active flows"), &meta)
                .await;
            return;
        }
        let _flow_guard = FlowReleaseGuard {
            limiter: Arc::clone(&self.flow_limiter),
            limit,
        };

        let Some(dialer) = &self.connection_dialer else {
            let _ = resp_writer
                .write_response(Some("connection dialer not configured"), &[])
                .await;
            return;
        };

        let connect_timeout = snapshot.warp_routing.connect_timeout;
        let dial_res = if connect_timeout.is_zero() {
            dialer.dial_stream(&cancel.child(), &destination).await
        } else {
            match tokio::time::timeout(
                connect_timeout,
                dialer.dial_stream(&cancel.child(), &destination),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "dial tcp origin timed out",
                )),
            }
        };

        let mut target_conn = match dial_res {
            Ok(c) => c,
            Err(e) => {
                let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                return;
            }
        };

        if resp_writer.write_response(None, &[]).await.is_err() {
            return;
        }

        let _ = tokio::select! {
            _ = cancel.cancelled() => Ok((0, 0)),
            r = tokio::io::copy_bidirectional(&mut stream, &mut target_conn) => r,
        };
    }

    async fn handle_http_service(
        &self,
        cancel: CancelToken,
        stream: BoxReadWrite,
        resp_writer: &mut dyn ConnectResponseWriter,
        request: ConnectRequest,
        service: ResolvedService,
    ) {
        let headers = build_headers_from_metadata(&request, &service.origin_request);
        if service.origin_request.access.required {
            let validator = self.access_cache.get(&service.origin_request.access);
            if validator.validate_headers(&headers).await.is_err() {
                let forbidden = encode_response_headers(StatusCode::FORBIDDEN.as_u16(), &HeaderMap::new());
                let _ = resp_writer.write_response(None, &forbidden).await;
                return;
            }
        }

        match service.kind {
            ResolvedServiceKind::Status => {
                let status_meta = encode_response_headers(service.status_code, &HeaderMap::new());
                let _ = resp_writer.write_response(None, &status_meta).await;
            }
            ResolvedServiceKind::Http | ResolvedServiceKind::Unix | ResolvedServiceKind::UnixTls => {
                self.round_trip_http(cancel, stream, resp_writer, request, service)
                    .await;
            }
            ResolvedServiceKind::Stream => {
                if request.conn_type != ConnectionType::Websocket {
                    let _ = resp_writer
                        .write_response(Some("stream service requires websocket request type"), &[])
                        .await;
                    return;
                }
                if !service.stream_has_port {
                    let host = stream_service_hostname(&service);
                    let msg = format!("address {host}: missing port in address");
                    let _ = resp_writer.write_response(Some(&msg), &[]).await;
                    return;
                }
                let Some(dest) = service.destination.clone() else {
                    let _ = resp_writer
                        .write_response(Some("missing stream service destination"), &[])
                        .await;
                    return;
                };
                self.handle_router_backed_ws_stream(
                    cancel,
                    stream,
                    resp_writer,
                    &request,
                    dest,
                    &service.origin_request.proxy_type,
                )
                .await;
            }
            ResolvedServiceKind::Bastion => {
                if request.conn_type != ConnectionType::Websocket {
                    let _ = resp_writer
                        .write_response(Some("bastion service requires websocket request type"), &[])
                        .await;
                    return;
                }
                let dest = match resolve_bastion_destination(&request) {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                        return;
                    }
                };
                self.handle_router_backed_ws_stream(
                    cancel,
                    stream,
                    resp_writer,
                    &request,
                    dest,
                    &service.origin_request.proxy_type,
                )
                .await;
            }
            ResolvedServiceKind::SocksProxy => {
                if request.conn_type != ConnectionType::Websocket {
                    let _ = resp_writer
                        .write_response(
                            Some("socks-proxy service requires websocket request type"),
                            &[],
                        )
                        .await;
                    return;
                }
                self.handle_socks_proxy_stream(cancel, stream, resp_writer, &request, &service)
                    .await;
            }
        }
    }

    async fn round_trip_http(
        &self,
        cancel: CancelToken,
        stream: BoxReadWrite,
        resp_writer: &mut dyn ConnectResponseWriter,
        request: ConnectRequest,
        service: ResolvedService,
    ) {
        let parsed_url = match Url::parse(&request.dest) {
            Ok(u) => u,
            Err(e) => {
                let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                return;
            }
        };

        let is_tls = matches!(parsed_url.scheme(), "https" | "wss")
            || service.kind == ResolvedServiceKind::UnixTls;
        let meta_map = request.metadata_map();
        let req_host = meta_map
            .get(METADATA_HTTP_HOST)
            .cloned()
            .unwrap_or_else(|| parsed_url.host_str().unwrap_or("localhost").to_string());
        let effective_host = if !service.origin_request.http_host_header.is_empty() {
            service.origin_request.http_host_header.clone()
        } else {
            req_host.clone()
        };

        let raw_origin: BoxReadWrite = match service.kind {
            ResolvedServiceKind::Http => {
                let Some(dialer) = &self.connection_dialer else {
                    let _ = resp_writer
                        .write_response(Some("connection dialer not configured"), &[])
                        .await;
                    return;
                };
                let Some(dest) = &service.destination else {
                    let _ = resp_writer
                        .write_response(Some("missing HTTP origin destination"), &[])
                        .await;
                    return;
                };
                let dial_cancel = cancel.child();
                let dial_fut = dialer.dial_stream(&dial_cancel, dest);
                let conn_res = if service.origin_request.connect_timeout.is_zero() {
                    dial_fut.await
                } else {
                    match tokio::time::timeout(service.origin_request.connect_timeout, dial_fut)
                        .await
                    {
                        Ok(r) => r,
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "origin connect timeout",
                        )),
                    }
                };
                match conn_res {
                    Ok(c) => Box::new(c),
                    Err(e) => {
                        let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                        return;
                    }
                }
            }
            ResolvedServiceKind::Unix | ResolvedServiceKind::UnixTls => {
                #[cfg(unix)]
                {
                    match tokio::net::UnixStream::connect(&service.unix_path).await {
                        Ok(u) => Box::new(u),
                        Err(e) => {
                            let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                            return;
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = resp_writer
                        .write_response(Some("unix sockets unsupported on this platform"), &[])
                        .await;
                    return;
                }
            }
            _ => return,
        };

        let origin_io: BoxReadWrite = if is_tls {
            let sni_str = origin_tls_server_name(&service.origin_request, &effective_host, &parsed_url);
            let tls_cfg = match build_origin_tls_config(&service.origin_request) {
                Ok(c) => c,
                Err(e) => {
                    let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                    return;
                }
            };
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = ServerName::try_from(if sni_str.is_empty() {
                "localhost".to_string()
            } else {
                sni_str
            })
            .unwrap_or_else(|_| ServerName::try_from("localhost".to_string()).expect("localhost"));
            let tls_res = if service.origin_request.tls_timeout.is_zero() {
                connector.connect(sni, raw_origin).await
            } else {
                match tokio::time::timeout(
                    service.origin_request.tls_timeout,
                    connector.connect(sni, raw_origin),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "origin TLS handshake timed out",
                    )),
                }
            };
            match tls_res {
                Ok(s) => Box::new(s),
                Err(e) => {
                    let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                    return;
                }
            }
        } else {
            raw_origin
        };

        let (read_half, mut write_half) = tokio::io::split(stream);
        let method_str = meta_map
            .get(METADATA_HTTP_METHOD)
            .map(|s| s.as_str())
            .unwrap_or("GET");
        let Ok(method) = http::Method::from_bytes(method_str.as_bytes()) else {
            let _ = resp_writer
                .write_response(Some("invalid HTTP method"), &[])
                .await;
            return;
        };

        let mut headers = build_headers_from_metadata(&request, &service.origin_request);
        match request.conn_type {
            ConnectionType::Websocket => {
                headers.insert(http::header::CONNECTION, HeaderValue::from_static("Upgrade"));
                headers.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
                headers.insert(
                    HeaderName::from_static("sec-websocket-version"),
                    HeaderValue::from_static("13"),
                );
            }
            _ => {
                headers.insert(
                    http::header::CONNECTION,
                    HeaderValue::from_static("keep-alive"),
                );
            }
        }
        if !headers.contains_key(http::header::USER_AGENT) {
            headers.insert(http::header::USER_AGENT, HeaderValue::from_static(""));
        }
        headers.insert(
            http::header::HOST,
            HeaderValue::from_str(&effective_host)
                .unwrap_or_else(|_| HeaderValue::from_static("localhost")),
        );

        let content_length = headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let is_chunked = headers
            .get(http::header::TRANSFER_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.to_ascii_lowercase().contains("chunked"));

        let path_and_query = match parsed_url.query() {
            Some(q) => format!("{}?{}", parsed_url.path(), q),
            None => {
                let p = parsed_url.path();
                if p.is_empty() {
                    "/".to_string()
                } else {
                    p.to_string()
                }
            }
        };

        let has_body = request.conn_type != ConnectionType::Websocket
            && (is_chunked || content_length.unwrap_or(0) > 0);
        let (body, ws_read_half) = if has_body {
            (
                http_body_util::StreamBody::new(ReaderFrameStream {
                    reader: parking_lot::Mutex::new(Some(read_half)),
                })
                .boxed(),
                None,
            )
        } else {
            (
                http_body_util::Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
                Some(read_half),
            )
        };

        let mut req_builder = http::Request::builder().method(method).uri(path_and_query);
        for (k, v) in &headers {
            req_builder = req_builder.header(k, v);
        }
        let Ok(mut hyper_req) = req_builder.body(body) else {
            let _ = resp_writer
                .write_response(Some("failed to build HTTP request"), &[])
                .await;
            return;
        };

        let response = if service.origin_request.http2_origin
            && request.conn_type != ConnectionType::Websocket
        {
            let Ok((mut sender, conn)) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(origin_io))
                    .await
            else {
                let _ = resp_writer
                    .write_response(Some("origin HTTP/2 handshake failed"), &[])
                    .await;
                return;
            };
            tokio::spawn(async move {
                let _ = conn.await;
            });
            *hyper_req.version_mut() = http::Version::HTTP_2;
            match sender.send_request(hyper_req).await {
                Ok(r) => r,
                Err(e) => {
                    let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                    return;
                }
            }
        } else {
            let Ok((mut sender, conn)) =
                hyper::client::conn::http1::handshake(TokioIo::new(origin_io)).await
            else {
                let _ = resp_writer
                    .write_response(Some("origin HTTP/1.1 handshake failed"), &[])
                    .await;
                return;
            };
            tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });
            match sender.send_request(hyper_req).await {
                Ok(r) => r,
                Err(e) => {
                    let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                    return;
                }
            }
        };

        let status = response.status();
        let resp_meta = encode_response_headers(status.as_u16(), response.headers());
        if resp_writer.write_response(None, &resp_meta).await.is_err() {
            return;
        }

        if request.conn_type == ConnectionType::Websocket
            && status == StatusCode::SWITCHING_PROTOCOLS
        {
            if let Some(rh) = ws_read_half
                && let Ok(upgraded) = hyper::upgrade::on(response).await
            {
                let mut client_stream = rh.unsplit(write_half);
                let mut origin_upgraded = TokioIo::new(upgraded);
                let _ = tokio::select! {
                    _ = cancel.cancelled() => Ok((0, 0)),
                    r = tokio::io::copy_bidirectional(&mut client_stream, &mut origin_upgraded) => r,
                };
            }
            return;
        }

        let mut body = response.into_body();
        while let Some(frame_res) = body.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref()
                        && !data.is_empty()
                        && write_half.write_all(data).await.is_err()
                    {
                        break;
                    }
                    if let Some(trailers) = frame.trailers_ref() {
                        for (name, val) in trailers {
                            if let Ok(val_str) = val.to_str() {
                                resp_writer.add_trailer(name.as_str(), val_str);
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let _ = write_half.shutdown().await;
    }

    async fn handle_router_backed_ws_stream(
        &self,
        cancel: CancelToken,
        stream: BoxReadWrite,
        resp_writer: &mut dyn ConnectResponseWriter,
        request: &ConnectRequest,
        destination: Socksaddr,
        proxy_type: &str,
    ) {
        let Some(dialer) = &self.connection_dialer else {
            let _ = resp_writer
                .write_response(Some("connection dialer not configured"), &[])
                .await;
            return;
        };
        let mut target_conn = match dialer.dial_stream(&cancel.child(), &destination).await {
            Ok(c) => c,
            Err(e) => {
                let _ = resp_writer.write_response(Some(&e.to_string()), &[]).await;
                return;
            }
        };

        let ws_headers = websocket_response_headers(request);
        let resp_meta =
            encode_response_headers(StatusCode::SWITCHING_PROTOCOLS.as_u16(), &ws_headers);
        if resp_writer.write_response(None, &resp_meta).await.is_err() {
            return;
        }

        let mut ws_stream = RawServerWsAdapter::new(stream).await;
        if is_socks_proxy_type(proxy_type) {
            if read_socks_handshake(&mut ws_stream).await.is_ok()
                && write_socks_reply(&mut ws_stream, SOCKS_REPLY_SUCCESS)
                    .await
                    .is_ok()
            {
                let _ = tokio::select! {
                    _ = cancel.cancelled() => Ok((0, 0)),
                    r = tokio::io::copy_bidirectional(&mut ws_stream, &mut target_conn) => r,
                };
            }
        } else {
            let _ = tokio::select! {
                _ = cancel.cancelled() => Ok((0, 0)),
                r = tokio::io::copy_bidirectional(&mut ws_stream, &mut target_conn) => r,
            };
        }
    }

    async fn handle_socks_proxy_stream(
        &self,
        cancel: CancelToken,
        stream: BoxReadWrite,
        resp_writer: &mut dyn ConnectResponseWriter,
        request: &ConnectRequest,
        service: &ResolvedService,
    ) {
        let ws_headers = websocket_response_headers(request);
        let resp_meta =
            encode_response_headers(StatusCode::SWITCHING_PROTOCOLS.as_u16(), &ws_headers);
        if resp_writer.write_response(None, &resp_meta).await.is_err() {
            return;
        }

        let mut ws_stream = RawServerWsAdapter::new(stream).await;
        let Ok(destination) = read_socks_handshake(&mut ws_stream).await else {
            return;
        };

        let allowed = match &service.socks_policy {
            Some(policy) => policy.allow(&destination).await.unwrap_or(false),
            None => false,
        };
        if !allowed {
            let _ = write_socks_reply(&mut ws_stream, SOCKS_REPLY_RULE_FAILURE).await;
            return;
        }

        let Some(dialer) = &self.connection_dialer else {
            let _ = write_socks_reply(&mut ws_stream, SOCKS_REPLY_HOST_UNREACHABLE).await;
            return;
        };
        let mut target_conn = match dialer.dial_stream(&cancel.child(), &destination).await {
            Ok(c) => c,
            Err(e) => {
                let _ = write_socks_reply(&mut ws_stream, socks_reply_for_dial_error(&e)).await;
                return;
            }
        };

        if write_socks_reply(&mut ws_stream, SOCKS_REPLY_SUCCESS)
            .await
            .is_err()
        {
            return;
        }
        let _ = tokio::select! {
            _ = cancel.cancelled() => Ok((0, 0)),
            r = tokio::io::copy_bidirectional(&mut ws_stream, &mut target_conn) => r,
        };
    }
}

struct FlowReleaseGuard {
    limiter: Arc<FlowLimiter>,
    limit: u64,
}

impl Drop for FlowReleaseGuard {
    fn drop(&mut self) {
        self.limiter.release(self.limit);
    }
}

struct ReaderFrameStream {
    reader: parking_lot::Mutex<Option<tokio::io::ReadHalf<BoxReadWrite>>>,
}

impl Stream for ReaderFrameStream {
    type Item = std::result::Result<Frame<Bytes>, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut guard = self.reader.lock();
        let Some(reader) = guard.as_mut() else {
            return Poll::Ready(None);
        };
        let mut temp = [0u8; 16384];
        let mut rbuf = ReadBuf::new(&mut temp);
        match Pin::new(reader).poll_read(cx, &mut rbuf) {
            Poll::Ready(Ok(())) => {
                let filled = rbuf.filled();
                if filled.is_empty() {
                    *guard = None;
                    Poll::Ready(None)
                } else {
                    Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(filled)))))
                }
            }
            Poll::Ready(Err(e)) => {
                *guard = None;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

fn build_headers_from_metadata(
    request: &ConnectRequest,
    origin_request: &OriginRequestConfig,
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let meta_map = request.metadata_map();
    let orig_host = meta_map.get(METADATA_HTTP_HOST).cloned().unwrap_or_default();

    for entry in &request.metadata {
        if let Some(name) = entry.key.strip_prefix(METADATA_HTTP_HEADER_PREFIX) {
            if name.eq_ignore_ascii_case(H2_HEADER_UPGRADE) {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(&entry.val),
            ) {
                headers.append(hn, hv);
            }
        }
    }
    if !origin_request.http_host_header.is_empty()
        && let Ok(hv) = HeaderValue::from_str(&orig_host)
    {
        headers.insert(HeaderName::from_static("x-forwarded-host"), hv);
    }
    headers
}

pub fn encode_response_headers(status_code: u16, headers: &HeaderMap) -> Vec<Metadata> {
    let mut out = Vec::with_capacity(headers.len() + 1);
    out.push(Metadata {
        key: METADATA_HTTP_STATUS.to_string(),
        val: status_code.to_string(),
    });
    for (name, val) in headers {
        if let Ok(val_str) = val.to_str() {
            out.push(Metadata {
                key: format!("{METADATA_HTTP_HEADER_PREFIX}{}", name.as_str()),
                val: val_str.to_string(),
            });
        }
    }
    out
}

fn request_header_value(request: &ConnectRequest, header_name: &str) -> String {
    for entry in &request.metadata {
        if let Some(name) = entry.key.strip_prefix(METADATA_HTTP_HEADER_PREFIX)
            && name.eq_ignore_ascii_case(header_name)
        {
            return entry.val.clone();
        }
    }
    String::new()
}

pub fn websocket_response_headers(request: &ConnectRequest) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(http::header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
    let sec_key = request_header_value(request, "Sec-WebSocket-Key");
    if !sec_key.is_empty() {
        let mut hasher = Sha1::new();
        hasher.update(sec_key.as_bytes());
        hasher.update(WS_ACCEPT_GUID);
        let sum = hasher.finalize();
        if let Ok(hv) = HeaderValue::from_str(&STANDARD.encode(sum)) {
            headers.insert(HeaderName::from_static("sec-websocket-accept"), hv);
        }
    }
    headers
}

pub fn resolve_bastion_destination(request: &ConnectRequest) -> Result<Socksaddr> {
    let mut val = request_header_value(request, "Cf-Access-Jump-Destination");
    if val.is_empty() {
        return Err(CloudflaredError::Protocol(
            "missing Cf-Access-Jump-Destination header".to_string(),
        ));
    }
    if let Ok(parsed) = Url::parse(&val)
        && let Some(host) = parsed.host_str()
        && !host.is_empty()
    {
        val = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
    }
    let host_port = val.split('/').next().unwrap_or(&val);
    parse_socksaddr_str(host_port)
}

fn stream_service_hostname(service: &ResolvedService) -> String {
    if let Some(u) = &service.base_url
        && let Some(h) = u.host_str()
        && !h.is_empty()
    {
        return h.trim_start_matches('[').trim_end_matches(']').to_string();
    }
    if let Some(dest) = &service.destination {
        return dest.host_str();
    }
    service.service.clone()
}

fn is_socks_proxy_type(proxy_type: &str) -> bool {
    matches!(
        proxy_type.trim().to_ascii_lowercase().as_str(),
        "socks" | "socks5"
    )
}

fn origin_tls_server_name(
    origin_request: &OriginRequestConfig,
    effective_host: &str,
    parsed_url: &Url,
) -> String {
    if !origin_request.origin_server_name.is_empty() {
        return origin_request.origin_server_name.clone();
    }
    if origin_request.match_sni_to_host {
        return strip_port(effective_host).to_string();
    }
    parsed_url
        .host_str()
        .unwrap_or("localhost")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

#[derive(Debug)]
struct NoVerifyCertVerifier;

impl ServerCertVerifier for NoVerifyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_origin_tls_config(origin_request: &OriginRequestConfig) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    if origin_request.no_tls_verify {
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| CloudflaredError::Config(format!("tls protocol versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyCertVerifier))
            .with_no_client_auth();
        if origin_request.http2_origin {
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        return Ok(cfg);
    }

    let mut store = cloudflare_root_cert_store()?;
    if !origin_request.ca_pool.is_empty() {
        let pem = std::fs::read(&origin_request.ca_pool).map_err(|e| {
            CloudflaredError::Config(format!("read origin ca pool {}: {e}", origin_request.ca_pool))
        })?;
        let mut cursor = io::Cursor::new(&pem);
        let mut added = 0usize;
        for cert_res in rustls_pemfile::certs(&mut cursor) {
            let cert = cert_res
                .map_err(|e| CloudflaredError::Config(format!("parse origin ca pool: {e}")))?;
            if store.add(cert).is_ok() {
                added += 1;
            }
        }
        if added == 0 {
            return Err(CloudflaredError::Config(
                "parse origin ca pool: no certificates found".to_string(),
            ));
        }
    }

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CloudflaredError::Config(format!("tls protocol versions: {e}")))?
        .with_root_certificates(store)
        .with_no_client_auth();
    if origin_request.http2_origin {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(cfg)
}

async fn write_socks_reply<W: tokio::io::AsyncWrite + Unpin>(
    conn: &mut W,
    reply: u8,
) -> io::Result<()> {
    conn.write_all(&[5, reply, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    conn.flush().await
}

fn socks_reply_for_dial_error(err: &io::Error) -> u8 {
    let lower = err.to_string().to_ascii_lowercase();
    if err.kind() == io::ErrorKind::ConnectionRefused || lower.contains("refused") {
        SOCKS_REPLY_CONNECTION_REFUSED
    } else if lower.contains("network is unreachable") {
        SOCKS_REPLY_NETWORK_UNREACHABLE
    } else {
        SOCKS_REPLY_HOST_UNREACHABLE
    }
}

pub async fn read_socks_handshake<S: AsyncRead + tokio::io::AsyncWrite + Unpin>(
    conn: &mut S,
) -> Result<Socksaddr> {
    let ver = conn.read_u8().await?;
    if ver != 5 {
        return Err(CloudflaredError::Protocol(format!(
            "unsupported SOCKS version: {ver}"
        )));
    }
    let method_count = conn.read_u8().await? as usize;
    let mut methods = vec![0u8; method_count];
    conn.read_exact(&mut methods).await?;

    if !methods.contains(&0) {
        conn.write_all(&[5, 255]).await?;
        conn.flush().await?;
        return Err(CloudflaredError::Protocol(
            "unknown authentication type".to_string(),
        ));
    }
    conn.write_all(&[5, 0]).await?;
    conn.flush().await?;

    let mut req_hdr = [0u8; 4];
    conn.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != 5 {
        return Err(CloudflaredError::Protocol(format!(
            "unsupported SOCKS request version: {}",
            req_hdr[0]
        )));
    }
    if req_hdr[1] != 1 {
        let _ = write_socks_reply(conn, SOCKS_REPLY_COMMAND_NOT_SUPPORTED).await;
        return Err(CloudflaredError::Protocol(format!(
            "unsupported SOCKS command: {}",
            req_hdr[1]
        )));
    }

    match req_hdr[3] {
        1 => {
            let mut v4 = [0u8; 4];
            conn.read_exact(&mut v4).await?;
            let port = conn.read_u16().await?;
            Ok(Socksaddr::from_ipv4(Ipv4Addr::from(v4), port))
        }
        3 => {
            let len = conn.read_u8().await? as usize;
            let mut host_bytes = vec![0u8; len];
            conn.read_exact(&mut host_bytes).await?;
            let port = conn.read_u16().await?;
            let host = String::from_utf8(host_bytes)
                .map_err(|e| CloudflaredError::Protocol(format!("invalid SOCKS domain: {e}")))?;
            Ok(Socksaddr {
                host: SocksHost::Fqdn(host),
                port,
            })
        }
        4 => {
            let mut v6 = [0u8; 16];
            conn.read_exact(&mut v6).await?;
            let port = conn.read_u16().await?;
            Ok(Socksaddr::from_ipv6(Ipv6Addr::from(v6), port))
        }
        atyp => Err(CloudflaredError::Protocol(format!(
            "unsupported SOCKS address type: {atyp}"
        ))),
    }
}
