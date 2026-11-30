use crate::config::UpdateResult;
use crate::discovery::EdgeAddr;
use crate::error::{CloudflaredError, Result};
use crate::protocol::{
    ConnectRequest, ConnectResponseWriter, ConnectionType, Credentials, DEFAULT_DATAGRAM_VERSION,
    DatagramSender, H2_HEADER_RESPONSE_META, H2_HEADER_RESPONSE_USER, H2_HEADER_TCP_SRC,
    H2_HEADER_UPGRADE, H2_RESPONSE_META_CLOUDFLARED, H2_RESPONSE_META_CLOUDFLARED_LIMITED,
    H2_RESPONSE_META_ORIGIN, H2_UPGRADE_CONFIGURATION, H2_UPGRADE_CONTROL_STREAM,
    H2_UPGRADE_WEBSOCKET, METADATA_HTTP_HEADER_PREFIX, METADATA_HTTP_HOST, METADATA_HTTP_METHOD,
    METADATA_HTTP_STATUS, Metadata, RegistrationResult, StreamType, has_flow_connect_rate_limited,
    is_control_response_header, is_websocket_client_header, read_connect_request,
    read_stream_signature, serialize_headers, write_connect_response, write_rpc_stream_signature,
};
use crate::tunnelrpc::{
    RegistrationClient, build_connection_options, validate_registration_result,
};
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use futures::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode};
use parking_lot::Mutex;
use quinn::{EndpointConfig, TransportConfig, VarInt};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sing::{CancelToken, Dialer, Socksaddr};
use sing_quic::{QuicBiStream, QuicPacketSocket, quinn_client_config};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

pub const QUIC_EDGE_SNI: &str = "quic.cftunnel.com";
pub const QUIC_EDGE_ALPN: &[u8] = b"argotunnel";
pub const H2_EDGE_SNI: &str = "h2.cftunnel.com";
pub const FEATURE_POST_QUANTUM: &str = "postquantum";

pub const PROTOCOL_QUIC: &str = "quic";
pub const PROTOCOL_HTTP2: &str = "http2";
pub const PROTOCOL_H2MUX: &str = "h2mux";
pub const DEFAULT_PROTOCOL_RETRY: u8 = 5;

pub const EDGE_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
pub const QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
pub const QUIC_KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(1);

const CLOUDFLARE_CA_PEM: &[u8] = include_bytes!("../assets/cloudflare_ca.pem");

pub trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite + ?Sized> AsyncReadWrite for T {}

pub type BoxReadWrite = Box<dyn AsyncReadWrite + Send + Unpin>;

pub fn has_feature(features: &[String], target: &str) -> bool {
    features.iter().any(|f| f == target)
}

pub fn normalize_protocol(protocol: &str) -> Result<String> {
    match protocol {
        "" | "auto" => Ok(String::new()),
        PROTOCOL_QUIC | PROTOCOL_HTTP2 => Ok(protocol.to_string()),
        PROTOCOL_H2MUX => Ok(PROTOCOL_HTTP2.to_string()),
        other => Err(CloudflaredError::Config(format!(
            "unsupported protocol: {other}, expected auto, quic, http2 or h2mux"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolSelector {
    current: String,
    fallback: Option<String>,
}

impl ProtocolSelector {
    pub fn new(protocol: &str, post_quantum: bool) -> Result<Self> {
        match protocol {
            "" => {
                if post_quantum {
                    Ok(Self {
                        current: PROTOCOL_QUIC.to_string(),
                        fallback: None,
                    })
                } else {
                    Ok(Self {
                        current: PROTOCOL_QUIC.to_string(),
                        fallback: Some(PROTOCOL_HTTP2.to_string()),
                    })
                }
            }
            PROTOCOL_QUIC => Ok(Self {
                current: PROTOCOL_QUIC.to_string(),
                fallback: None,
            }),
            PROTOCOL_HTTP2 => {
                if post_quantum {
                    Err(CloudflaredError::Config(
                        "post-quantum is only supported with quic transport".to_string(),
                    ))
                } else {
                    Ok(Self {
                        current: PROTOCOL_HTTP2.to_string(),
                        fallback: None,
                    })
                }
            }
            other => Err(CloudflaredError::Config(format!(
                "unsupported protocol: {other}, expected auto, quic, http2 or h2mux"
            ))),
        }
    }

    pub fn current(&self) -> &str {
        &self.current
    }

    pub fn fallback(&self) -> Option<&str> {
        self.fallback.as_deref()
    }
}

pub fn cloudflare_root_cert_store() -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut reader = io::Cursor::new(CLOUDFLARE_CA_PEM);
    for cert_res in rustls_pemfile::certs(&mut reader) {
        let cert = cert_res.map_err(|e| {
            CloudflaredError::Config(format!("parse embedded cloudflare_ca.pem: {e}"))
        })?;
        let _ = store.add(cert);
    }
    Ok(store)
}

pub fn cloudflare_root_tls_config(
    _server_name: &str,
    alpn_protocols: &[Vec<u8>],
) -> Result<rustls::ClientConfig> {
    let store = cloudflare_root_cert_store()?;
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| CloudflaredError::Config(format!("tls protocol versions: {e}")))?
    .with_root_certificates(store)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols.to_vec();
    Ok(cfg)
}

pub fn quic_initial_packet_size(ip_version: u8) -> u16 {
    if ip_version == 4 { 1232 } else { 1252 }
}

pub fn map_quinn_error(err: quinn::ConnectionError) -> CloudflaredError {
    match &err {
        quinn::ConnectionError::TimedOut => CloudflaredError::QuicBroken(err.to_string()),
        quinn::ConnectionError::TransportError(te)
            if te.to_string().contains("operation not permitted") =>
        {
            CloudflaredError::QuicBroken(err.to_string())
        }
        _ => CloudflaredError::Other(format!("quic connection error: {err}")),
    }
}

#[async_trait]
pub trait TunnelStreamHandler: Send + Sync + 'static {
    async fn handle_data_stream(
        &self,
        cancel: CancelToken,
        stream: BoxReadWrite,
        request: ConnectRequest,
        conn_index: u8,
    );

    async fn handle_rpc_stream(
        &self,
        cancel: CancelToken,
        stream: BoxReadWrite,
        conn_index: u8,
        sender: Arc<dyn DatagramSender>,
    );

    async fn handle_datagram(
        &self,
        cancel: CancelToken,
        datagram: Vec<u8>,
        sender: Arc<dyn DatagramSender>,
    );
}

#[async_trait]
pub trait Http2TunnelHandler: Send + Sync + 'static {
    async fn dispatch_request(
        &self,
        cancel: CancelToken,
        stream: BoxReadWrite,
        writer: Box<dyn ConnectResponseWriter>,
        request: ConnectRequest,
    );

    fn apply_config(&self, version: i32, config: &[u8]) -> UpdateResult;

    fn notify_connected(&self, conn_index: u8, protocol: &str);
}

pub struct QuicSharedStream {
    rd: tokio::io::ReadHalf<BoxReadWrite>,
    wr: Arc<Mutex<tokio::io::WriteHalf<BoxReadWrite>>>,
}

impl QuicSharedStream {
    pub fn split_with_writer(stream: BoxReadWrite) -> (BoxReadWrite, QuicResponseWriter) {
        let (rd, wr) = tokio::io::split(stream);
        let shared_wr = Arc::new(Mutex::new(wr));
        let writer = QuicResponseWriter {
            writer: Arc::clone(&shared_wr),
        };
        (
            Box::new(Self {
                rd,
                wr: shared_wr,
            }),
            writer,
        )
    }
}

impl AsyncRead for QuicSharedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.rd).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicSharedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut guard = self.wr.lock();
        Pin::new(&mut *guard).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.wr.lock();
        Pin::new(&mut *guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.wr.lock();
        Pin::new(&mut *guard).poll_shutdown(cx)
    }
}

pub struct QuicResponseWriter {
    writer: Arc<Mutex<tokio::io::WriteHalf<BoxReadWrite>>>,
}

#[async_trait]
impl ConnectResponseWriter for QuicResponseWriter {
    async fn write_response(&mut self, error: Option<&str>, metadata: &[Metadata]) -> Result<()> {
        let mut buf = Vec::new();
        write_connect_response(&mut buf, error, metadata).await?;
        let mut offset = 0usize;
        while offset < buf.len() {
            let n = std::future::poll_fn(|cx| {
                let mut guard = self.writer.lock();
                Pin::new(&mut *guard).poll_write(cx, &buf[offset..])
            })
            .await?;
            if n == 0 {
                return Err(CloudflaredError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero in QUIC connect response",
                )));
            }
            offset += n;
        }
        std::future::poll_fn(|cx| {
            let mut guard = self.writer.lock();
            Pin::new(&mut *guard).poll_flush(cx)
        })
        .await?;
        Ok(())
    }
}

pub struct QuicConnectionParams {
    pub edge_addr: EdgeAddr,
    pub conn_index: u8,
    pub credentials: Credentials,
    pub connector_id: Uuid,
    pub client_version: String,
    pub datagram_version: String,
    pub features: Vec<String>,
    pub num_previous_attempts: u8,
    pub grace_period: Duration,
    pub locally_managed: bool,
    pub custom_tls: Option<Arc<rustls::ClientConfig>>,
}

pub struct QuicConnection {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    socket: Arc<QuicPacketSocket>,
    local_ip: Option<IpAddr>,
    params: QuicConnectionParams,
    registration_client: Mutex<Option<Arc<RegistrationClient>>>,
    registration_result: Mutex<Option<RegistrationResult>>,
    closed: AtomicBool,
}

impl QuicConnection {
    pub async fn connect(
        cancel: &CancelToken,
        params: QuicConnectionParams,
        tunnel_dialer: &dyn Dialer,
    ) -> Result<Arc<Self>> {
        let tls_cfg = match &params.custom_tls {
            Some(custom) => (**custom).clone(),
            None => cloudflare_root_tls_config(QUIC_EDGE_SNI, &[QUIC_EDGE_ALPN.to_vec()])?,
        };

        let mut transport_cfg = TransportConfig::default();
        if let Ok(idle) = QUIC_MAX_IDLE_TIMEOUT.try_into() {
            transport_cfg.max_idle_timeout(Some(idle));
        }
        transport_cfg.keep_alive_interval(Some(QUIC_KEEP_ALIVE_PERIOD));
        transport_cfg.max_concurrent_bidi_streams(VarInt::from_u32(65536));
        transport_cfg.max_concurrent_uni_streams(VarInt::from_u32(65536));
        transport_cfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport_cfg.initial_mtu(quic_initial_packet_size(params.edge_addr.ip_version));

        let client_cfg =
            quinn_client_config(tls_cfg, QUIC_EDGE_ALPN, Arc::new(transport_cfg))
                .map_err(|e| CloudflaredError::Config(format!("quinn client config: {e}")))?;

        let edge_socks = Socksaddr::from_socket_addr(params.edge_addr.udp);
        let packet_conn = tokio::time::timeout(
            EDGE_DIAL_TIMEOUT,
            tunnel_dialer.listen_packet(&cancel.child(), &edge_socks),
        )
        .await
        .map_err(|_| {
            CloudflaredError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "dial UDP for QUIC edge timed out",
            ))
        })??;

        let local_ip = packet_conn.local_addr().ok().and_then(|a| a.ip());
        let socket = QuicPacketSocket::new(
            cancel,
            packet_conn,
            Some(edge_socks.clone()),
            None,
            None,
        );
        let remote_sa = socket.remote_socket_addr_for(&edge_socks);
        let mut endpoint = Arc::clone(&socket)
            .into_endpoint(EndpointConfig::default(), None)
            .map_err(CloudflaredError::Io)?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(remote_sa, QUIC_EDGE_SNI)
            .map_err(|e| CloudflaredError::Other(format!("quinn connect: {e}")))?;
        let conn = tokio::time::timeout(EDGE_DIAL_TIMEOUT, connecting)
            .await
            .map_err(|_| CloudflaredError::QuicBroken("QUIC handshake timed out".to_string()))?
            .map_err(map_quinn_error)?;

        Ok(Arc::new(Self {
            _endpoint: endpoint,
            conn,
            socket,
            local_ip,
            params,
            registration_client: Mutex::new(None),
            registration_result: Mutex::new(None),
            closed: AtomicBool::new(false),
        }))
    }

    pub fn registration_result(&self) -> Option<RegistrationResult> {
        self.registration_result.lock().clone()
    }

    pub async fn serve(
        self: &Arc<Self>,
        cancel: CancelToken,
        handler: Arc<dyn TunnelStreamHandler>,
        on_connected: Option<Box<dyn FnOnce() + Send>>,
    ) -> Result<()> {
        let (send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(map_quinn_error)?;
        let ctrl_stream = QuicBiStream::new(
            send,
            recv,
            Socksaddr::empty(),
            Socksaddr::from_socket_addr(self.params.edge_addr.udp),
            None,
        );
        let reg_client = Arc::new(RegistrationClient::spawn(ctrl_stream));
        *self.registration_client.lock() = Some(Arc::clone(&reg_client));

        let conn_opts = build_connection_options(
            self.params.connector_id,
            self.params.features.clone(),
            self.params.num_previous_attempts,
            self.local_ip,
            &self.params.client_version,
        );
        let reg_res = match reg_client
            .register_connection(
                self.params.credentials.auth(),
                self.params.credentials.tunnel_id,
                self.params.conn_index,
                conn_opts,
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.force_close("registration failed");
                return Err(e);
            }
        };

        if !self.params.locally_managed
            && let Err(e) = validate_registration_result(&reg_res)
        {
            self.force_close("non-remote tunnel");
            return Err(e);
        }

        *self.registration_result.lock() = Some(reg_res);
        if let Some(cb) = on_connected {
            cb();
        }

        let serve_cancel = CancelToken::new();

        let q_streams = Arc::clone(self);
        let h_streams = Arc::clone(&handler);
        let sc_streams = serve_cancel.child();
        let mut streams_fut = tokio::spawn(async move {
            loop {
                let (send, recv) = match q_streams.conn.accept_bi().await {
                    Ok(pair) => pair,
                    Err(e) => return Err(map_quinn_error(e)),
                };
                let mut bi: BoxReadWrite = Box::new(QuicBiStream::new(
                    send,
                    recv,
                    Socksaddr::empty(),
                    Socksaddr::from_socket_addr(q_streams.params.edge_addr.udp),
                    None,
                ));
                let q_inner = Arc::clone(&q_streams);
                let h_inner = Arc::clone(&h_streams);
                let sc_inner = sc_streams.child();
                tokio::spawn(async move {
                    let Ok(stype) = read_stream_signature(&mut bi).await else {
                        return;
                    };
                    match stype {
                        StreamType::Data => {
                            let Ok(req) = read_connect_request(&mut bi).await else {
                                return;
                            };
                            h_inner
                                .handle_data_stream(
                                    sc_inner,
                                    bi,
                                    req,
                                    q_inner.params.conn_index,
                                )
                                .await;
                        }
                        StreamType::Rpc => {
                            let sender: Arc<dyn DatagramSender> = q_inner;
                            h_inner
                                .handle_rpc_stream(
                                    sc_inner,
                                    bi,
                                    sender_conn_index(&sender),
                                    sender,
                                )
                                .await;
                        }
                    }
                });
            }
        });

        let q_dgrams = Arc::clone(self);
        let h_dgrams = Arc::clone(&handler);
        let sc_dgrams = serve_cancel.child();
        let mut dgrams_fut = tokio::spawn(async move {
            loop {
                let dgram = match q_dgrams.conn.read_datagram().await {
                    Ok(b) => b.to_vec(),
                    Err(e) => return Err(map_quinn_error(e)),
                };
                let sender: Arc<dyn DatagramSender> =
                    Arc::clone(&q_dgrams) as Arc<dyn DatagramSender>;
                h_dgrams
                    .handle_datagram(sc_dgrams.child(), dgram, sender)
                    .await;
            }
        });

        let outcome = tokio::select! {
            _ = cancel.cancelled() => {
                self.graceful_shutdown(&serve_cancel).await;
                Ok(())
            }
            res = &mut streams_fut => {
                self.force_close("stream loop ended");
                serve_cancel.cancel();
                match res {
                    Ok(r) => r,
                    Err(e) => Err(CloudflaredError::Other(e.to_string())),
                }
            }
            res = &mut dgrams_fut => {
                self.force_close("datagram loop ended");
                serve_cancel.cancel();
                match res {
                    Ok(r) => r,
                    Err(e) => Err(CloudflaredError::Other(e.to_string())),
                }
            }
        };

        streams_fut.abort();
        dgrams_fut.abort();
        outcome
    }

    async fn graceful_shutdown(&self, serve_cancel: &CancelToken) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let reg_opt = self.registration_client.lock().take();
        let registered = self.registration_result.lock().is_some();
        if let Some(reg) = reg_opt {
            if registered {
                let _ = tokio::time::timeout(self.params.grace_period, reg.unregister()).await;
            }
            reg.close();
        }
        if registered && !self.params.grace_period.is_zero() {
            tokio::select! {
                _ = tokio::time::sleep(self.params.grace_period) => {}
                _ = serve_cancel.cancelled() => {}
            }
        }
        serve_cancel.cancel();
        self.conn.close(0u32.into(), b"graceful shutdown");
        self.socket.close();
    }

    pub fn force_close(&self, reason: &str) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(reg) = self.registration_client.lock().take() {
            reg.close();
        }
        self.conn.close(0u32.into(), reason.as_bytes());
        self.socket.close();
    }
}

fn sender_conn_index(_sender: &Arc<dyn DatagramSender>) -> u8 {
    0
}

#[async_trait]
impl DatagramSender for QuicConnection {
    fn send_datagram(&self, data: Vec<u8>) -> Result<()> {
        self.conn
            .send_datagram(Bytes::from(data))
            .map_err(|e| CloudflaredError::Other(format!("send QUIC datagram: {e}")))
    }

    fn datagram_version(&self) -> &str {
        if self.params.datagram_version.is_empty() {
            DEFAULT_DATAGRAM_VERSION
        } else {
            &self.params.datagram_version
        }
    }

    async fn open_rpc_stream(&self) -> Result<BoxReadWrite> {
        let (send, recv) = self.conn.open_bi().await.map_err(map_quinn_error)?;
        let mut bi = QuicBiStream::new(
            send,
            recv,
            Socksaddr::empty(),
            Socksaddr::from_socket_addr(self.params.edge_addr.udp),
            None,
        );
        write_rpc_stream_signature(&mut bi).await?;
        Ok(Box::new(bi))
    }
}

// ============================================================================
// Reverse HTTP/2 Edge Connection (`h2::server::handshake` over outbound TLS)
// ============================================================================

pub struct Http2ConnectionParams {
    pub edge_addr: EdgeAddr,
    pub conn_index: u8,
    pub credentials: Credentials,
    pub connector_id: Uuid,
    pub client_version: String,
    pub features: Vec<String>,
    pub num_previous_attempts: u8,
    pub grace_period: Duration,
    pub locally_managed: bool,
    pub custom_tls: Option<Arc<rustls::ClientConfig>>,
}

#[derive(Deserialize)]
struct H2ConfigUpdateBody {
    version: i32,
    config: Box<serde_json::value::RawValue>,
}

#[derive(Serialize)]
struct H2ConfigUpdateResponse {
    #[serde(rename = "lastAppliedVersion")]
    last_applied_version: i32,
    err: Option<String>,
}

pub struct Http2Connection {
    params: Http2ConnectionParams,
    local_ip: Option<IpAddr>,
    registration_client: Mutex<Option<Arc<RegistrationClient>>>,
    registration_result: Mutex<Option<RegistrationResult>>,
    control_err: Mutex<Option<CloudflaredError>>,
    active_requests: Arc<AtomicUsize>,
    active_zero_notify: Arc<Notify>,
    conn_cancel: CancelToken,
}

impl Http2Connection {
    pub async fn serve_new(
        cancel: CancelToken,
        params: Http2ConnectionParams,
        tunnel_dialer: &dyn Dialer,
        handler: Arc<dyn Http2TunnelHandler>,
    ) -> Result<()> {
        let tls_cfg = match &params.custom_tls {
            Some(c) => Arc::clone(c),
            None => Arc::new(cloudflare_root_tls_config(H2_EDGE_SNI, &[])?),
        };

        let edge_socks = Socksaddr::from_socket_addr(params.edge_addr.tcp);
        let tcp_stream = tokio::time::timeout(
            EDGE_DIAL_TIMEOUT,
            tunnel_dialer.dial_stream(&cancel.child(), &edge_socks),
        )
        .await
        .map_err(|_| {
            CloudflaredError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "dial edge TCP timed out",
            ))
        })??;

        let local_ip = tcp_stream.local_addr().ok().and_then(|a| a.ip());
        let connector = TlsConnector::from(tls_cfg);
        let sni = ServerName::try_from(H2_EDGE_SNI.to_string())
            .map_err(|e| CloudflaredError::Config(format!("invalid H2 SNI: {e}")))?;
        let tls_stream = tokio::time::timeout(EDGE_DIAL_TIMEOUT, connector.connect(sni, tcp_stream))
            .await
            .map_err(|_| {
                CloudflaredError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "edge H2 TLS handshake timed out",
                ))
            })??;

        let mut h2_conn = h2::server::Builder::new()
            .max_concurrent_streams(u32::MAX)
            .handshake::<_, Bytes>(tls_stream)
            .await
            .map_err(|e| CloudflaredError::Protocol(format!("H2 server handshake: {e}")))?;

        let state = Arc::new(Self {
            params,
            local_ip,
            registration_client: Mutex::new(None),
            registration_result: Mutex::new(None),
            control_err: Mutex::new(None),
            active_requests: Arc::new(AtomicUsize::new(0)),
            active_zero_notify: Arc::new(Notify::new()),
            conn_cancel: CancelToken::new(),
        });

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    state.graceful_shutdown().await;
                    h2_conn.graceful_shutdown();
                    while let Some(res) = h2_conn.accept().await {
                        if res.is_err() {
                            break;
                        }
                    }
                    return Ok(());
                }
                _ = state.conn_cancel.cancelled() => {
                    break;
                }
                accept_res = h2_conn.accept() => {
                    match accept_res {
                        Some(Ok((req, respond))) => {
                            let st = Arc::clone(&state);
                            let h = Arc::clone(&handler);
                            tokio::spawn(async move {
                                st.handle_h2_request(req, respond, h).await;
                            });
                        }
                        Some(Err(e)) => {
                            return Err(CloudflaredError::Other(format!("H2 connection error: {e}")));
                        }
                        None => break,
                    }
                }
            }
        }

        if cancel.is_cancelled() {
            return Ok(());
        }
        if let Some(err) = state.control_err.lock().take() {
            return Err(err);
        }
        if state.registration_result.lock().is_none() {
            return Err(CloudflaredError::Other(
                "edge connection closed before registration".to_string(),
            ));
        }
        Err(CloudflaredError::Other(
            "edge connection closed".to_string(),
        ))
    }

    async fn graceful_shutdown(&self) {
        let reg_opt = self.registration_client.lock().take();
        let registered = self.registration_result.lock().is_some();
        if let Some(reg) = reg_opt {
            if registered {
                let _ = tokio::time::timeout(self.params.grace_period, reg.unregister()).await;
            }
            reg.close();
        }
        if registered && self.active_requests.load(Ordering::Acquire) > 0 {
            if self.params.grace_period.is_zero() {
                while self.active_requests.load(Ordering::Acquire) > 0 {
                    self.active_zero_notify.notified().await;
                }
            } else {
                let _ = tokio::time::timeout(self.params.grace_period, async {
                    while self.active_requests.load(Ordering::Acquire) > 0 {
                        self.active_zero_notify.notified().await;
                    }
                })
                .await;
            }
        }
        self.conn_cancel.cancel();
    }

    async fn handle_h2_request(
        self: &Arc<Self>,
        req: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        handler: Arc<dyn Http2TunnelHandler>,
    ) {
        let upgrade_hdr = req
            .headers()
            .get(H2_HEADER_UPGRADE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        if upgrade_hdr == H2_UPGRADE_CONTROL_STREAM {
            self.handle_control_stream(req, respond, handler).await;
            return;
        }

        self.active_requests.fetch_add(1, Ordering::AcqRel);
        let _guard = ActiveRequestGuard {
            counter: Arc::clone(&self.active_requests),
            notify: Arc::clone(&self.active_zero_notify),
        };

        if upgrade_hdr == H2_UPGRADE_CONFIGURATION {
            self.handle_config_update(req, &mut respond, &*handler).await;
            return;
        }

        let conn_type = if upgrade_hdr == H2_UPGRADE_WEBSOCKET {
            ConnectionType::Websocket
        } else if req
            .headers()
            .get(H2_HEADER_TCP_SRC)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| !s.is_empty())
        {
            ConnectionType::Tcp
        } else {
            ConnectionType::Http
        };

        self.handle_data_stream(req, respond, conn_type, handler)
            .await;
    }

    async fn handle_control_stream(
        self: &Arc<Self>,
        req: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        handler: Arc<dyn Http2TunnelHandler>,
    ) {
        let Ok(resp) = Response::builder().status(StatusCode::OK).body(()) else {
            return;
        };
        let Ok(send_stream) = respond.send_response(resp, false) else {
            return;
        };
        let recv_stream = req.into_body();
        let bi_stream = H2BiStream::new(recv_stream, send_stream);
        let reg_client = Arc::new(RegistrationClient::spawn(bi_stream));
        *self.registration_client.lock() = Some(Arc::clone(&reg_client));

        let opts = build_connection_options(
            self.params.connector_id,
            self.params.features.clone(),
            self.params.num_previous_attempts,
            self.local_ip,
            &self.params.client_version,
        );
        match reg_client
            .register_connection(
                self.params.credentials.auth(),
                self.params.credentials.tunnel_id,
                self.params.conn_index,
                opts,
            )
            .await
        {
            Ok(res) => {
                if !self.params.locally_managed
                    && let Err(e) = validate_registration_result(&res)
                {
                    *self.control_err.lock() = Some(e);
                    self.conn_cancel.cancel();
                    return;
                }
                *self.registration_result.lock() = Some(res);
                handler.notify_connected(self.params.conn_index, PROTOCOL_HTTP2);
                self.conn_cancel.cancelled().await;
            }
            Err(e) => {
                *self.control_err.lock() = Some(e);
                self.conn_cancel.cancel();
            }
        }
    }

    async fn handle_config_update(
        &self,
        req: http::Request<h2::RecvStream>,
        respond: &mut h2::server::SendResponse<Bytes>,
        handler: &dyn Http2TunnelHandler,
    ) {
        let mut recv = req.into_body();
        let mut body_bytes = Vec::new();
        while let Some(chunk_res) = recv.data().await {
            match chunk_res {
                Ok(chunk) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    body_bytes.extend_from_slice(&chunk);
                }
                Err(_) => {
                    send_h2_bad_gateway(respond, false);
                    return;
                }
            }
        }
        let parsed: H2ConfigUpdateBody = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(_) => {
                send_h2_bad_gateway(respond, false);
                return;
            }
        };
        let update = handler.apply_config(parsed.version, parsed.config.get().as_bytes());
        let resp_json = serde_json::to_vec(&H2ConfigUpdateResponse {
            last_applied_version: update.last_applied_version,
            err: update.err,
        })
        .unwrap_or_default();

        if let Ok(resp) = Response::builder().status(StatusCode::OK).body(())
            && let Ok(mut send) = respond.send_response(resp, false)
        {
            let _ = send.send_data(Bytes::from(resp_json), true);
        }
    }

    async fn handle_data_stream(
        &self,
        req: http::Request<h2::RecvStream>,
        respond: h2::server::SendResponse<Bytes>,
        conn_type: ConnectionType,
        handler: Arc<dyn Http2TunnelHandler>,
    ) {
        let (parts, recv_stream) = req.into_parts();
        let host_header = parts
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .or_else(|| parts.uri.authority().map(|a| a.as_str()))
            .unwrap_or("")
            .to_string();

        let destination = if conn_type == ConnectionType::Tcp {
            host_header.clone()
        } else {
            let scheme = parts.uri.scheme_str().unwrap_or("http");
            let path_and_query = parts
                .uri
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            format!("{scheme}://{host_header}{path_and_query}")
        };

        let mut metadata = Vec::with_capacity(parts.headers.len() + 2);
        metadata.push(Metadata {
            key: METADATA_HTTP_METHOD.to_string(),
            val: parts.method.as_str().to_string(),
        });
        metadata.push(Metadata {
            key: METADATA_HTTP_HOST.to_string(),
            val: host_header,
        });
        for (name, val) in &parts.headers {
            let lower = name.as_str().to_ascii_lowercase();
            if lower == H2_HEADER_UPGRADE || lower == H2_HEADER_TCP_SRC {
                continue;
            }
            if let Ok(val_str) = val.to_str() {
                metadata.push(Metadata {
                    key: format!("{METADATA_HTTP_HEADER_PREFIX}{}", name.as_str()),
                    val: val_str.to_string(),
                });
            }
        }

        let connect_req = ConnectRequest {
            dest: destination,
            conn_type,
            metadata,
        };

        let shared_send = Arc::new(Mutex::new(H2ResponseState {
            respond: Some(respond),
            send_stream: None,
            trailers: HeaderMap::new(),
            headers_sent: false,
        }));

        let data_stream: BoxReadWrite = Box::new(H2DataStream {
            recv: recv_stream,
            read_buf: Bytes::new(),
            shared: Arc::clone(&shared_send),
        });
        let resp_writer: Box<dyn ConnectResponseWriter> = Box::new(H2ConnectResponseWriter {
            shared: shared_send,
        });

        handler
            .dispatch_request(
                self.conn_cancel.child(),
                data_stream,
                resp_writer,
                connect_req,
            )
            .await;
    }
}

struct ActiveRequestGuard {
    counter: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.notify.notify_waiters();
        }
    }
}

fn send_h2_bad_gateway(respond: &mut h2::server::SendResponse<Bytes>, rate_limited: bool) {
    let meta = if rate_limited {
        H2_RESPONSE_META_CLOUDFLARED_LIMITED
    } else {
        H2_RESPONSE_META_CLOUDFLARED
    };
    if let Ok(resp) = Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(H2_HEADER_RESPONSE_META, meta)
        .body(())
    {
        let _ = respond.send_response(resp, true);
    }
}

struct H2ResponseState {
    respond: Option<h2::server::SendResponse<Bytes>>,
    send_stream: Option<h2::SendStream<Bytes>>,
    trailers: HeaderMap,
    headers_sent: bool,
}

struct H2ConnectResponseWriter {
    shared: Arc<Mutex<H2ResponseState>>,
}

#[async_trait]
impl ConnectResponseWriter for H2ConnectResponseWriter {
    async fn write_response(&mut self, error: Option<&str>, metadata: &[Metadata]) -> Result<()> {
        let mut guard = self.shared.lock();
        if guard.headers_sent {
            return Ok(());
        }
        guard.headers_sent = true;
        let Some(mut respond) = guard.respond.take() else {
            return Ok(());
        };

        if error.is_some() {
            send_h2_bad_gateway(&mut respond, has_flow_connect_rate_limited(metadata));
            return Ok(());
        }

        let mut status_code = StatusCode::OK;
        let mut user_headers = HeaderMap::new();
        let mut h2_builder = Response::builder();

        for entry in metadata {
            if entry.key == METADATA_HTTP_STATUS {
                if let Ok(code_u16) = entry.val.parse::<u16>()
                    && let Ok(sc) = StatusCode::from_u16(code_u16)
                {
                    status_code = sc;
                }
                continue;
            }
            if let Some(header_name) = entry.key.strip_prefix(METADATA_HTTP_HEADER_PREFIX) {
                let lower = header_name.to_ascii_lowercase();
                if lower == "content-length" {
                    h2_builder = h2_builder.header(header_name, &entry.val);
                }
                if (!is_control_response_header(&lower) || is_websocket_client_header(&lower))
                    && let (Ok(hn), Ok(hv)) = (
                        HeaderName::from_bytes(header_name.as_bytes()),
                        HeaderValue::from_str(&entry.val),
                    )
                {
                    user_headers.append(hn, hv);
                }
            }
        }

        if status_code == StatusCode::SWITCHING_PROTOCOLS {
            status_code = StatusCode::OK;
        }

        let serialized_user = serialize_headers(&user_headers);
        let resp = h2_builder
            .status(status_code)
            .header(H2_HEADER_RESPONSE_USER, serialized_user)
            .header(H2_HEADER_RESPONSE_META, H2_RESPONSE_META_ORIGIN)
            .body(())?;

        let send_stream = respond
            .send_response(resp, false)
            .map_err(|e| CloudflaredError::Protocol(format!("send H2 response headers: {e}")))?;
        guard.send_stream = Some(send_stream);
        Ok(())
    }

    fn add_trailer(&mut self, name: &str, value: &str) {
        let mut guard = self.shared.lock();
        if !guard.headers_sent {
            return;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            guard.trailers.append(hn, hv);
        }
    }
}

struct H2BiStream {
    recv: h2::RecvStream,
    read_buf: Bytes,
    send: h2::SendStream<Bytes>,
}

impl H2BiStream {
    fn new(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self {
            recv,
            read_buf: Bytes::new(),
            send,
        }
    }
}

impl AsyncRead for H2BiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    if chunk.is_empty() {
                        continue;
                    }
                    self.read_buf = chunk;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2BiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                let to_send = buf.len().min(cap).max(1);
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..to_send]), false)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Poll::Ready(Ok(to_send))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H2 stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

struct H2DataStream {
    recv: h2::RecvStream,
    read_buf: Bytes,
    shared: Arc<Mutex<H2ResponseState>>,
}

impl Drop for H2DataStream {
    fn drop(&mut self) {
        let mut guard = self.shared.lock();
        let trailers = std::mem::take(&mut guard.trailers);
        if let Some(mut send) = guard.send_stream.take() {
            if trailers.is_empty() {
                let _ = send.send_data(Bytes::new(), true);
            } else {
                let _ = send.send_trailers(trailers);
            }
        }
    }
}

impl AsyncRead for H2DataStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    if chunk.is_empty() {
                        continue;
                    }
                    self.read_buf = chunk;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2DataStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut guard = self.shared.lock();
        let Some(send) = guard.send_stream.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H2 response headers not sent",
            )));
        };
        send.reserve_capacity(buf.len());
        match send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                let to_send = buf.len().min(cap).max(1);
                send.send_data(Bytes::copy_from_slice(&buf[..to_send]), false)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Poll::Ready(Ok(to_send))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H2 data stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.shared.lock();
        let trailers = std::mem::take(&mut guard.trailers);
        if let Some(mut send) = guard.send_stream.take() {
            if trailers.is_empty() {
                let _ = send.send_data(Bytes::new(), true);
            } else {
                let _ = send.send_trailers(trailers);
            }
        }
        Poll::Ready(Ok(()))
    }
}

// ============================================================================
// Server-Side Binary WebSocket Stream (`internal/transport/websocket_conn.go`)
// ============================================================================

/// Wraps an already-upgraded `BoxReadWrite` as a server-side binary WebSocket byte stream
/// using `tokio_tungstenite::WebSocketStream::from_raw_socket(..., Role::Server, None)`.
pub struct RawServerWsAdapter {
    ws: Option<tokio_tungstenite::WebSocketStream<BoxReadWrite>>,
    read_buf: Bytes,
}

impl RawServerWsAdapter {
    pub async fn new(stream: BoxReadWrite) -> Self {
        let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            stream,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;
        Self {
            ws: Some(ws),
            read_buf: Bytes::new(),
        }
    }
}

impl AsyncRead for RawServerWsAdapter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        use tokio_tungstenite::tungstenite::Message;
        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            let Some(ws) = self.ws.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            match ws.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(Message::Binary(b)))) => {
                    if b.is_empty() {
                        continue;
                    }
                    self.read_buf = b;
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(_))) => continue,
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for RawServerWsAdapter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        use futures::Sink;
        use tokio_tungstenite::tungstenite::Message;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(mut ws) = self.ws.as_mut().map(Pin::new) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket closed",
            )));
        };
        match ws.as_mut().poll_ready(cx) {
            Poll::Ready(Ok(())) => {
                ws.as_mut()
                    .start_send(Message::Binary(Bytes::copy_from_slice(buf)))
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let _ = ws.as_mut().poll_flush(cx);
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        use futures::Sink;
        let Some(ws) = self.ws.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(ws)
            .poll_flush(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        use futures::Sink;
        let Some(ws) = self.ws.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(ws)
            .poll_close(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}
