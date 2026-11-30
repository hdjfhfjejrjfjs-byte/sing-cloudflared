use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use capnp::capability::{Client, DispatchCallResult, Params, Promise, Results, Server};
use capnp::traits::FromPointerReader;
use capnp_rpc::RpcSystem;
use capnp_rpc::rpc_twoparty_capnp;
use capnp_rpc::twoparty::VatNetwork;
use http::HeaderMap;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quinn::{Endpoint, ServerConfig, TransportConfig};
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::traits::PublicKeyParts;
use rustls::RootCertStore;
use sha2::Sha256;
use sing::SystemDialer;
use sing_cloudflared::access::{JwkKey, JwksDocument, JwksFetcher, OidcAccessValidator};
use sing_cloudflared::config::IpRule;
use sing_cloudflared::discovery::{EdgeAddr, Resolver, SrvRecord};
use sing_cloudflared::icmp::parse_packet;
use sing_cloudflared::protocol::{
    ConnectRequest, ConnectionType, Credentials, DATAGRAM_VERSION_V3, DatagramV2Type,
    DatagramV3Type, H2_HEADER_RESPONSE_META, H2_HEADER_RESPONSE_USER, H2_HEADER_UPGRADE,
    H2_UPGRADE_CONFIGURATION, H2_UPGRADE_CONTROL_STREAM, H2_UPGRADE_WEBSOCKET, METADATA_HTTP_HOST,
    METADATA_HTTP_METHOD, METADATA_HTTP_STATUS, Metadata, PROTOCOL_VERSION, RPC_STREAM_SIGNATURE, RawStructBuilder, RawStructReader,
    RegistrationResult, TunnelToken, encode_connect_request_capnp, parse_token,
    read_connect_response, write_connect_request,
};
use sing_cloudflared::quick_tunnel::request_quick_tunnel_from_url;
use sing_cloudflared::service::{Service, ServiceOptions};
use sing_cloudflared::transport::{
    H2_EDGE_SNI, PROTOCOL_HTTP2, PROTOCOL_QUIC, QUIC_EDGE_ALPN, QUIC_EDGE_SNI,
};
use sing_cloudflared::tunnelrpc::{
    CONFIGURATION_MANAGER_INTERFACE_ID, REGISTRATION_SERVER_INTERFACE_ID, RawCapClient,
    SESSION_MANAGER_INTERFACE_ID, build_mock_registration_response, new_raw_cap_client,
};
use sing_quic::QuicBiStream;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use uuid::Uuid;

struct StaticResolver {
    port: u16,
}

#[async_trait]
impl Resolver for StaticResolver {
    async fn lookup_srv(
        &self,
        _service: &str,
        _proto: &str,
        _name: &str,
    ) -> sing_cloudflared::Result<Vec<SrvRecord>> {
        Ok(vec![SrvRecord {
            target: "edge.local".to_string(),
            port: self.port,
            priority: 1,
            weight: 1,
        }])
    }

    async fn lookup_net_ip(&self, _host: &str) -> sing_cloudflared::Result<Vec<IpAddr>> {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }

    async fn lookup_txt(&self, _name: &str) -> sing_cloudflared::Result<Vec<String>> {
        Ok(vec![r#"{"dv3_2":0}"#.to_string()])
    }
}

fn generate_test_tls(
    san_names: &[&str],
    alpn: &[&[u8]],
) -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let names: Vec<String> = san_names.iter().map(|s| (*s).to_string()).collect();
    let certified = rcgen::generate_simple_self_signed(names).expect("rcgen cert");
    let cert_der = certified.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();

    let mut root_store = RootCertStore::empty();
    root_store.add(cert_der).unwrap();
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();

    (Arc::new(server_cfg), Arc::new(client_cfg))
}

fn make_test_token(tunnel_id: Uuid) -> String {
    let tok = TunnelToken {
        account_tag: "acct-test-123".to_string(),
        tunnel_secret: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        tunnel_id,
        endpoint: String::new(),
    };
    STANDARD.encode(serde_json::to_vec(&tok).unwrap())
}

struct MockEdgeRegServer {
    reg_tx: mpsc::UnboundedSender<Uuid>,
}

impl Server for MockEdgeRegServer {
    fn dispatch_call(
        &mut self,
        interface_id: u64,
        method_id: u16,
        params: Params<capnp::any_pointer::Owned>,
        mut results: Results<capnp::any_pointer::Owned>,
    ) -> DispatchCallResult {
        let promise = match (interface_id, method_id) {
            (REGISTRATION_SERVER_INTERFACE_ID, 0) => {
                let res = (|| -> capnp::Result<()> {
                    let st = params.get()?.get_as::<RawStructReader<'_>>()?.0;
                    let tid_ptr = st.get_pointer_field(1);
                    let tid_bytes = capnp::data::Reader::get_from_pointer(&tid_ptr, None)?;
                    let tid = Uuid::from_slice(tid_bytes).unwrap();
                    let _ = self.reg_tx.send(tid);
                    build_mock_registration_response(
                        &mut results,
                        Ok(RegistrationResult {
                            connection_id: Uuid::new_v4(),
                            location: "nrt01".to_string(),
                            tunnel_is_remotely_managed: true,
                        }),
                    );
                    Ok(())
                })();
                match res {
                    Ok(()) => Promise::ok(()),
                    Err(e) => Promise::err(e),
                }
            }
            (REGISTRATION_SERVER_INTERFACE_ID, 1) => Promise::ok(()),
            _ => Promise::err(capnp::Error::unimplemented("unknown method".to_string())),
        };
        DispatchCallResult::new(promise, false)
    }
}

fn spawn_mock_reg_server<S>(stream: S, reg_tx: mpsc::UnboundedSender<Uuid>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async move {
            let (rd, wr) = tokio::io::split(stream);
            let client = new_raw_cap_client(MockEdgeRegServer { reg_tx });
            let network = Box::new(VatNetwork::new(
                futures::io::BufReader::new(rd.compat()),
                futures::io::BufWriter::new(wr.compat_write()),
                rpc_twoparty_capnp::Side::Server,
                Default::default(),
            ));
            let rpc = RpcSystem::new(network, Some(client));
            let _ = rpc.await;
        });
    });
}

async fn edge_call_update_config<S>(stream: S, version: i32, raw_json: Vec<u8>) -> i32
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async move {
            let (rd, wr) = tokio::io::split(stream);
            let network = Box::new(VatNetwork::new(
                futures::io::BufReader::new(rd.compat()),
                futures::io::BufWriter::new(wr.compat_write()),
                rpc_twoparty_capnp::Side::Client,
                Default::default(),
            ));
            let mut rpc = RpcSystem::new(network, None);
            let client: Client = rpc
                .bootstrap::<RawCapClient>(rpc_twoparty_capnp::Side::Server)
                .0;
            let disconnector = rpc.get_disconnector();
            tokio::task::spawn_local(async move {
                let _ = rpc.await;
            });

            let mut req = client.new_call::<capnp::any_pointer::Owned, capnp::any_pointer::Owned>(
                CONFIGURATION_MANAGER_INTERFACE_ID,
                0,
                None,
            );
            {
                let st = req.get().init_as::<RawStructBuilder<'_, 1, 1>>().0;
                st.set_data_field::<i32>(0, version);
                let dst = st
                    .get_pointer_field(0)
                    .init_data(raw_json.len() as u32);
                dst.copy_from_slice(&raw_json);
            }
            let resp = req.send().promise.await.unwrap();
            let results_st = resp.get().unwrap().get_as::<RawStructReader<'_>>().unwrap().0;
            let inner = results_st.get_pointer_field(0).get_struct(None).unwrap();
            let applied = inner.get_data_field::<i32>(0);
            let _ = disconnector.await;
            let _ = tx.send(applied);
        });
    });
    rx.await.unwrap()
}

async fn edge_call_register_udp_session<S>(
    stream: S,
    session_id: Uuid,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> String
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async move {
            let (rd, wr) = tokio::io::split(stream);
            let network = Box::new(VatNetwork::new(
                futures::io::BufReader::new(rd.compat()),
                futures::io::BufWriter::new(wr.compat_write()),
                rpc_twoparty_capnp::Side::Client,
                Default::default(),
            ));
            let mut rpc = RpcSystem::new(network, None);
            let client: Client = rpc
                .bootstrap::<RawCapClient>(rpc_twoparty_capnp::Side::Server)
                .0;
            let disconnector = rpc.get_disconnector();
            tokio::task::spawn_local(async move {
                let _ = rpc.await;
            });

            let mut req = client.new_call::<capnp::any_pointer::Owned, capnp::any_pointer::Owned>(
                SESSION_MANAGER_INTERFACE_ID,
                0,
                None,
            );
            {
                let mut st = req.get().init_as::<RawStructBuilder<'_, 2, 3>>().0;
                st.reborrow()
                    .get_pointer_field(0)
                    .init_data(16)
                    .copy_from_slice(session_id.as_bytes());
                st.reborrow()
                    .get_pointer_field(1)
                    .init_data(4)
                    .copy_from_slice(&dst_ip.octets());
                st.set_data_field::<u16>(0, dst_port);
                st.set_data_field::<i64>(1, 30_000_000_000i64);
            }
            let resp = req.send().promise.await.unwrap();
            let results_st = resp.get().unwrap().get_as::<RawStructReader<'_>>().unwrap().0;
            let inner = results_st.get_pointer_field(0).get_struct(None).unwrap();
            let err_ptr = inner.get_pointer_field(0);
            let err_str = if err_ptr.is_null() {
                String::new()
            } else {
                capnp::text::Reader::get_from_pointer(&err_ptr, None)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string()
            };
            let _ = disconnector.await;
            let _ = tx.send(err_str);
        });
    });
    rx.await.unwrap()
}

#[tokio::test]
async fn test_token_capnp_and_quick_tunnel() {
    let tid = Uuid::new_v4();
    let encoded = make_test_token(tid);
    let creds = parse_token(&encoded).unwrap();
    assert_eq!(creds.tunnel_id, tid);
    assert_eq!(creds.account_tag, "acct-test-123");

    let req = ConnectRequest {
        dest: "https://app.example.com/v1/ping?x=1".to_string(),
        conn_type: ConnectionType::Http,
        metadata: vec![
            Metadata {
                key: METADATA_HTTP_METHOD.to_string(),
                val: "GET".to_string(),
            },
            Metadata {
                key: METADATA_HTTP_HOST.to_string(),
                val: "app.example.com".to_string(),
            },
        ],
    };
    let wire = encode_connect_request_capnp(&req).unwrap();
    let decoded = sing_cloudflared::protocol::decode_connect_request_capnp(&wire).unwrap();
    assert_eq!(decoded, req);

    // QuickTunnel mock server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_id = Uuid::new_v4();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let svc = service_fn(move |_req| {
            let body = serde_json::json!({
                "success": true,
                "result": {
                    "id": expected_id,
                    "hostname": "demo-tunnel.trycloudflare.com",
                    "account_tag": "quick-acct",
                    "secret": STANDARD.encode([9u8; 32]),
                },
                "errors": []
            });
            async move {
                Ok::<_, std::convert::Infallible>(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(body.to_string())))
                        .unwrap(),
                )
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), svc)
            .await;
    });

    let qt = request_quick_tunnel_from_url(
        &format!("http://{addr}/tunnel"),
        None,
        "sing-cloudflared-test/0.1",
        None,
    )
    .await
    .unwrap();
    assert_eq!(qt.id, expected_id);
    assert_eq!(qt.hostname, "demo-tunnel.trycloudflare.com");
    assert_eq!(qt.credentials().tunnel_secret, vec![9u8; 32]);
}

#[tokio::test]
async fn test_access_jwt_rs256_verification() {
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = priv_key.to_public_key();
    let n_b64 = URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
    let e_b64 = URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());

    struct StaticJwks(JwksDocument);
    #[async_trait]
    impl JwksFetcher for StaticJwks {
        async fn fetch_jwks(&self, _url: &str) -> sing_cloudflared::Result<JwksDocument> {
            Ok(self.0.clone())
        }
    }

    let jwks = JwksDocument {
        keys: vec![JwkKey {
            kid: "k1".to_string(),
            kty: "RSA".to_string(),
            alg: "RS256".to_string(),
            n: n_b64,
            e: e_b64,
            crv: String::new(),
            x: String::new(),
            y: String::new(),
        }],
    };
    let validator = OidcAccessValidator::with_override_issuer(
        "https://myteam.cloudflareaccess.com".to_string(),
        "https://myteam.cloudflareaccess.com/cdn-cgi/access/certs".to_string(),
        vec!["aud-allowed-1".to_string()],
        Arc::new(StaticJwks(jwks)),
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#);
    let claims_ok = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "iss": "https://myteam.cloudflareaccess.com",
            "aud": ["aud-allowed-1"],
            "exp": now + 3600,
        })
        .to_string(),
    );
    let signing_input = format!("{hdr}.{claims_ok}");
    let signing_key = RsaSigningKey::<Sha256>::new(priv_key.clone());
    let sig = signing_key.sign_with_rng(&mut rng, signing_input.as_bytes());
    let jwt_ok = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));

    let mut headers = HeaderMap::new();
    headers.insert("Cf-Access-Jwt-Assertion", jwt_ok.parse().unwrap());
    validator.validate_headers(&headers).await.unwrap();

    // Wrong audience must fail
    let claims_bad = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "iss": "https://myteam.cloudflareaccess.com",
            "aud": ["wrong-aud"],
            "exp": now + 3600,
        })
        .to_string(),
    );
    let bad_input = format!("{hdr}.{claims_bad}");
    let bad_sig = signing_key.sign_with_rng(&mut rng, bad_input.as_bytes());
    let jwt_bad = format!("{bad_input}.{}", URL_SAFE_NO_PAD.encode(bad_sig.to_bytes()));
    headers.insert("Cf-Access-Jwt-Assertion", jwt_bad.parse().unwrap());
    assert!(validator.validate_headers(&headers).await.is_err());
}

#[tokio::test]
async fn test_quic_tunnel_e2e_http_tcp_udp_v2_and_icmp_ttl() {
    // 1. Start local HTTP origin server
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_origin_addr = http_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = http_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req| async move {
                    let path = req.uri().path().to_string();
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("x-origin", "rust-origin")
                            .body(Full::new(Bytes::from(format!("hello from {path}"))))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 2. Start local TCP echo origin server
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_origin_addr = tcp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // 3. Start local UDP echo origin server
    let udp_origin = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_origin_addr = udp_origin.local_addr().unwrap();
    {
        let u = Arc::clone(&udp_origin);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = u.recv_from(&mut buf).await {
                let mut reply = b"udp-ack:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = u.send_to(&reply, peer).await;
            }
        });
    }

    // 4. Start mock Cloudflare QUIC edge server
    let (server_tls, client_tls) = generate_test_tls(&[QUIC_EDGE_SNI], &[QUIC_EDGE_ALPN]);
    let quic_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from((*server_tls).clone()).unwrap();
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport_cfg = TransportConfig::default();
    transport_cfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    server_cfg.transport_config(Arc::new(transport_cfg));

    let edge_endpoint = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let edge_port = edge_endpoint.local_addr().unwrap().port();

    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel::<quinn::Connection>();
    let (reg_tx, mut reg_rx) = mpsc::unbounded_channel::<Uuid>();

    let edge_accept = edge_endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = edge_accept.accept().await {
            let conn = incoming.await.unwrap();
            let conn_clone = conn.clone();
            let _ = conn_tx.send(conn_clone);
            let reg_tx_inner = reg_tx.clone();
            tokio::spawn(async move {
                while let Ok((send, recv)) = conn.accept_bi().await {
                    let bi = QuicBiStream::new(
                        send,
                        recv,
                        sing::Socksaddr::empty(),
                        sing::Socksaddr::empty(),
                        None,
                    );
                    spawn_mock_reg_server(bi, reg_tx_inner.clone());
                }
            });
        }
    });

    let tunnel_id = Uuid::new_v4();
    let resolver = Arc::new(StaticResolver { port: edge_port });
    let service = Service::new(ServiceOptions {
        logger: Some(Arc::new(sing::StdLogger::default())),
        connection_dialer: Some(Arc::new(SystemDialer::default())),
        control_resolver: Some(resolver.clone()),
        tunnel_resolver: Some(resolver),
        token: make_test_token(tunnel_id),
        ha_connections: 1,
        protocol: PROTOCOL_QUIC.to_string(),
        grace_period: Duration::from_millis(50),
        custom_edge_tls: Some(client_tls),
        ..Default::default()
    })
    .unwrap();

    service.start().await.unwrap();
    assert_eq!(reg_rx.recv().await.unwrap(), tunnel_id);
    let edge_conn = conn_rx.recv().await.unwrap();

    // Push remote configuration over RPC stream
    {
        let (mut send, recv) = edge_conn.open_bi().await.unwrap();
        send.write_all(&RPC_STREAM_SIGNATURE).await.unwrap();
        let bi = QuicBiStream::new(
            send,
            recv,
            sing::Socksaddr::empty(),
            sing::Socksaddr::empty(),
            None,
        );
        let cfg_json = serde_json::json!({
            "ingress": [
                {
                    "hostname": "app.example.com",
                    "service": format!("http://{http_origin_addr}")
                },
                {
                    "service": "http_status:404"
                }
            ]
        });
        let applied =
            edge_call_update_config(bi, 7, serde_json::to_vec(&cfg_json).unwrap()).await;
        assert_eq!(applied, 7);
    }

    // Test 1: HTTP request over QUIC Data Stream
    {
        let (send, recv) = edge_conn.open_bi().await.unwrap();
        let mut bi = QuicBiStream::new(
            send,
            recv,
            sing::Socksaddr::empty(),
            sing::Socksaddr::empty(),
            None,
        );
        let req = ConnectRequest {
            dest: "http://app.example.com/hello-world".to_string(),
            conn_type: ConnectionType::Http,
            metadata: vec![
                Metadata {
                    key: METADATA_HTTP_METHOD.to_string(),
                    val: "GET".to_string(),
                },
                Metadata {
                    key: METADATA_HTTP_HOST.to_string(),
                    val: "app.example.com".to_string(),
                },
            ],
        };
        write_connect_request(&mut bi, &req).await.unwrap();
        let resp = read_connect_response(&mut bi).await.unwrap();
        assert!(resp.error.is_empty(), "unexpected error: {}", resp.error);
        let status_val = resp
            .metadata
            .iter()
            .find(|m| m.key == METADATA_HTTP_STATUS)
            .map(|m| m.val.as_str());
        assert_eq!(status_val, Some("200"));
        let mut body = Vec::new();
        bi.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"hello from /hello-world");
    }

    // Test 2: Raw TCP stream over QUIC Data Stream
    {
        let (send, recv) = edge_conn.open_bi().await.unwrap();
        let mut bi = QuicBiStream::new(
            send,
            recv,
            sing::Socksaddr::empty(),
            sing::Socksaddr::empty(),
            None,
        );
        let req = ConnectRequest {
            dest: tcp_origin_addr.to_string(),
            conn_type: ConnectionType::Tcp,
            metadata: vec![],
        };
        write_connect_request(&mut bi, &req).await.unwrap();
        let resp = read_connect_response(&mut bi).await.unwrap();
        assert!(resp.error.is_empty());
        bi.write_all(b"ping-tcp-123").await.unwrap();
        let mut echoed = [0u8; 12];
        bi.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping-tcp-123");
    }

    // Test 3: Datagram v2 UDP session registration + datagram echo
    {
        let udp_sid = Uuid::new_v4();
        let (mut send, recv) = edge_conn.open_bi().await.unwrap();
        send.write_all(&RPC_STREAM_SIGNATURE).await.unwrap();
        let bi = QuicBiStream::new(
            send,
            recv,
            sing::Socksaddr::empty(),
            sing::Socksaddr::empty(),
            None,
        );
        let err_str = edge_call_register_udp_session(
            bi,
            udp_sid,
            Ipv4Addr::LOCALHOST,
            udp_origin_addr.port(),
        )
        .await;
        assert!(err_str.is_empty(), "register udp err: {err_str}");

        let mut dgram = b"hello-v2".to_vec();
        dgram.extend_from_slice(udp_sid.as_bytes());
        dgram.push(DatagramV2Type::Udp as u8);
        edge_conn.send_datagram(Bytes::from(dgram)).unwrap();

        let reply = tokio::time::timeout(Duration::from_secs(3), edge_conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply[reply.len() - 1], DatagramV2Type::Udp as u8);
        let reply_sid = Uuid::from_slice(&reply[reply.len() - 17..reply.len() - 1]).unwrap();
        assert_eq!(reply_sid, udp_sid);
        assert_eq!(&reply[..reply.len() - 17], b"udp-ack:hello-v2");
    }

    // Test 4: ICMPv4 TTL=1 -> Time Exceeded over Datagram v2
    {
        let mut icmp_echo = vec![0u8; 28];
        icmp_echo[0] = 0x45;
        icmp_echo[2..4].copy_from_slice(&28u16.to_be_bytes());
        icmp_echo[8] = 1; // TTL = 1 (expired!)
        icmp_echo[9] = 1; // ICMP
        icmp_echo[12..16].copy_from_slice(&[10, 0, 0, 1]);
        icmp_echo[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let ip_csum = sing_cloudflared::internet_checksum(&icmp_echo[..20], 0);
        icmp_echo[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        icmp_echo[20] = 8; // Echo Request
        icmp_echo[21] = 0;
        icmp_echo[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        icmp_echo[26..28].copy_from_slice(&1u16.to_be_bytes());
        let icmp_csum = sing_cloudflared::internet_checksum(&icmp_echo[20..], 0);
        icmp_echo[22..24].copy_from_slice(&icmp_csum.to_be_bytes());

        let mut dgram = icmp_echo;
        dgram.push(DatagramV2Type::Ip as u8);
        edge_conn.send_datagram(Bytes::from(dgram)).unwrap();

        let reply = tokio::time::timeout(Duration::from_secs(3), edge_conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply[reply.len() - 1], DatagramV2Type::Ip as u8);
        let parsed = parse_packet(&reply[..reply.len() - 1]).unwrap();
        assert_eq!(parsed.icmp_type, 11); // Time Exceeded
        assert_eq!(parsed.icmp_code, 0);
    }

    service.close().await;
    edge_endpoint.close(0u32.into(), b"done");
}

#[tokio::test]
async fn test_quic_tunnel_datagram_v3_bundled_echo() {
    let udp_origin = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_origin_addr = udp_origin.local_addr().unwrap();
    {
        let u = Arc::clone(&udp_origin);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = u.recv_from(&mut buf).await {
                let mut reply = b"v3-echo:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = u.send_to(&reply, peer).await;
            }
        });
    }

    let (server_tls, client_tls) = generate_test_tls(&[QUIC_EDGE_SNI], &[QUIC_EDGE_ALPN]);
    let quic_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from((*server_tls).clone()).unwrap();
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport_cfg = TransportConfig::default();
    transport_cfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    server_cfg.transport_config(Arc::new(transport_cfg));

    let edge_endpoint = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let edge_port = edge_endpoint.local_addr().unwrap().port();
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel::<quinn::Connection>();
    let (reg_tx, _reg_rx) = mpsc::unbounded_channel::<Uuid>();

    let edge_accept = edge_endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = edge_accept.accept().await {
            let conn = incoming.await.unwrap();
            let _ = conn_tx.send(conn.clone());
            let reg_tx_inner = reg_tx.clone();
            tokio::spawn(async move {
                if let Ok((send, recv)) = conn.accept_bi().await {
                    let bi = QuicBiStream::new(
                        send,
                        recv,
                        sing::Socksaddr::empty(),
                        sing::Socksaddr::empty(),
                        None,
                    );
                    spawn_mock_reg_server(bi, reg_tx_inner);
                }
            });
        }
    });

    let resolver = Arc::new(StaticResolver { port: edge_port });
    let service = Service::new(ServiceOptions {
        logger: Some(Arc::new(sing::StdLogger::default())),
        connection_dialer: Some(Arc::new(SystemDialer::default())),
        control_resolver: Some(resolver.clone()),
        tunnel_resolver: Some(resolver),
        token: make_test_token(Uuid::new_v4()),
        ha_connections: 1,
        protocol: PROTOCOL_QUIC.to_string(),
        datagram_version: DATAGRAM_VERSION_V3.to_string(),
        grace_period: Duration::from_millis(50),
        custom_edge_tls: Some(client_tls),
        ..Default::default()
    })
    .unwrap();

    service.start().await.unwrap();
    let edge_conn = tokio::time::timeout(Duration::from_secs(3), conn_rx.recv())
        .await
        .expect("timed out waiting for edge_conn")
        .unwrap();

    // Send V3 Registration with bundled payload (flag 0x04)
    let req_id: [u8; 16] = [0xaa; 16];
    let mut reg_pkt = Vec::new();
    reg_pkt.push(DatagramV3Type::Registration as u8);
    reg_pkt.push(0x04); // bundle flag, IPv4
    reg_pkt.extend_from_slice(&udp_origin_addr.port().to_be_bytes());
    reg_pkt.extend_from_slice(&30u16.to_be_bytes());
    reg_pkt.extend_from_slice(&req_id);
    reg_pkt.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    reg_pkt.extend_from_slice(b"hello-bundled");
    edge_conn.send_datagram(Bytes::from(reg_pkt)).unwrap();

    let mut saw_reg_ok = false;
    let mut saw_payload = false;
    for _ in 0..2 {
        let pkt = tokio::time::timeout(Duration::from_secs(3), edge_conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        match DatagramV3Type::from_u8(pkt[0]).unwrap() {
            DatagramV3Type::RegistrationResponse => {
                assert_eq!(pkt[1], 0x00); // V3_RESPONSE_OK
                assert_eq!(&pkt[2..18], &req_id);
                saw_reg_ok = true;
            }
            DatagramV3Type::Payload => {
                assert_eq!(&pkt[1..17], &req_id);
                assert_eq!(&pkt[17..], b"v3-echo:hello-bundled");
                saw_payload = true;
            }
            other => panic!("unexpected v3 datagram: {other:?}"),
        }
    }
    assert!(saw_reg_ok && saw_payload);
    service.close().await;
    edge_endpoint.close(0u32.into(), b"done");
}

#[tokio::test]
async fn test_reverse_http2_tunnel_and_socks5_ip_rules() {
    // Allowed TCP echo server
    let allowed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let allowed_addr = allowed_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = allowed_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });
    let blocked_port: u16 = if allowed_addr.port() == 65000 {
        65001
    } else {
        65000
    };

    // Mock Cloudflare Edge TCP+TLS server that speaks H2 CLIENT (`h2::client::handshake`)!
    let (server_tls, client_tls) = generate_test_tls(&[H2_EDGE_SNI], &[]);
    let acceptor = TlsAcceptor::from(server_tls);
    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_port = edge_listener.local_addr().unwrap().port();

    let (h2_tx, mut h2_rx) = mpsc::unbounded_channel::<h2::client::SendRequest<Bytes>>();
    let (reg_tx, mut reg_rx) = mpsc::unbounded_channel::<Uuid>();

    tokio::spawn(async move {
        let (tcp, _) = edge_listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let (mut send_req, h2_conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        // Edge opens `control-stream` on reverse H2 connection
        let ctrl_req = http::Request::builder()
            .method("POST")
            .uri("https://h2.cftunnel.com/control")
            .header(H2_HEADER_UPGRADE, H2_UPGRADE_CONTROL_STREAM)
            .body(())
            .unwrap();
        let (resp_fut, ctrl_send) = send_req.send_request(ctrl_req, false).unwrap();
        let _ = h2_tx.send(send_req);
        let ctrl_resp = resp_fut.await.unwrap();
        assert_eq!(ctrl_resp.status(), 200);
        let ctrl_recv = ctrl_resp.into_body();
        spawn_mock_reg_server(H2ClientBiStream::new(ctrl_recv, ctrl_send), reg_tx);
    });

    let tunnel_id = Uuid::new_v4();
    let resolver = Arc::new(StaticResolver { port: edge_port });
    let service = Service::new(ServiceOptions {
        logger: Some(Arc::new(sing::StdLogger::default())),
        connection_dialer: Some(Arc::new(SystemDialer::default())),
        control_resolver: Some(resolver.clone()),
        tunnel_resolver: Some(resolver),
        token: make_test_token(tunnel_id),
        ha_connections: 1,
        protocol: PROTOCOL_HTTP2.to_string(),
        grace_period: Duration::from_millis(50),
        custom_edge_tls: Some(client_tls),
        ..Default::default()
    })
    .unwrap();

    service.start().await.unwrap();
    assert_eq!(reg_rx.recv().await.unwrap(), tunnel_id);
    let mut edge_h2 = h2_rx.recv().await.unwrap();

    // Update configuration over H2 `update-configuration`
    let cfg_payload = serde_json::json!({
        "version": 3,
        "config": {
            "ingress": [
                {
                    "hostname": "socks.example.com",
                    "service": "socks-proxy",
                    "originRequest": {
                        "ipRules": [
                            {
                                "prefix": "127.0.0.1/32",
                                "ports": [allowed_addr.port()],
                                "allow": true
                            }
                        ]
                    }
                },
                {
                    "service": "http_status:204"
                }
            ]
        }
    });
    {
        let req = http::Request::builder()
            .method("POST")
            .uri("http://h2.cftunnel.com/_config")
            .header(H2_HEADER_UPGRADE, H2_UPGRADE_CONFIGURATION)
            .body(())
            .unwrap();
        let (rfut, mut send_body) = edge_h2.send_request(req, false).unwrap();
        send_body
            .send_data(Bytes::from(cfg_payload.to_string()), true)
            .unwrap();
        let resp = rfut.await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    // 1. H2 status catch-all check
    {
        let req = http::Request::builder()
            .method("GET")
            .uri("http://other.example.com/test")
            .header("host", "other.example.com")
            .body(())
            .unwrap();
        let (rfut, _) = edge_h2.send_request(req, true).unwrap();
        let resp = rfut.await.unwrap();
        assert_eq!(resp.status(), 204);
        assert_eq!(
            resp.headers()
                .get(H2_HEADER_RESPONSE_META)
                .unwrap()
                .to_str()
                .unwrap(),
            r#"{"src":"origin"}"#
        );
        assert!(resp.headers().contains_key(H2_HEADER_RESPONSE_USER));
    }

    // 2. H2 WebSocket `socks-proxy`: allowed port succeeds, blocked port returns rule failure (2)
    {
        let req = http::Request::builder()
            .method("GET")
            .uri("http://socks.example.com/")
            .header("host", "socks.example.com")
            .header(H2_HEADER_UPGRADE, H2_UPGRADE_WEBSOCKET)
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .unwrap();
        let (rfut, send_body) = edge_h2.send_request(req, false).unwrap();
        let resp = rfut.await.unwrap();
        assert_eq!(resp.status(), 200); // H2 converts 101 to 200
        let bi = H2ClientBiStream::new(resp.into_body(), send_body);
        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            bi,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;

        use futures::{SinkExt, StreamExt};
        // SOCKS5 auth + connect to allowed port
        ws.send(WsMessage::Binary(Bytes::from_static(&[5, 1, 0])))
            .await
            .unwrap();
        let auth_reply = match ws.next().await.unwrap().unwrap() {
            WsMessage::Binary(b) => b,
            other => panic!("expected binary, got {other:?}"),
        };
        assert_eq!(&auth_reply[..], &[5, 0]);

        let mut connect_req = vec![5, 1, 0, 1, 127, 0, 0, 1];
        connect_req.extend_from_slice(&allowed_addr.port().to_be_bytes());
        ws.send(WsMessage::Binary(Bytes::from(connect_req)))
            .await
            .unwrap();
        let socks_reply = match ws.next().await.unwrap().unwrap() {
            WsMessage::Binary(b) => b,
            other => panic!("expected binary, got {other:?}"),
        };
        assert_eq!(socks_reply[1], 0); // SOCKS_REPLY_SUCCESS

        ws.send(WsMessage::Binary(Bytes::from_static(b"socks-over-ws")))
            .await
            .unwrap();
        let echoed = match ws.next().await.unwrap().unwrap() {
            WsMessage::Binary(b) => b,
            other => panic!("expected binary, got {other:?}"),
        };
        assert_eq!(&echoed[..], b"socks-over-ws");
    }

    // Blocked port check
    {
        let req = http::Request::builder()
            .method("GET")
            .uri("http://socks.example.com/")
            .header("host", "socks.example.com")
            .header(H2_HEADER_UPGRADE, H2_UPGRADE_WEBSOCKET)
            .body(())
            .unwrap();
        let (rfut, send_body) = edge_h2.send_request(req, false).unwrap();
        let resp = rfut.await.unwrap();
        let bi = H2ClientBiStream::new(resp.into_body(), send_body);
        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            bi,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        use futures::{SinkExt, StreamExt};
        ws.send(WsMessage::Binary(Bytes::from_static(&[5, 1, 0])))
            .await
            .unwrap();
        let _ = ws.next().await.unwrap().unwrap();

        let mut connect_req = vec![5, 1, 0, 1, 127, 0, 0, 1];
        connect_req.extend_from_slice(&blocked_port.to_be_bytes());
        ws.send(WsMessage::Binary(Bytes::from(connect_req)))
            .await
            .unwrap();
        let socks_reply = match ws.next().await.unwrap().unwrap() {
            WsMessage::Binary(b) => b,
            other => panic!("expected binary, got {other:?}"),
        };
        assert_eq!(socks_reply[1], 2); // SOCKS_REPLY_RULE_FAILURE
    }

    let _ = EdgeAddr::from_ip_port(IpAddr::V4(Ipv4Addr::LOCALHOST), edge_port);
    let _ = Credentials {
        account_tag: "a".to_string(),
        tunnel_secret: vec![1],
        tunnel_id,
        endpoint: String::new(),
    };
    let _ = PROTOCOL_VERSION;
    let _ = Service::socks_policy_for_testing(&[IpRule {
        prefix: "127.0.0.1/32".to_string(),
        ports: vec![80],
        allow: true,
    }])
    .unwrap();

    service.close().await;
}

struct H2ClientBiStream {
    recv: h2::RecvStream,
    read_buf: Bytes,
    send: h2::SendStream<Bytes>,
}

impl H2ClientBiStream {
    fn new(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self {
            recv,
            read_buf: Bytes::new(),
            send,
        }
    }
}

impl tokio::io::AsyncRead for H2ClientBiStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use bytes::Buf;
        use std::task::Poll;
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
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl tokio::io::AsyncWrite for H2ClientBiStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                let n = buf.len().min(cap).max(1);
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        std::task::Poll::Ready(Ok(()))
    }
}
