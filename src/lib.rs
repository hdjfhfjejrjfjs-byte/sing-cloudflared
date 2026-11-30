#![forbid(unsafe_code)]

//! `sing-cloudflared`: Pure-Rust Tokio async Cloudflare Tunnel (Argo Tunnel) client & service
//! for `hiddify-sing-box`.
//!
//! Provides:
//! - Token & locally-managed `Credentials` parsing plus `request_quick_tunnel` (`trycloudflare.com`).
//! - Cap'n Proto `RegistrationServer`, `SessionManager`, and `ConfigurationManager` RPC client & server
//!   plus QUIC `ConnectRequest` / `ConnectResponse` metadata streams.
//! - Edge SRV discovery (custom `Resolver` or DNS-over-TLS `1.1.1.1:853`), dual-stack `EdgeAddrPool`
//!   with IPv6->IPv4 failover, and TXT `FeatureSelector` (`dv3_2` rollout hashing).
//! - QUIC (`quinn` `quic.cftunnel.com` ALPN `argotunnel`) and reverse HTTP/2 (`h2.cftunnel.com`)
//!   edge connections with HA supervisor, exponential jitter backoff, and QUIC->HTTP/2 fallback.
//! - Datagram v2 (`[payload || 16B UUID || type]`) and Datagram v3 (`Registration` / `Payload` / `Icmp`
//!   with zero-downtime HA sender migration) plus IPv4/IPv6 ICMP Echo & TTL-Exceeded bridge.
//! - Ingress `ConfigManager` hot-reloading, Cloudflare Access `Cf-Access-Jwt-Assertion` RS256/ES256
//!   JWKS verification, HTTP/HTTPS/HTTP2/Unix/WebSocket origins, `bastion`, and `socks-proxy` with
//!   `IpRulePolicy`.

pub mod access;
pub mod config;
pub mod datagram;
pub mod discovery;
pub mod dispatch;
pub mod error;
pub mod icmp;
pub mod protocol;
pub mod quick_tunnel;
pub mod service;
pub mod transport;
pub mod tunnelrpc;

pub use access::{
    ACCESS_JWT_ASSERTION_HEADER, AccessValidatorCache, DialerJwksFetcher, JwkKey, JwksDocument,
    JwksFetcher, OidcAccessValidator, access_issuer_url, access_token_audience_allowed,
};
pub use config::{
    AccessConfig, CompiledIngressRule, ConfigManager, IpRule, IpRulePolicy, LocalIngressRule,
    OriginRequestConfig, ResolvedService, ResolvedServiceKind, RuntimeConfig, UpdateResult,
    WarpRoutingConfig,
};
pub use datagram::{
    DatagramV2Muxer, DatagramV3Muxer, DatagramV3SessionManager, FlowLimiter, MuxerContext,
    UdpSession, V3RegistrationState, V3Session,
};
pub use discovery::{
    EdgeAddr, EdgeAddrPool, FeatureSelector, Resolver, SrvRecord, discover_edge,
    resolve_remote_datagram_version,
};
pub use dispatch::RequestDispatcher;
pub use error::{CloudflaredError, Result};
pub use icmp::{
    FlowKey, IcmpBridge, IcmpPort, IcmpReturnSink, IcmpRouteHandler, PacketInfo, ReplyWriter,
    RequestKey, TraceContext, WireVersion, build_ttl_exceeded_packet, internet_checksum,
    parse_packet,
};
pub use protocol::{
    ConnectRequest, ConnectResponse, ConnectResponseWriter, ConnectionType, Credentials,
    DATAGRAM_VERSION_V3, DEFAULT_DATAGRAM_VERSION, DatagramSender, DatagramV2Type, DatagramV3Type,
    Metadata, RegistrationClientInfo, RegistrationConnectionOptions, RegistrationResult, RequestId,
    StreamType, TunnelAuth, TunnelToken, parse_token,
};
pub use quick_tunnel::{QuickTunnel, request_quick_tunnel, request_quick_tunnel_from_url};
pub use service::{LocallyManagedOptions, RenewCredentialsFn, Service, ServiceOptions};
pub use transport::{
    AsyncReadWrite, BoxReadWrite, FEATURE_POST_QUANTUM, H2_EDGE_SNI, Http2Connection,
    Http2TunnelHandler, PROTOCOL_H2MUX, PROTOCOL_HTTP2, PROTOCOL_QUIC, ProtocolSelector,
    QUIC_EDGE_ALPN, QUIC_EDGE_SNI, QuicConnection, TunnelStreamHandler,
    cloudflare_root_cert_store, cloudflare_root_tls_config, normalize_protocol,
};
pub use tunnelrpc::{
    CONFIGURATION_MANAGER_INTERFACE_ID, CloudflaredRpcHandler, REGISTRATION_SERVER_INTERFACE_ID,
    RegistrationClient, SESSION_MANAGER_INTERFACE_ID, build_connection_options,
    build_mock_registration_response, default_features, serve_rpc_stream,
    unregister_udp_session_over_stream, validate_registration_result,
};
