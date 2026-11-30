use crate::error::{CloudflaredError, Result};
use crate::protocol::{Credentials, serde_base64_bytes};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sing::{CancelToken, Dialer, Socksaddr, SystemDialer};
use std::sync::Arc;
use std::time::Duration;
use tokio_rustls::TlsConnector;
use url::Url;
use uuid::Uuid;

pub const QUICK_TUNNEL_SERVICE_URL: &str = "https://api.trycloudflare.com/tunnel";
pub const QUICK_TUNNEL_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickTunnel {
    #[serde(default)]
    pub id: Uuid,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub account_tag: String,
    #[serde(default, with = "serde_base64_bytes")]
    pub secret: Vec<u8>,
}

impl QuickTunnel {
    pub fn credentials(&self) -> Credentials {
        Credentials {
            account_tag: self.account_tag.clone(),
            tunnel_secret: self.secret.clone(),
            tunnel_id: self.id,
            endpoint: String::new(),
        }
    }
}

#[derive(Deserialize)]
struct QuickTunnelEnvelope {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    result: Option<QuickTunnel>,
    #[serde(default)]
    errors: Vec<QuickTunnelApiError>,
}

#[derive(Deserialize)]
struct QuickTunnelApiError {
    #[serde(default)]
    code: i32,
    #[serde(default)]
    message: String,
}

pub async fn request_quick_tunnel(
    dialer: Option<&dyn Dialer>,
    user_agent: &str,
) -> Result<QuickTunnel> {
    request_quick_tunnel_from_url(QUICK_TUNNEL_SERVICE_URL, dialer, user_agent, None).await
}

pub async fn request_quick_tunnel_from_url(
    endpoint_url: &str,
    dialer: Option<&dyn Dialer>,
    user_agent: &str,
    custom_tls: Option<Arc<rustls::ClientConfig>>,
) -> Result<QuickTunnel> {
    let sys_dialer = SystemDialer::default();
    let active_dialer: &dyn Dialer = dialer.unwrap_or(&sys_dialer);

    let parsed = Url::parse(endpoint_url)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| CloudflaredError::Protocol("quick tunnel URL missing host".to_string()))?;
    let is_https = parsed.scheme() == "https";
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let dest = Socksaddr::from_host_port(host, port);

    let (status, body) = tokio::time::timeout(QUICK_TUNNEL_TIMEOUT, async {
        let cancel = CancelToken::new();
        let stream = active_dialer.dial_stream(&cancel, &dest).await?;
        let uri_path = match parsed.query() {
            Some(q) => format!("{}?{}", parsed.path(), q),
            None => parsed.path().to_string(),
        };
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri_path)
            .header(http::header::HOST, host)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::USER_AGENT, user_agent)
            .body(Empty::<Bytes>::new())?;

        let resp = if is_https {
            let tls_cfg = match custom_tls {
                Some(cfg) => cfg,
                None => Arc::new(crate::transport::cloudflare_root_tls_config(host, &[])?),
            };
            let connector = TlsConnector::from(tls_cfg);
            let sni = ServerName::try_from(host.to_string())
                .map_err(|e| CloudflaredError::Protocol(format!("invalid quick tunnel SNI: {e}")))?;
            let tls_stream = connector.connect(sni, stream).await?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|e| CloudflaredError::Other(format!("quick tunnel handshake: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| CloudflaredError::Other(format!("request quick tunnel: {e}")))?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| CloudflaredError::Other(format!("quick tunnel handshake: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| CloudflaredError::Other(format!("request quick tunnel: {e}")))?
        };

        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| CloudflaredError::Other(format!("read quick tunnel body: {e}")))?
            .to_bytes();
        let capped = if bytes.len() > (1 << 20) {
            bytes.slice(..(1 << 20))
        } else {
            bytes
        };
        Ok::<(http::StatusCode, Bytes), CloudflaredError>((status, capped))
    })
    .await
    .map_err(|_| {
        CloudflaredError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "request quick tunnel timed out",
        ))
    })??;

    let decoded: QuickTunnelEnvelope = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            if status != http::StatusCode::OK {
                return Err(CloudflaredError::Other(format!(
                    "request quick tunnel: {status}"
                )));
            }
            return Err(CloudflaredError::Json(e));
        }
    };

    if !decoded.success || !decoded.errors.is_empty() {
        let msgs: Vec<String> = decoded
            .errors
            .into_iter()
            .map(|item| format!("[{}] {}", item.code, item.message))
            .collect();
        return Err(CloudflaredError::Other(format!(
            "request quick tunnel: {status}: {}",
            msgs.join("; ")
        )));
    }

    let Some(tunnel) = decoded.result else {
        return Err(CloudflaredError::Other(
            "request quick tunnel: incomplete response".to_string(),
        ));
    };
    if tunnel.id.is_nil() || tunnel.hostname.is_empty() {
        return Err(CloudflaredError::Other(
            "request quick tunnel: incomplete response".to_string(),
        ));
    }
    Ok(tunnel)
}
