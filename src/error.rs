use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CloudflaredError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("capnp error: {0}")]
    Capnp(#[from] capnp::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("url parse error: {0}")]
    Url(#[from] url::ParseError),

    #[error("http error: {0}")]
    Http(#[from] http::Error),

    #[error("cloudflared only supports remote-managed tunnels")]
    NonRemoteManagedTunnelUnsupported,

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("{0}")]
    PermanentRegistration(String),

    #[error("{err}")]
    RetryableRegistration { err: String, delay: Duration },

    #[error("too many active flows")]
    TooManyActiveFlows,

    #[error("quic broken: {0}")]
    QuicBroken(String),

    #[error("{0}")]
    Protocol(String),

    #[error("{0}")]
    Config(String),

    #[error("{0}")]
    Access(String),

    #[error("{0}")]
    Other(String),
}

impl CloudflaredError {
    pub fn is_permanent_registration(&self) -> bool {
        matches!(self, Self::PermanentRegistration(_))
    }

    pub fn is_non_remote_managed(&self) -> bool {
        matches!(self, Self::NonRemoteManagedTunnelUnsupported)
    }

    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Self::Unauthorized(_))
    }

    pub fn retry_delay(&self) -> Option<Duration> {
        match self {
            Self::RetryableRegistration { delay, .. } if !delay.is_zero() => Some(*delay),
            _ => None,
        }
    }

    pub fn is_quic_broken(&self) -> bool {
        matches!(self, Self::QuicBroken(_))
    }
}

pub type Result<T> = std::result::Result<T, CloudflaredError>;
