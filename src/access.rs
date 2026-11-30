use crate::config::AccessConfig;
use crate::error::{CloudflaredError, Result};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::HeaderMap;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use p256::ecdsa::signature::Verifier as EcdsaVerifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::elliptic_curve::sec1::FromEncodedPoint;
use parking_lot::RwLock;
use rsa::BigUint;
use rsa::RsaPublicKey;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use sha2::Sha256;
use sing::{CancelToken, Dialer, Socksaddr};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio_rustls::TlsConnector;
use url::Url;

pub const ACCESS_JWT_ASSERTION_HEADER: &str = "Cf-Access-Jwt-Assertion";
const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

pub fn access_issuer_url(team_name: &str, environment: &str) -> String {
    if environment.eq_ignore_ascii_case("fed") || environment.eq_ignore_ascii_case("fips") {
        format!("https://{team_name}.fed.cloudflareaccess.com")
    } else {
        format!("https://{team_name}.cloudflareaccess.com")
    }
}

pub fn access_token_audience_allowed(token_aud: &[String], configured_aud_tags: &[String]) -> bool {
    token_aud
        .iter()
        .any(|t| configured_aud_tags.iter().any(|c| c == t))
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwksDocument {
    #[serde(default)]
    pub keys: Vec<JwkKey>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwkKey {
    #[serde(default)]
    pub kid: String,
    #[serde(default)]
    pub kty: String,
    #[serde(default)]
    pub alg: String,
    #[serde(default)]
    pub n: String,
    #[serde(default)]
    pub e: String,
    #[serde(default)]
    pub crv: String,
    #[serde(default)]
    pub x: String,
    #[serde(default)]
    pub y: String,
}

#[derive(Deserialize)]
struct JwtHeader {
    #[serde(default)]
    alg: String,
    #[serde(default)]
    kid: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum JwtAud {
    Single(String),
    Multiple(Vec<String>),
}

impl JwtAud {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::Single(s) => vec![s],
            Self::Multiple(v) => v,
        }
    }
}

#[derive(Deserialize)]
struct JwtClaims {
    #[serde(default)]
    iss: String,
    aud: Option<JwtAud>,
    exp: Option<u64>,
    nbf: Option<u64>,
}

#[async_trait]
pub trait JwksFetcher: Send + Sync {
    async fn fetch_jwks(&self, certs_url: &str) -> Result<JwksDocument>;
}

pub struct DialerJwksFetcher {
    dialer: Arc<dyn Dialer>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl DialerJwksFetcher {
    pub fn new(dialer: Arc<dyn Dialer>) -> Self {
        Self {
            dialer,
            tls_config: None,
        }
    }

    pub fn with_tls_config(dialer: Arc<dyn Dialer>, tls_config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            dialer,
            tls_config: Some(tls_config),
        }
    }
}

#[async_trait]
impl JwksFetcher for DialerJwksFetcher {
    async fn fetch_jwks(&self, certs_url: &str) -> Result<JwksDocument> {
        let parsed = Url::parse(certs_url)?;
        let host = parsed
            .host_str()
            .ok_or_else(|| CloudflaredError::Access("missing host in certs URL".to_string()))?;
        let is_https = parsed.scheme() == "https";
        let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
        let dest = Socksaddr::from_host_port(host, port);

        let raw = tokio::time::timeout(JWKS_FETCH_TIMEOUT, async {
            let cancel = CancelToken::new();
            let stream = self.dialer.dial_stream(&cancel, &dest).await?;
            let path_and_query = match parsed.query() {
                Some(q) => format!("{}?{}", parsed.path(), q),
                None => parsed.path().to_string(),
            };
            let req = http::Request::builder()
                .method(http::Method::GET)
                .uri(path_and_query)
                .header(http::header::HOST, host)
                .body(Empty::<Bytes>::new())?;

            let resp = if is_https {
                let tls_cfg = match &self.tls_config {
                    Some(cfg) => Arc::clone(cfg),
                    None => Arc::new(crate::transport::cloudflare_root_tls_config(host, &[])?),
                };
                let connector = TlsConnector::from(tls_cfg);
                let sni = ServerName::try_from(host.to_string())
                    .map_err(|e| CloudflaredError::Access(format!("invalid JWKS SNI: {e}")))?;
                let tls_stream = connector.connect(sni, stream).await?;
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                        .await
                        .map_err(|e| CloudflaredError::Access(format!("JWKS HTTP handshake: {e}")))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender
                    .send_request(req)
                    .await
                    .map_err(|e| CloudflaredError::Access(format!("JWKS HTTP request: {e}")))?
            } else {
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|e| CloudflaredError::Access(format!("JWKS HTTP handshake: {e}")))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender
                    .send_request(req)
                    .await
                    .map_err(|e| CloudflaredError::Access(format!("JWKS HTTP request: {e}")))?
            };

            if !resp.status().is_success() {
                return Err(CloudflaredError::Access(format!(
                    "JWKS endpoint returned status {}",
                    resp.status()
                )));
            }
            let collected = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| CloudflaredError::Access(format!("read JWKS body: {e}")))?
                .to_bytes();
            Ok::<Bytes, CloudflaredError>(collected)
        })
        .await
        .map_err(|_| CloudflaredError::Access("JWKS fetch timed out".to_string()))??;

        Ok(serde_json::from_slice(&raw)?)
    }
}

pub struct OidcAccessValidator {
    issuer_url: String,
    certs_url: String,
    aud_tags: Vec<String>,
    fetcher: Arc<dyn JwksFetcher>,
    cached_jwks: RwLock<Option<(Instant, JwksDocument)>>,
}

impl OidcAccessValidator {
    pub fn new(access: &AccessConfig, fetcher: Arc<dyn JwksFetcher>) -> Self {
        let issuer_url = access_issuer_url(&access.team_name, &access.environment);
        let certs_url = format!("{issuer_url}/cdn-cgi/access/certs");
        Self {
            issuer_url,
            certs_url,
            aud_tags: access.aud_tag.clone(),
            fetcher,
            cached_jwks: RwLock::new(None),
        }
    }

    pub fn with_override_issuer(
        issuer_url: String,
        certs_url: String,
        aud_tags: Vec<String>,
        fetcher: Arc<dyn JwksFetcher>,
    ) -> Self {
        Self {
            issuer_url,
            certs_url,
            aud_tags,
            fetcher,
            cached_jwks: RwLock::new(None),
        }
    }

    pub async fn validate_headers(&self, headers: &HeaderMap) -> Result<()> {
        let jwt = headers
            .get(ACCESS_JWT_ASSERTION_HEADER)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CloudflaredError::Access("missing access jwt assertion".to_string()))?;
        self.verify_jwt(jwt).await
    }

    pub async fn verify_jwt(&self, token: &str) -> Result<()> {
        let mut parts = token.split('.');
        let (Some(hdr_b64), Some(claims_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(CloudflaredError::Access("malformed JWT format".to_string()));
        };

        let header: JwtHeader = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(hdr_b64)
                .map_err(|e| CloudflaredError::Access(format!("decode JWT header: {e}")))?,
        )
        .map_err(|e| CloudflaredError::Access(format!("parse JWT header: {e}")))?;

        let claims: JwtClaims = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(claims_b64)
                .map_err(|e| CloudflaredError::Access(format!("decode JWT claims: {e}")))?,
        )
        .map_err(|e| CloudflaredError::Access(format!("parse JWT claims: {e}")))?;

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|e| CloudflaredError::Access(format!("decode JWT signature: {e}")))?;

        if claims.iss.trim_end_matches('/') != self.issuer_url.trim_end_matches('/') {
            return Err(CloudflaredError::Access(format!(
                "JWT issuer mismatch: got {}, expected {}",
                claims.iss, self.issuer_url
            )));
        }

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Some(exp) = claims.exp
            && now_secs >= exp
        {
            return Err(CloudflaredError::Access("JWT has expired".to_string()));
        }
        if let Some(nbf) = claims.nbf
            && now_secs + 60 < nbf
        {
            return Err(CloudflaredError::Access("JWT is not valid yet".to_string()));
        }

        let signing_input = format!("{hdr_b64}.{claims_b64}");
        let jwks = self.load_jwks(false).await?;
        if self
            .verify_with_jwks(&jwks, &header, signing_input.as_bytes(), &sig_bytes)
            .is_err()
        {
            let refreshed = self.load_jwks(true).await?;
            self.verify_with_jwks(&refreshed, &header, signing_input.as_bytes(), &sig_bytes)?;
        }

        let aud_list = claims.aud.map(JwtAud::into_vec).unwrap_or_default();
        if !access_token_audience_allowed(&aud_list, &self.aud_tags) {
            return Err(CloudflaredError::Access(
                "access token audience does not match configured aud_tag".to_string(),
            ));
        }
        Ok(())
    }

    async fn load_jwks(&self, force_refresh: bool) -> Result<JwksDocument> {
        if !force_refresh
            && let Some((ts, doc)) = self.cached_jwks.read().clone()
            && ts.elapsed() < JWKS_CACHE_TTL
        {
            return Ok(doc);
        }
        let doc = self.fetcher.fetch_jwks(&self.certs_url).await?;
        *self.cached_jwks.write() = Some((Instant::now(), doc.clone()));
        Ok(doc)
    }

    fn verify_with_jwks(
        &self,
        jwks: &JwksDocument,
        header: &JwtHeader,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        for key in &jwks.keys {
            if !header.kid.is_empty() && !key.kid.is_empty() && key.kid != header.kid {
                continue;
            }
            if verify_jwk_signature(key, &header.alg, signing_input, signature).is_ok() {
                return Ok(());
            }
        }
        Err(CloudflaredError::Access(
            "failed to verify JWT signature against JWKS".to_string(),
        ))
    }
}

fn verify_jwk_signature(
    key: &JwkKey,
    alg: &str,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<()> {
    match alg {
        "RS256" if key.kty == "RSA" => {
            let n = BigUint::from_bytes_be(
                &URL_SAFE_NO_PAD
                    .decode(&key.n)
                    .map_err(|e| CloudflaredError::Access(format!("decode RSA n: {e}")))?,
            );
            let e = BigUint::from_bytes_be(
                &URL_SAFE_NO_PAD
                    .decode(&key.e)
                    .map_err(|e| CloudflaredError::Access(format!("decode RSA e: {e}")))?,
            );
            let pub_key = RsaPublicKey::new(n, e)
                .map_err(|e| CloudflaredError::Access(format!("construct RSA key: {e}")))?;
            let verifying_key = RsaVerifyingKey::<Sha256>::new(pub_key);
            let sig = RsaSignature::try_from(signature)
                .map_err(|e| CloudflaredError::Access(format!("parse RSA signature: {e}")))?;
            use rsa::signature::Verifier;
            verifying_key
                .verify(signing_input, &sig)
                .map_err(|e| CloudflaredError::Access(format!("RSA verify failed: {e}")))
        }
        "ES256" if key.kty == "EC" && (key.crv.is_empty() || key.crv == "P-256") => {
            let x = URL_SAFE_NO_PAD
                .decode(&key.x)
                .map_err(|e| CloudflaredError::Access(format!("decode EC x: {e}")))?;
            let y = URL_SAFE_NO_PAD
                .decode(&key.y)
                .map_err(|e| CloudflaredError::Access(format!("decode EC y: {e}")))?;
            let encoded = p256::EncodedPoint::from_affine_coordinates(
                x.as_slice().into(),
                y.as_slice().into(),
                false,
            );
            let opt: Option<p256::PublicKey> = p256::PublicKey::from_encoded_point(&encoded).into();
            let pub_key =
                opt.ok_or_else(|| CloudflaredError::Access("invalid P-256 point".to_string()))?;
            let verifying_key = P256VerifyingKey::from(pub_key);
            let sig = P256Signature::from_slice(signature)
                .map_err(|e| CloudflaredError::Access(format!("parse ES256 signature: {e}")))?;
            verifying_key
                .verify(signing_input, &sig)
                .map_err(|e| CloudflaredError::Access(format!("ES256 verify failed: {e}")))
        }
        _ => Err(CloudflaredError::Access(format!(
            "unsupported JWT alg/kty: {alg}/{}",
            key.kty
        ))),
    }
}

pub struct AccessValidatorCache {
    fetcher: Arc<dyn JwksFetcher>,
    values: RwLock<HashMap<String, Arc<OidcAccessValidator>>>,
}

impl AccessValidatorCache {
    pub fn new(dialer: Arc<dyn Dialer>) -> Self {
        Self {
            fetcher: Arc::new(DialerJwksFetcher::new(dialer)),
            values: RwLock::new(HashMap::new()),
        }
    }

    pub fn with_fetcher(fetcher: Arc<dyn JwksFetcher>) -> Self {
        Self {
            fetcher,
            values: RwLock::new(HashMap::new()),
        }
    }

    pub fn get(&self, access: &AccessConfig) -> Arc<OidcAccessValidator> {
        let key = format!(
            "{}|{}|{}",
            access.team_name,
            access.environment,
            access.aud_tag.join(",")
        );
        if let Some(existing) = self.values.read().get(&key).cloned() {
            return existing;
        }
        let validator = Arc::new(OidcAccessValidator::new(access, Arc::clone(&self.fetcher)));
        let mut guard = self.values.write();
        guard
            .entry(key)
            .or_insert_with(|| Arc::clone(&validator))
            .clone()
    }
}
