use crate::error::{CloudflaredError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sing::{SocksHost, Socksaddr};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::RwLock;
use std::time::Duration;
use url::Url;

pub const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_TLS_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_TCP_KEEP_ALIVE: Duration = Duration::from_secs(30);
pub const DEFAULT_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(90);
pub const DEFAULT_KEEP_ALIVE_CONNECTIONS: usize = 100;
pub const DEFAULT_PROXY_ADDRESS: &str = "127.0.0.1";
pub const DEFAULT_WARP_ROUTING_CONNECT_TIME: Duration = Duration::from_secs(5);
pub const DEFAULT_WARP_ROUTING_TCP_KEEP_ALIVE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolvedServiceKind {
    Http,
    Stream,
    Status,
    Unix,
    UnixTls,
    Bastion,
    SocksProxy,
}

#[derive(Debug, Clone)]
pub struct ResolvedService {
    pub kind: ResolvedServiceKind,
    pub service: String,
    pub destination: Option<Socksaddr>,
    pub stream_has_port: bool,
    pub base_url: Option<Url>,
    pub unix_path: String,
    pub status_code: u16,
    pub socks_policy: Option<IpRulePolicy>,
    pub origin_request: OriginRequestConfig,
}

impl ResolvedService {
    pub fn router_controlled(&self) -> bool {
        matches!(self.kind, ResolvedServiceKind::Http | ResolvedServiceKind::Stream)
    }

    pub fn build_request_url(&self, request_url: &str) -> Result<String> {
        match self.kind {
            ResolvedServiceKind::Http | ResolvedServiceKind::Unix | ResolvedServiceKind::UnixTls => {
                let parsed = Url::parse(request_url)?;
                let mut origin = self
                    .base_url
                    .clone()
                    .ok_or_else(|| CloudflaredError::Config("missing base URL".to_string()))?;
                origin.set_path(parsed.path());
                origin.set_query(parsed.query());
                origin.set_fragment(parsed.fragment());
                Ok(origin.to_string())
            }
            _ => Ok(request_url.to_string()),
        }
    }
}

pub fn canonicalize_http_origin_url(parsed: &Url) -> Url {
    let mut canonical = parsed.clone();
    match canonical.scheme() {
        "ws" => {
            let _ = canonical.set_scheme("http");
        }
        "wss" => {
            let _ = canonical.set_scheme("https");
        }
        _ => {}
    }
    canonical
}

pub fn is_http_service_scheme(scheme: &str) -> bool {
    matches!(scheme, "http" | "https" | "ws" | "wss")
}

#[derive(Debug, Clone)]
pub struct CompiledIngressRule {
    pub hostname: String,
    pub punycode_hostname: String,
    pub path: Option<Regex>,
    pub service: ResolvedService,
}

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub ingress: Vec<CompiledIngressRule>,
    pub origin_request: OriginRequestConfig,
    pub warp_routing: WarpRoutingConfig,
}

impl RuntimeConfig {
    pub fn resolve(&self, hostname: &str, path: &str) -> Option<ResolvedService> {
        let host = strip_port(hostname);
        for rule in &self.ingress {
            if match_ingress_rule(rule, host, path) {
                return Some(rule.service.clone());
            }
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginRequestConfig {
    pub connect_timeout: Duration,
    pub tls_timeout: Duration,
    pub tcp_keep_alive: Duration,
    pub no_happy_eyeballs: bool,
    pub keep_alive_timeout: Duration,
    pub keep_alive_connections: usize,
    pub http_host_header: String,
    pub origin_server_name: String,
    pub match_sni_to_host: bool,
    pub ca_pool: String,
    pub no_tls_verify: bool,
    pub disable_chunked_encoding: bool,
    pub bastion_mode: bool,
    pub proxy_address: String,
    pub proxy_port: u16,
    pub proxy_type: String,
    pub ip_rules: Vec<IpRule>,
    pub http2_origin: bool,
    pub access: AccessConfig,
}

impl Default for OriginRequestConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_HTTP_CONNECT_TIMEOUT,
            tls_timeout: DEFAULT_TLS_TIMEOUT,
            tcp_keep_alive: DEFAULT_TCP_KEEP_ALIVE,
            no_happy_eyeballs: false,
            keep_alive_timeout: DEFAULT_KEEP_ALIVE_TIMEOUT,
            keep_alive_connections: DEFAULT_KEEP_ALIVE_CONNECTIONS,
            http_host_header: String::new(),
            origin_server_name: String::new(),
            match_sni_to_host: false,
            ca_pool: String::new(),
            no_tls_verify: false,
            disable_chunked_encoding: false,
            bastion_mode: false,
            proxy_address: DEFAULT_PROXY_ADDRESS.to_string(),
            proxy_port: 0,
            proxy_type: String::new(),
            ip_rules: Vec::new(),
            http2_origin: false,
            access: AccessConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessConfig {
    pub required: bool,
    pub team_name: String,
    pub aud_tag: Vec<String>,
    pub environment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpRule {
    pub prefix: String,
    pub ports: Vec<u16>,
    pub allow: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarpRoutingConfig {
    pub connect_timeout: Duration,
    pub max_active_flows: u64,
    pub tcp_keep_alive: Duration,
}

impl Default for WarpRoutingConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_WARP_ROUTING_CONNECT_TIME,
            max_active_flows: 0,
            tcp_keep_alive: DEFAULT_WARP_ROUTING_TCP_KEEP_ALIVE,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UpdateResult {
    pub last_applied_version: i32,
    pub err: Option<String>,
}

pub struct ConfigManager {
    inner: RwLock<(i32, RuntimeConfig)>,
}

impl ConfigManager {
    pub fn new() -> Result<Self> {
        let cfg = default_runtime_config()?;
        Ok(Self {
            inner: RwLock::new((-1, cfg)),
        })
    }

    pub fn new_local(service: &str) -> Result<Self> {
        let mut cfg = default_runtime_config()?;
        cfg.ingress = compile_ingress_rules(
            &cfg.origin_request,
            &[LocalIngressRule {
                hostname: String::new(),
                path: String::new(),
                service: service.to_string(),
                origin_request: cfg.origin_request.clone(),
            }],
        )?;
        Ok(Self {
            inner: RwLock::new((-1, cfg)),
        })
    }

    pub fn snapshot(&self) -> RuntimeConfig {
        self.inner.read().expect("config lock").1.clone()
    }

    pub fn current_version(&self) -> i32 {
        self.inner.read().expect("config lock").0
    }

    pub fn apply(&self, version: i32, raw: &[u8]) -> UpdateResult {
        let mut guard = self.inner.write().expect("config lock");
        if version <= guard.0 {
            return UpdateResult {
                last_applied_version: guard.0,
                err: None,
            };
        }
        match build_remote_runtime_config(raw) {
            Ok(cfg) => {
                guard.0 = version;
                guard.1 = cfg;
                UpdateResult {
                    last_applied_version: version,
                    err: None,
                }
            }
            Err(err) => UpdateResult {
                last_applied_version: guard.0,
                err: Some(err.to_string()),
            },
        }
    }

    pub fn resolve(&self, hostname: &str, path: &str) -> Option<ResolvedService> {
        self.inner
            .read()
            .expect("config lock")
            .1
            .resolve(hostname, path)
    }
}

#[derive(Debug, Clone)]
pub struct LocalIngressRule {
    pub hostname: String,
    pub path: String,
    pub service: String,
    pub origin_request: OriginRequestConfig,
}

#[derive(Debug, Default, Deserialize)]
pub struct RemoteConfigJson {
    #[serde(rename = "originRequest", default)]
    pub origin_request: RemoteOriginRequestJson,
    #[serde(default)]
    pub ingress: Vec<RemoteIngressRuleJson>,
    #[serde(rename = "warp-routing", default)]
    pub warp_routing: RemoteWarpRoutingJson,
}

#[derive(Debug, Default, Deserialize)]
pub struct RemoteIngressRuleJson {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub service: String,
    #[serde(rename = "originRequest", default)]
    pub origin_request: RemoteOriginRequestJson,
}

#[derive(Debug, Default, Deserialize)]
pub struct RemoteOriginRequestJson {
    #[serde(rename = "connectTimeout", default)]
    pub connect_timeout: i64,
    #[serde(rename = "tlsTimeout", default)]
    pub tls_timeout: i64,
    #[serde(rename = "tcpKeepAlive", default)]
    pub tcp_keep_alive: i64,
    #[serde(rename = "noHappyEyeballs")]
    pub no_happy_eyeballs: Option<bool>,
    #[serde(rename = "keepAliveTimeout", default)]
    pub keep_alive_timeout: i64,
    #[serde(rename = "keepAliveConnections")]
    pub keep_alive_connections: Option<usize>,
    #[serde(rename = "httpHostHeader", default)]
    pub http_host_header: String,
    #[serde(rename = "originServerName", default)]
    pub origin_server_name: String,
    #[serde(rename = "matchSNIToHost")]
    pub match_sni_to_host: Option<bool>,
    #[serde(rename = "caPool", default)]
    pub ca_pool: String,
    #[serde(rename = "noTLSVerify")]
    pub no_tls_verify: Option<bool>,
    #[serde(rename = "disableChunkedEncoding")]
    pub disable_chunked_encoding: Option<bool>,
    #[serde(rename = "bastionMode")]
    pub bastion_mode: Option<bool>,
    #[serde(rename = "proxyAddress", default)]
    pub proxy_address: String,
    #[serde(rename = "proxyPort")]
    pub proxy_port: Option<u16>,
    #[serde(rename = "proxyType", default)]
    pub proxy_type: String,
    #[serde(rename = "ipRules", default)]
    pub ip_rules: Vec<RemoteIpRuleJson>,
    #[serde(rename = "http2Origin")]
    pub http2_origin: Option<bool>,
    pub access: Option<RemoteAccessJson>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RemoteAccessJson {
    #[serde(default)]
    pub required: bool,
    #[serde(rename = "teamName", default)]
    pub team_name: String,
    #[serde(rename = "audTag", default)]
    pub aud_tag: Vec<String>,
    #[serde(default)]
    pub environment: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct RemoteIpRuleJson {
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub ports: Vec<i32>,
    #[serde(default)]
    pub allow: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct RemoteWarpRoutingJson {
    #[serde(rename = "connectTimeout", default)]
    pub connect_timeout: i64,
    #[serde(rename = "maxActiveFlows", default)]
    pub max_active_flows: u64,
    #[serde(rename = "tcpKeepAlive", default)]
    pub tcp_keep_alive: i64,
}

pub fn default_runtime_config() -> Result<RuntimeConfig> {
    let origin_request = OriginRequestConfig::default();
    let ingress = compile_ingress_rules(&origin_request, &[])?;
    Ok(RuntimeConfig {
        ingress,
        origin_request,
        warp_routing: WarpRoutingConfig::default(),
    })
}

pub fn build_remote_runtime_config(raw: &[u8]) -> Result<RuntimeConfig> {
    let remote: RemoteConfigJson = serde_json::from_slice(raw)?;
    let default_origin = merge_remote_origin_request(OriginRequestConfig::default(), &remote.origin_request)?;
    let warp_routing = warp_routing_from_remote(&remote.warp_routing);
    let mut rules = Vec::with_capacity(remote.ingress.len());
    for r in &remote.ingress {
        rules.push(LocalIngressRule {
            hostname: r.hostname.clone(),
            path: r.path.clone(),
            service: r.service.clone(),
            origin_request: merge_remote_origin_request(default_origin.clone(), &r.origin_request)?,
        });
    }
    let ingress = compile_ingress_rules(&default_origin, &rules)?;
    Ok(RuntimeConfig {
        ingress,
        origin_request: default_origin,
        warp_routing,
    })
}

pub fn merge_remote_origin_request(
    mut base: OriginRequestConfig,
    override_cfg: &RemoteOriginRequestJson,
) -> Result<OriginRequestConfig> {
    if override_cfg.connect_timeout > 0 {
        base.connect_timeout = Duration::from_secs(override_cfg.connect_timeout as u64);
    }
    if override_cfg.tls_timeout > 0 {
        base.tls_timeout = Duration::from_secs(override_cfg.tls_timeout as u64);
    }
    if override_cfg.tcp_keep_alive > 0 {
        base.tcp_keep_alive = Duration::from_secs(override_cfg.tcp_keep_alive as u64);
    }
    if let Some(v) = override_cfg.no_happy_eyeballs {
        base.no_happy_eyeballs = v;
    }
    if override_cfg.keep_alive_timeout > 0 {
        base.keep_alive_timeout = Duration::from_secs(override_cfg.keep_alive_timeout as u64);
    }
    if let Some(v) = override_cfg.keep_alive_connections {
        base.keep_alive_connections = v;
    }
    if !override_cfg.http_host_header.is_empty() {
        base.http_host_header = override_cfg.http_host_header.clone();
    }
    if !override_cfg.origin_server_name.is_empty() {
        base.origin_server_name = override_cfg.origin_server_name.clone();
    }
    if let Some(v) = override_cfg.match_sni_to_host {
        base.match_sni_to_host = v;
    }
    if !override_cfg.ca_pool.is_empty() {
        base.ca_pool = override_cfg.ca_pool.clone();
    }
    if let Some(v) = override_cfg.no_tls_verify {
        base.no_tls_verify = v;
    }
    if let Some(v) = override_cfg.disable_chunked_encoding {
        base.disable_chunked_encoding = v;
    }
    if let Some(v) = override_cfg.bastion_mode {
        base.bastion_mode = v;
    }
    if !override_cfg.proxy_address.is_empty() {
        base.proxy_address = override_cfg.proxy_address.clone();
    }
    if let Some(v) = override_cfg.proxy_port {
        base.proxy_port = v;
    }
    if !override_cfg.proxy_type.is_empty() {
        base.proxy_type = override_cfg.proxy_type.clone();
    }
    if !override_cfg.ip_rules.is_empty() {
        let mut parsed_rules = Vec::with_capacity(override_cfg.ip_rules.len());
        for rule in &override_cfg.ip_rules {
            let mut ports = Vec::with_capacity(rule.ports.len());
            for &p in &rule.ports {
                if !(1..=65535).contains(&p) {
                    return Err(CloudflaredError::Config(format!("invalid ip_rule port: {p}")));
                }
                ports.push(p as u16);
            }
            parsed_rules.push(IpRule {
                prefix: rule.prefix.clone(),
                ports,
                allow: rule.allow,
            });
        }
        base.ip_rules = parsed_rules;
    }
    if let Some(v) = override_cfg.http2_origin {
        base.http2_origin = v;
    }
    if let Some(access) = &override_cfg.access {
        base.access = AccessConfig {
            required: access.required,
            team_name: access.team_name.clone(),
            aud_tag: access.aud_tag.clone(),
            environment: access.environment.clone(),
        };
    }
    Ok(base)
}

pub fn warp_routing_from_remote(input: &RemoteWarpRoutingJson) -> WarpRoutingConfig {
    let mut cfg = WarpRoutingConfig {
        max_active_flows: input.max_active_flows,
        ..Default::default()
    };
    if input.connect_timeout > 0 {
        cfg.connect_timeout = Duration::from_secs(input.connect_timeout as u64);
    }
    if input.tcp_keep_alive > 0 {
        cfg.tcp_keep_alive = Duration::from_secs(input.tcp_keep_alive as u64);
    }
    cfg
}

pub fn compile_ingress_rules(
    default_origin: &OriginRequestConfig,
    raw_rules: &[LocalIngressRule],
) -> Result<Vec<CompiledIngressRule>> {
    let fallback;
    let rules = if raw_rules.is_empty() {
        fallback = [LocalIngressRule {
            hostname: String::new(),
            path: String::new(),
            service: "http_status:503".to_string(),
            origin_request: default_origin.clone(),
        }];
        &fallback[..]
    } else {
        raw_rules
    };
    let last = rules.last().expect("non-empty rules");
    if !is_catch_all_rule(&last.hostname, &last.path) {
        return Err(CloudflaredError::Config(
            "the last ingress rule must be a catch-all rule".to_string(),
        ));
    }
    let mut compiled = Vec::with_capacity(rules.len());
    for (idx, rule) in rules.iter().enumerate() {
        validate_hostname(&rule.hostname, idx == rules.len() - 1)?;
        validate_access_config(&rule.origin_request.access)?;
        let service = parse_resolved_service(&rule.service, &rule.origin_request)?;
        let path_regex = if rule.path.is_empty() {
            None
        } else {
            Some(
                Regex::new(&rule.path)
                    .map_err(|e| CloudflaredError::Config(format!("compile ingress path regex: {e}")))?,
            )
        };
        let punycode_hostname = if !rule.hostname.is_empty() && rule.hostname != "*" {
            match idna::domain_to_ascii(&rule.hostname) {
                Ok(ascii) if ascii != rule.hostname => ascii,
                _ => String::new(),
            }
        } else {
            String::new()
        };
        compiled.push(CompiledIngressRule {
            hostname: rule.hostname.clone(),
            punycode_hostname,
            path: path_regex,
            service,
        });
    }
    Ok(compiled)
}

pub fn parse_resolved_service(
    raw_service: &str,
    origin_request: &OriginRequestConfig,
) -> Result<ResolvedService> {
    if raw_service.is_empty() {
        if origin_request.bastion_mode {
            return Ok(ResolvedService {
                kind: ResolvedServiceKind::Bastion,
                service: "bastion".to_string(),
                destination: None,
                stream_has_port: false,
                base_url: None,
                unix_path: String::new(),
                status_code: 0,
                socks_policy: None,
                origin_request: origin_request.clone(),
            });
        }
        return Err(CloudflaredError::Config("missing ingress service".to_string()));
    }
    if let Some(code_str) = raw_service.strip_prefix("http_status:") {
        let code: u16 = code_str
            .parse()
            .map_err(|e| CloudflaredError::Config(format!("parse http_status service: {e}")))?;
        if !(100..=999).contains(&code) {
            return Err(CloudflaredError::Config(format!("invalid http_status code: {code}")));
        }
        return Ok(ResolvedService {
            kind: ResolvedServiceKind::Status,
            service: raw_service.to_string(),
            destination: None,
            stream_has_port: false,
            base_url: None,
            unix_path: String::new(),
            status_code: code,
            socks_policy: None,
            origin_request: origin_request.clone(),
        });
    }
    if raw_service == "hello_world" || raw_service == "hello-world" {
        return Err(CloudflaredError::Config(
            "unsupported ingress service: hello_world".to_string(),
        ));
    }
    if raw_service == "bastion" {
        return Ok(ResolvedService {
            kind: ResolvedServiceKind::Bastion,
            service: raw_service.to_string(),
            destination: None,
            stream_has_port: false,
            base_url: None,
            unix_path: String::new(),
            status_code: 0,
            socks_policy: None,
            origin_request: origin_request.clone(),
        });
    }
    if raw_service == "socks-proxy" {
        let policy = IpRulePolicy::new(&origin_request.ip_rules)?;
        return Ok(ResolvedService {
            kind: ResolvedServiceKind::SocksProxy,
            service: raw_service.to_string(),
            destination: None,
            stream_has_port: false,
            base_url: None,
            unix_path: String::new(),
            status_code: 0,
            socks_policy: Some(policy),
            origin_request: origin_request.clone(),
        });
    }
    if let Some(unix_path) = raw_service.strip_prefix("unix:") {
        return Ok(ResolvedService {
            kind: ResolvedServiceKind::Unix,
            service: raw_service.to_string(),
            destination: None,
            stream_has_port: false,
            base_url: Some(Url::parse("http://localhost").expect("valid localhost url")),
            unix_path: unix_path.to_string(),
            status_code: 0,
            socks_policy: None,
            origin_request: origin_request.clone(),
        });
    }
    if let Some(unix_path) = raw_service.strip_prefix("unix+tls:") {
        return Ok(ResolvedService {
            kind: ResolvedServiceKind::UnixTls,
            service: raw_service.to_string(),
            destination: None,
            stream_has_port: false,
            base_url: Some(Url::parse("https://localhost").expect("valid localhost url")),
            unix_path: unix_path.to_string(),
            status_code: 0,
            socks_policy: None,
            origin_request: origin_request.clone(),
        });
    }

    let parsed = Url::parse(raw_service)
        .map_err(|e| CloudflaredError::Config(format!("parse ingress service URL: {e}")))?;
    let host_str = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            CloudflaredError::Config(format!(
                "ingress service must include scheme and hostname: {raw_service}"
            ))
        })?;
    let clean_host = host_str.trim_start_matches('[').trim_end_matches(']');
    if parsed.path() != "" && parsed.path() != "/" {
        return Err(CloudflaredError::Config(format!(
            "ingress service cannot include a path: {raw_service}"
        )));
    }
    // Check raw string for trailing "/" path if Url normalized empty path to "/"
    if raw_service
        .split_once("://")
        .is_some_and(|(_, rest)| rest.contains('/'))
    {
        return Err(CloudflaredError::Config(format!(
            "ingress service cannot include a path: {raw_service}"
        )));
    }

    if is_http_service_scheme(parsed.scheme()) {
        let port = parsed.port().unwrap_or(match parsed.scheme() {
            "https" | "wss" => 443,
            _ => 80,
        });
        let destination = socksaddr_from_host_port(clean_host, port)?;
        return Ok(ResolvedService {
            kind: ResolvedServiceKind::Http,
            service: raw_service.to_string(),
            destination: Some(destination),
            stream_has_port: true,
            base_url: Some(canonicalize_http_origin_url(&parsed)),
            unix_path: String::new(),
            status_code: 0,
            socks_policy: None,
            origin_request: origin_request.clone(),
        });
    }

    let (port, has_port) = match parsed.port() {
        Some(p) => (p, true),
        None => match parsed.scheme() {
            "ssh" => (22, true),
            "rdp" => (3389, true),
            "smb" => (445, true),
            "tcp" => (7864, true),
            _ => (0, false),
        },
    };
    let destination = socksaddr_from_host_port(clean_host, port)?;
    Ok(ResolvedService {
        kind: ResolvedServiceKind::Stream,
        service: raw_service.to_string(),
        destination: Some(destination),
        stream_has_port: has_port,
        base_url: Some(parsed),
        unix_path: String::new(),
        status_code: 0,
        socks_policy: None,
        origin_request: origin_request.clone(),
    })
}

pub fn socksaddr_from_host_port(host: &str, port: u16) -> Result<Socksaddr> {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() {
        return Err(CloudflaredError::Config("empty host".to_string()));
    }
    Ok(Socksaddr::from_host_port(trimmed, port))
}

pub fn parse_socksaddr_str(value: &str) -> Result<Socksaddr> {
    if let Ok(sa) = SocketAddr::from_str(value) {
        return Ok(Socksaddr::from(sa));
    }
    if let Some((host, port_str)) = value.rsplit_once(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|e| CloudflaredError::Config(format!("invalid port in {value}: {e}")))?;
        return socksaddr_from_host_port(host, port);
    }
    Err(CloudflaredError::Config(format!(
        "missing port in address: {value}"
    )))
}

fn match_ingress_rule(rule: &CompiledIngressRule, hostname: &str, path: &str) -> bool {
    let mut host_match = rule.hostname.is_empty()
        || rule.hostname == "*"
        || match_ingress_host(&rule.hostname, hostname);
    if !host_match && !rule.punycode_hostname.is_empty() {
        host_match = match_ingress_host(&rule.punycode_hostname, hostname);
    }
    if !host_match {
        return false;
    }
    match &rule.path {
        None => true,
        Some(re) => re.is_match(path),
    }
}

pub fn match_ingress_host(pattern: &str, hostname: &str) -> bool {
    if pattern == hostname {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let dot_suffix = format!(".{suffix}");
        return hostname.ends_with(&dot_suffix);
    }
    false
}

fn validate_hostname(hostname: &str, is_last: bool) -> Result<()> {
    if hostname.is_empty() || hostname == "*" {
        if !is_last {
            return Err(CloudflaredError::Config(
                "only the last ingress rule may be a catch-all rule".to_string(),
            ));
        }
        return Ok(());
    }
    let stars = hostname.matches('*').count();
    if stars > 1 || (stars == 1 && !hostname.starts_with("*.")) {
        return Err(CloudflaredError::Config(
            "hostname wildcard must be in the form *.example.com".to_string(),
        ));
    }
    if strip_port(hostname) != hostname {
        return Err(CloudflaredError::Config(
            "ingress hostname cannot contain a port".to_string(),
        ));
    }
    Ok(())
}

fn validate_access_config(access: &AccessConfig) -> Result<()> {
    if access.required && access.team_name.is_empty() && !access.aud_tag.is_empty() {
        return Err(CloudflaredError::Config(
            "access.team_name cannot be blank when access.aud_tag is present".to_string(),
        ));
    }
    Ok(())
}

fn is_catch_all_rule(hostname: &str, path: &str) -> bool {
    (hostname.is_empty() || hostname == "*") && path.is_empty()
}

pub fn strip_port(hostname: &str) -> &str {
    if let Some(rest) = hostname.strip_prefix('[') {
        if let Some((inside, after)) = rest.split_once(']')
            && after.starts_with(':')
        {
            return inside;
        }
        return hostname;
    }
    if hostname.matches(':').count() == 1
        && let Some((h, p)) = hostname.rsplit_once(':')
        && !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
    {
        return h;
    }
    hostname
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IpPrefix {
    addr: IpAddr,
    prefix_len: u8,
}

impl IpPrefix {
    fn parse(raw: &str) -> Result<Self> {
        let (ip_str, bits_str) = raw
            .split_once('/')
            .ok_or_else(|| CloudflaredError::Config(format!("invalid CIDR prefix: {raw}")))?;
        let addr = IpAddr::from_str(ip_str)
            .map_err(|e| CloudflaredError::Config(format!("parse ip_rule address: {e}")))?;
        let prefix_len: u8 = bits_str
            .parse()
            .map_err(|e| CloudflaredError::Config(format!("parse ip_rule bits: {e}")))?;
        let max_bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_bits {
            return Err(CloudflaredError::Config(format!(
                "ip_rule prefix bits out of range: {raw}"
            )));
        }
        Ok(Self { addr, prefix_len })
    }

    fn contains(&self, candidate: IpAddr) -> bool {
        let candidate = match candidate {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        match (self.addr, candidate) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledIpRule {
    prefix: IpPrefix,
    ports: Vec<u16>,
    allow: bool,
}

#[derive(Debug, Clone)]
pub struct IpRulePolicy {
    rules: Vec<CompiledIpRule>,
}

impl IpRulePolicy {
    pub fn new(raw_rules: &[IpRule]) -> Result<Self> {
        let mut rules = Vec::with_capacity(raw_rules.len());
        for raw in raw_rules {
            if raw.prefix.is_empty() {
                return Err(CloudflaredError::Config(
                    "ip_rule prefix cannot be blank".to_string(),
                ));
            }
            let prefix = IpPrefix::parse(&raw.prefix)?;
            let mut ports = raw.ports.clone();
            ports.sort_unstable();
            for &p in &ports {
                if p == 0 {
                    return Err(CloudflaredError::Config("invalid ip_rule port: 0".to_string()));
                }
            }
            rules.push(CompiledIpRule {
                prefix,
                ports,
                allow: raw.allow,
            });
        }
        Ok(Self { rules })
    }

    pub async fn allow(&self, destination: &Socksaddr) -> Result<bool> {
        let ip = match &destination.host {
            SocksHost::Ipv4(v4) => IpAddr::V4(*v4),
            SocksHost::Ipv6(v6) => IpAddr::V6(*v6),
            SocksHost::Fqdn(fqdn) => {
                let mut addrs = tokio::net::lookup_host((fqdn.as_str(), destination.port)).await?;
                addrs
                    .next()
                    .ok_or_else(|| CloudflaredError::Config("resolved destination is empty".to_string()))?
                    .ip()
            }
            SocksHost::Empty => {
                return Err(CloudflaredError::Config(
                    "empty destination host".to_string(),
                ));
            }
        };
        let port = destination.port;
        for rule in &self.rules {
            if !rule.prefix.contains(ip) {
                continue;
            }
            if rule.ports.is_empty() || rule.ports.binary_search(&port).is_ok() {
                return Ok(rule.allow);
            }
        }
        Ok(false)
    }
}
