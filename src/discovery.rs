use crate::error::{CloudflaredError, Result};
use crate::protocol::{DATAGRAM_VERSION_V3, DEFAULT_DATAGRAM_VERSION};
use crate::tunnelrpc::default_features;
use async_trait::async_trait;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use sing::{CancelToken, Dialer, Socksaddr};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

pub const EDGE_SRV_SERVICE: &str = "v2-origintunneld";
pub const EDGE_SRV_PROTO: &str = "tcp";
pub const EDGE_SRV_NAME: &str = "argotunnel.com";
pub const DOT_SERVER_NAME: &str = "cloudflare-dns.com";
pub const DOT_SERVER_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
pub const DOT_SERVER_PORT: u16 = 853;
pub const DOT_TIMEOUT: Duration = Duration::from_secs(15);

pub const FEATURE_SELECTOR_HOSTNAME: &str = "cfd-features.argotunnel.com";
pub const FEATURE_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_FEATURE_REFRESH_INTERVAL: Duration = Duration::from_secs(3600);
pub const EDGE_PRIMARY_RETRY_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    pub target: String,
    pub port: u16,
    pub priority: u16,
    pub weight: u16,
}

#[async_trait]
pub trait Resolver: Send + Sync {
    async fn lookup_srv(&self, service: &str, proto: &str, name: &str) -> Result<Vec<SrvRecord>>;
    async fn lookup_net_ip(&self, host: &str) -> Result<Vec<IpAddr>>;
    async fn lookup_txt(&self, name: &str) -> Result<Vec<String>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EdgeAddr {
    pub tcp: SocketAddr,
    pub udp: SocketAddr,
    pub ip_version: u8,
}

impl EdgeAddr {
    pub fn from_ip_port(ip: IpAddr, port: u16) -> Self {
        let sa = SocketAddr::new(ip, port);
        let ip_version = match ip {
            IpAddr::V4(_) => 4,
            IpAddr::V6(_) => 6,
        };
        Self {
            tcp: sa,
            udp: sa,
            ip_version,
        }
    }
}

pub fn get_regional_service_name(region: &str) -> String {
    if region.is_empty() {
        EDGE_SRV_SERVICE.to_string()
    } else {
        format!("{region}-{EDGE_SRV_SERVICE}")
    }
}

pub async fn discover_edge(
    region: &str,
    control_dialer: &dyn Dialer,
    control_resolver: Option<&dyn Resolver>,
    tunnel_resolver: Option<&dyn Resolver>,
) -> Result<Vec<Vec<EdgeAddr>>> {
    let regions = if let Some(ctrl_res) = control_resolver {
        let records = ctrl_res
            .lookup_srv(&get_regional_service_name(region), EDGE_SRV_PROTO, EDGE_SRV_NAME)
            .await?;
        resolve_srv_records(&records, tunnel_resolver).await?
    } else {
        let records = lookup_srv_with_dot(region, control_dialer).await?;
        resolve_srv_records(&records, tunnel_resolver).await?
    };
    if regions.is_empty() {
        return Err(CloudflaredError::Other(
            "edge discovery: no edge addresses found".to_string(),
        ));
    }
    Ok(regions)
}

pub async fn resolve_srv_records(
    records: &[SrvRecord],
    tunnel_resolver: Option<&dyn Resolver>,
) -> Result<Vec<Vec<EdgeAddr>>> {
    let mut regions = Vec::new();
    for rec in records {
        let target = rec.target.trim_end_matches('.');
        let ips = if let Some(res) = tunnel_resolver {
            res.lookup_net_ip(target).await?
        } else {
            let addrs = tokio::net::lookup_host((target, rec.port)).await?;
            addrs.map(|sa| sa.ip()).collect::<Vec<_>>()
        };
        if ips.is_empty() {
            continue;
        }
        regions.push(
            ips.into_iter()
                .map(|ip| EdgeAddr::from_ip_port(ip, rec.port))
                .collect(),
        );
    }
    Ok(regions)
}

async fn lookup_srv_with_dot(region: &str, control_dialer: &dyn Dialer) -> Result<Vec<SrvRecord>> {
    let qname = format!(
        "_{}._{}.{}",
        get_regional_service_name(region),
        EDGE_SRV_PROTO,
        EDGE_SRV_NAME
    );
    let query = build_dns_query(&qname, 33); // QTYPE SRV = 33
    let response = tokio::time::timeout(DOT_TIMEOUT, async {
        let dest = Socksaddr::from_ip(DOT_SERVER_ADDR, DOT_SERVER_PORT);
        let cancel = CancelToken::new();
        let tcp = control_dialer.dial_stream(&cancel, &dest).await?;
        let tls_cfg = crate::transport::cloudflare_root_tls_config(DOT_SERVER_NAME, &[])?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(DOT_SERVER_NAME.to_string())
            .map_err(|e| CloudflaredError::Protocol(format!("invalid DoT SNI: {e}")))?;
        let mut tls = connector.connect(sni, tcp).await?;
        tls.write_u16(query.len() as u16).await?;
        tls.write_all(&query).await?;
        tls.flush().await?;
        let resp_len = tls.read_u16().await? as usize;
        let mut buf = vec![0u8; resp_len];
        tls.read_exact(&mut buf).await?;
        Ok::<Vec<u8>, CloudflaredError>(buf)
    })
    .await
    .map_err(|_| {
        CloudflaredError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "DoT SRV lookup timed out",
        ))
    })??;
    parse_dns_srv_response(&response)
}

fn build_dns_query(qname: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0u8; 6]); // AN/NS/AR = 0
    for label in qname.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    pkt
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize> {
    let mut jumps = 0;
    loop {
        if pos >= pkt.len() || jumps > 32 {
            return Err(CloudflaredError::Protocol("malformed DNS name".to_string()));
        }
        let b = pkt[pos];
        if b == 0 {
            return Ok(pos + 1);
        }
        if (b & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return Err(CloudflaredError::Protocol("truncated DNS pointer".to_string()));
            }
            return Ok(pos + 2);
        }
        let len = (b & 0x3f) as usize;
        pos += 1 + len;
        jumps += 1;
    }
}

fn read_dns_name(pkt: &[u8], mut pos: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut end_pos = None;
    let mut jumps = 0;
    loop {
        if pos >= pkt.len() || jumps > 32 {
            return Err(CloudflaredError::Protocol("malformed DNS target name".to_string()));
        }
        let b = pkt[pos];
        if b == 0 {
            let final_pos = end_pos.unwrap_or(pos + 1);
            return Ok((labels.join("."), final_pos));
        }
        if (b & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return Err(CloudflaredError::Protocol("truncated DNS pointer".to_string()));
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = (((b & 0x3f) as usize) << 8) | (pkt[pos + 1] as usize);
            jumps += 1;
            continue;
        }
        let len = (b & 0x3f) as usize;
        if pos + 1 + len > pkt.len() {
            return Err(CloudflaredError::Protocol("truncated DNS label".to_string()));
        }
        let label = std::str::from_utf8(&pkt[pos + 1..pos + 1 + len])
            .map_err(|_| CloudflaredError::Protocol("non-utf8 DNS label".to_string()))?;
        labels.push(label.to_string());
        pos += 1 + len;
    }
}

fn parse_dns_srv_response(pkt: &[u8]) -> Result<Vec<SrvRecord>> {
    if pkt.len() < 12 {
        return Err(CloudflaredError::Protocol("DNS response too short".to_string()));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err(CloudflaredError::Protocol("truncated DNS question".to_string()));
        }
        pos += 4;
    }
    let mut records = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return Err(CloudflaredError::Protocol("truncated DNS RR header".to_string()));
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return Err(CloudflaredError::Protocol("truncated DNS RDATA".to_string()));
        }
        if rtype == 33 && rdlen >= 7 {
            let priority = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
            let weight = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
            let port = u16::from_be_bytes([pkt[pos + 4], pkt[pos + 5]]);
            let (target, _) = read_dns_name(pkt, pos + 6)?;
            records.push(SrvRecord {
                target,
                port,
                priority,
                weight,
            });
        }
        pos += rdlen;
    }
    Ok(records)
}

pub fn filter_by_ip_version(regions: Vec<Vec<EdgeAddr>>, version: u8) -> Vec<Vec<EdgeAddr>> {
    if version == 0 {
        return regions;
    }
    regions
        .into_iter()
        .filter_map(|region| {
            let addrs: Vec<_> = region
                .into_iter()
                .filter(|a| a.ip_version == version)
                .collect();
            if addrs.is_empty() { None } else { Some(addrs) }
        })
        .collect()
}

struct EdgeAddrSet {
    addrs: Vec<EdgeAddr>,
    cursor: usize,
}

struct EdgeAddrRegion {
    primary: EdgeAddrSet,
    secondary: EdgeAddrSet,
    primary_active: bool,
    primary_timeout: Option<Instant>,
}

impl EdgeAddrRegion {
    fn active_set(&mut self) -> &mut EdgeAddrSet {
        if self.primary_active {
            &mut self.primary
        } else {
            &mut self.secondary
        }
    }

    fn active_addrs(&self) -> &[EdgeAddr] {
        if self.primary_active {
            &self.primary.addrs
        } else {
            &self.secondary.addrs
        }
    }
}

struct EdgeAddrPoolInner {
    regions: Vec<EdgeAddrRegion>,
    region_cursor: usize,
    used_by: HashMap<usize, (EdgeAddr, u8)>,
    next_id: usize,
    addr_ids: Vec<(usize, EdgeAddr)>,
}

pub struct EdgeAddrPool {
    inner: Mutex<EdgeAddrPoolInner>,
}

impl EdgeAddrPool {
    pub fn new(regions: Vec<Vec<EdgeAddr>>, edge_ip_version: u8) -> Self {
        let regions = filter_by_ip_version(regions, edge_ip_version);
        let mut pool_regions = Vec::with_capacity(regions.len());
        let mut addr_ids = Vec::new();
        let mut next_id = 0usize;
        for region in regions {
            if region.is_empty() {
                continue;
            }
            let primary_version = region[0].ip_version;
            let mut primary = Vec::new();
            let mut secondary = Vec::new();
            for addr in region {
                addr_ids.push((next_id, addr));
                next_id += 1;
                if addr.ip_version == primary_version {
                    primary.push(addr);
                } else {
                    secondary.push(addr);
                }
            }
            pool_regions.push(EdgeAddrRegion {
                primary: EdgeAddrSet { addrs: primary, cursor: 0 },
                secondary: EdgeAddrSet { addrs: secondary, cursor: 0 },
                primary_active: true,
                primary_timeout: None,
            });
        }
        Self {
            inner: Mutex::new(EdgeAddrPoolInner {
                regions: pool_regions,
                region_cursor: 0,
                used_by: HashMap::new(),
                next_id,
                addr_ids,
            }),
        }
    }

    pub fn available_addrs(&self) -> usize {
        let guard = self.inner.lock().expect("pool lock");
        let used_addrs: Vec<EdgeAddr> = guard.used_by.values().map(|(a, _)| *a).collect();
        let mut available = 0;
        for region in &guard.regions {
            for addr in region.active_addrs() {
                if !used_addrs.contains(addr) {
                    available += 1;
                }
            }
        }
        available
    }

    pub fn release(&self, conn_index: u8) {
        let mut guard = self.inner.lock().expect("pool lock");
        guard.used_by.retain(|_, (_, owner)| *owner != conn_index);
    }

    pub fn next(&self, conn_index: u8) -> Option<EdgeAddr> {
        let mut guard = self.inner.lock().expect("pool lock");
        if guard.regions.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut previous = None;
        let prev_keys: Vec<usize> = guard
            .used_by
            .iter()
            .filter_map(|(k, (_, owner))| (*owner == conn_index).then_some(*k))
            .collect();
        for k in prev_keys {
            if let Some((addr, _)) = guard.used_by.remove(&k) {
                previous = Some(addr);
                break;
            }
        }
        let mut failed_region: Option<usize> = None;
        if let Some(prev) = previous {
            for (idx, region) in guard.regions.iter_mut().enumerate() {
                let in_primary = region.primary.addrs.contains(&prev);
                let in_secondary = !in_primary && region.secondary.addrs.contains(&prev);
                if !in_primary && !in_secondary {
                    continue;
                }
                failed_region = Some(idx);
                if region.primary_active {
                    if in_primary && prev.ip_version == 6 && !region.secondary.addrs.is_empty() {
                        region.primary_active = false;
                        region.primary_timeout = Some(now + EDGE_PRIMARY_RETRY_TIMEOUT);
                    }
                } else if prev.ip_version == 4
                    || region.primary_timeout.is_some_and(|t| now >= t)
                {
                    region.primary_active = true;
                    region.primary_timeout = None;
                }
                break;
            }
        }

        let used_addrs: Vec<EdgeAddr> = guard.used_by.values().map(|(a, _)| *a).collect();
        let num_regions = guard.regions.len();
        let mut best: Option<(EdgeAddr, usize, usize, usize, bool)> = None;

        for offset in 0..num_regions {
            let region_index = (guard.region_cursor + offset) % num_regions;
            let region = &mut guard.regions[region_index];
            if !region.primary_active
                && let Some(t) = region.primary_timeout
                && now >= t
            {
                region.primary_active = true;
                region.primary_timeout = None;
            }
            let used = region
                .primary
                .addrs
                .iter()
                .chain(region.secondary.addrs.iter())
                .filter(|a| used_addrs.contains(a))
                .count();
            let active = region.active_set();
            let mut candidate = None;
            for addr_offset in 0..active.addrs.len() {
                let index = (active.cursor + addr_offset) % active.addrs.len();
                let addr = active.addrs[index];
                if !used_addrs.contains(&addr) && Some(addr) != previous {
                    candidate = Some((addr, index));
                    break;
                }
            }
            let Some((cand_addr, cand_index)) = candidate else {
                continue;
            };
            let from_failed = failed_region == Some(region_index);
            let replace = match best {
                None => true,
                Some((_, _, _, best_used, best_failed)) => {
                    used < best_used || (used == best_used && best_failed && !from_failed)
                }
            };
            if replace {
                best = Some((cand_addr, region_index, cand_index, used, from_failed));
            }
        }

        if best.is_none() {
            for offset in 0..num_regions {
                let region_index = (guard.region_cursor + offset) % num_regions;
                let active = guard.regions[region_index].active_set();
                for addr_offset in 0..active.addrs.len() {
                    let index = (active.cursor + addr_offset) % active.addrs.len();
                    let addr = active.addrs[index];
                    if !used_addrs.contains(&addr) {
                        best = Some((addr, region_index, index, 0, false));
                        break;
                    }
                }
                if best.is_some() {
                    break;
                }
            }
        }

        let selected = if let Some((addr, region_index, addr_index, _, _)) = best {
            let active = guard.regions[region_index].active_set();
            active.cursor = (addr_index + 1) % active.addrs.len();
            guard.region_cursor = (region_index + 1) % num_regions;
            Some(addr)
        } else {
            previous
        };

        if let Some(sel) = selected {
            let slot_id = guard
                .addr_ids
                .iter()
                .find(|(id, a)| *a == sel && !guard.used_by.contains_key(id))
                .map(|(id, _)| *id)
                .unwrap_or_else(|| {
                    let id = guard.next_id;
                    guard.next_id += 1;
                    id
                });
            guard.used_by.insert(slot_id, (sel, conn_index));
        }
        selected
    }
}

#[derive(Deserialize)]
struct CloudflaredFeaturesRecord {
    #[serde(rename = "dv3_2", default)]
    datagram_v3_percentage: u32,
}

pub fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

pub fn account_enabled(account_tag: &str, percentage: u32) -> bool {
    if percentage == 0 {
        return false;
    }
    percentage > (fnv1a_32(account_tag.as_bytes()) % 100)
}

pub fn resolve_remote_datagram_version(account_tag: &str, record: &[u8]) -> Result<String> {
    let features: CloudflaredFeaturesRecord = serde_json::from_slice(record)?;
    if account_enabled(account_tag, features.datagram_v3_percentage) {
        Ok(DATAGRAM_VERSION_V3.to_string())
    } else {
        Ok(DEFAULT_DATAGRAM_VERSION.to_string())
    }
}

pub struct FeatureSelector {
    configured: String,
    account_tag: String,
    resolver: Option<Arc<dyn Resolver>>,
    current_datagram_version: RwLock<String>,
}

impl FeatureSelector {
    pub fn new(account_tag: String, configured: String, resolver: Option<Arc<dyn Resolver>>) -> Self {
        let initial = if configured.is_empty() {
            DEFAULT_DATAGRAM_VERSION.to_string()
        } else {
            configured.clone()
        };
        Self {
            configured,
            account_tag,
            resolver,
            current_datagram_version: RwLock::new(initial),
        }
    }

    pub async fn refresh_once(&self) {
        if !self.configured.is_empty() {
            return;
        }
        let Some(res) = &self.resolver else {
            return;
        };
        if let Ok(Ok(records)) =
            tokio::time::timeout(FEATURE_LOOKUP_TIMEOUT, res.lookup_txt(FEATURE_SELECTOR_HOSTNAME))
                .await
            && let Some(first) = records.first()
            && let Ok(ver) = resolve_remote_datagram_version(&self.account_tag, first.as_bytes())
        {
            *self
                .current_datagram_version
                .write()
                .expect("feature selector lock") = ver;
        }
    }

    pub fn snapshot(&self) -> (String, Vec<String>) {
        let ver = self
            .current_datagram_version
            .read()
            .expect("feature selector lock")
            .clone();
        let features = default_features(&ver);
        (ver, features)
    }
}
