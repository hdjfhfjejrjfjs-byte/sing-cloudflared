use crate::error::{CloudflaredError, Result};
use crate::protocol::{
    DatagramSender, DatagramV2Type, DatagramV3Type, MAX_V3_UDP_PAYLOAD_LEN, TYPE_ID_LENGTH,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const FLOW_TIMEOUT: Duration = Duration::from_secs(30);
pub const TRACE_IDENTITY_LENGTH: usize = 16 + 8 + 1;
pub const IPV4_TTL_EXCEEDED_QUOTE_LEN: usize = 548;
pub const IPV6_TTL_EXCEEDED_QUOTE_LEN: usize = 1232;
pub const MAX_PAYLOAD_LEN: usize = 1280;
const DEFAULT_PACKET_TTL: u8 = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireVersion {
    V2,
    V3,
}

#[derive(Debug, Clone, Default)]
pub struct TraceContext {
    pub traced: bool,
    pub identity: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub ip_version: u8,
    pub source_ip: IpAddr,
    pub destination: IpAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestKey {
    pub flow: FlowKey,
    pub identifier: u16,
    pub sequence: u16,
}

#[derive(Debug, Clone)]
pub struct PacketInfo {
    pub ip_version: u8,
    pub protocol: u8,
    pub source_ip: IpAddr,
    pub destination: IpAddr,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub identifier: u16,
    pub sequence: u16,
    pub ipv4_header_len: usize,
    pub ipv4_ttl: u8,
    pub ipv6_hop_limit: u8,
    pub raw_packet: Vec<u8>,
}

impl PacketInfo {
    pub fn flow_key(&self) -> FlowKey {
        FlowKey {
            ip_version: self.ip_version,
            source_ip: self.source_ip,
            destination: self.destination,
        }
    }

    pub fn request_key(&self) -> RequestKey {
        RequestKey {
            flow: self.flow_key(),
            identifier: self.identifier,
            sequence: self.sequence,
        }
    }

    pub fn reply_request_key(&self) -> RequestKey {
        RequestKey {
            flow: FlowKey {
                ip_version: self.ip_version,
                source_ip: self.destination,
                destination: self.source_ip,
            },
            identifier: self.identifier,
            sequence: self.sequence,
        }
    }

    pub fn is_echo_request(&self) -> bool {
        match self.ip_version {
            4 => self.icmp_type == 8 && self.icmp_code == 0,
            6 => self.icmp_type == 128 && self.icmp_code == 0,
            _ => false,
        }
    }

    pub fn is_echo_reply(&self) -> bool {
        match self.ip_version {
            4 => self.icmp_type == 0 && self.icmp_code == 0,
            6 => self.icmp_type == 129 && self.icmp_code == 0,
            _ => false,
        }
    }

    pub fn ttl(&self) -> u8 {
        if self.ip_version == 4 {
            self.ipv4_ttl
        } else {
            self.ipv6_hop_limit
        }
    }

    pub fn ttl_expired(&self) -> bool {
        self.ttl() <= 1
    }

    pub fn decrement_ttl(&mut self) -> Result<()> {
        match self.ip_version {
            4 => {
                if self.ipv4_ttl == 0
                    || self.ipv4_header_len < 20
                    || self.raw_packet.len() < self.ipv4_header_len
                {
                    return Err(CloudflaredError::Protocol(
                        "invalid IPv4 packet TTL state".to_string(),
                    ));
                }
                self.ipv4_ttl -= 1;
                self.raw_packet[8] = self.ipv4_ttl;
                self.raw_packet[10] = 0;
                self.raw_packet[11] = 0;
                let csum = internet_checksum(&self.raw_packet[..self.ipv4_header_len], 0);
                self.raw_packet[10..12].copy_from_slice(&csum.to_be_bytes());
                Ok(())
            }
            6 => {
                if self.ipv6_hop_limit == 0 || self.raw_packet.len() < 40 {
                    return Err(CloudflaredError::Protocol(
                        "invalid IPv6 packet hop limit state".to_string(),
                    ));
                }
                self.ipv6_hop_limit -= 1;
                self.raw_packet[7] = self.ipv6_hop_limit;
                Ok(())
            }
            v => Err(CloudflaredError::Protocol(format!(
                "unsupported IP version: {v}"
            ))),
        }
    }
}

pub trait IcmpReturnSink: Send + Sync {
    fn write_reply_packet(&self, packet: &[u8]) -> Result<()>;
}

pub trait IcmpPort: Send + Sync {
    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<()>;
    fn attach_return(&self, sink: Arc<dyn IcmpReturnSink>) -> Result<()>;
}

pub trait IcmpRouteHandler: Send + Sync {
    fn route_icmp_flow(&self, source: IpAddr, destination: IpAddr) -> Result<Arc<dyn IcmpPort>>;
}

struct TraceEntry {
    context: TraceContext,
    created_at: Instant,
}

pub struct ReplyWriter {
    sender: Arc<dyn DatagramSender>,
    wire_version: WireVersion,
    traces: Mutex<HashMap<RequestKey, TraceEntry>>,
}

impl ReplyWriter {
    pub fn new(sender: Arc<dyn DatagramSender>, wire_version: WireVersion) -> Self {
        Self {
            sender,
            wire_version,
            traces: Mutex::new(HashMap::new()),
        }
    }

    pub fn register_request_trace(&self, packet_info: &PacketInfo, trace_context: TraceContext) {
        if !trace_context.traced {
            return;
        }
        self.traces.lock().expect("trace lock").insert(
            packet_info.request_key(),
            TraceEntry {
                context: trace_context,
                created_at: Instant::now(),
            },
        );
    }

    pub fn write_packet(&self, packet: &[u8]) -> Result<()> {
        let info = parse_packet(packet)?;
        if !info.is_echo_reply() {
            return Ok(());
        }
        let req_key = info.reply_request_key();
        let trace_ctx = self
            .traces
            .lock()
            .expect("trace lock")
            .remove(&req_key)
            .map(|e| e.context)
            .unwrap_or_default();
        let datagram = encode_datagram(&info.raw_packet, self.wire_version, &trace_ctx)?;
        self.sender.send_datagram(datagram)
    }

    pub fn cleanup_expired(&self, now: Instant) {
        self.traces
            .lock()
            .expect("trace lock")
            .retain(|_, entry| now.duration_since(entry.created_at) <= FLOW_TIMEOUT);
    }
}

struct FlowState {
    writer: Arc<ReplyWriter>,
    last_active: Instant,
    route_resolved: bool,
    route_port: Option<Arc<dyn IcmpPort>>,
}

struct BridgeReturn {
    flows: Arc<Mutex<HashMap<FlowKey, FlowState>>>,
}

impl IcmpReturnSink for BridgeReturn {
    fn write_reply_packet(&self, packet: &[u8]) -> Result<()> {
        let info = parse_packet(packet)?;
        if !info.is_echo_reply() {
            return Ok(());
        }
        let key = FlowKey {
            ip_version: info.ip_version,
            source_ip: info.destination,
            destination: info.source_ip,
        };
        let writer = {
            let guard = self.flows.lock().expect("icmp flows lock");
            guard.get(&key).map(|s| s.writer.clone())
        };
        if let Some(w) = writer {
            w.write_packet(packet)?;
        }
        Ok(())
    }
}

pub struct IcmpBridge {
    handler: Option<Arc<dyn IcmpRouteHandler>>,
    sender: Arc<dyn DatagramSender>,
    wire_version: WireVersion,
    flows: Arc<Mutex<HashMap<FlowKey, FlowState>>>,
}

impl IcmpBridge {
    pub fn new(
        handler: Option<Arc<dyn IcmpRouteHandler>>,
        sender: Arc<dyn DatagramSender>,
        wire_version: WireVersion,
    ) -> Self {
        Self {
            handler,
            sender,
            wire_version,
            flows: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn handle_v2(&self, datagram_type: DatagramV2Type, payload: &[u8]) -> Result<()> {
        let mut trace_ctx = TraceContext::default();
        let ip_bytes = match datagram_type {
            DatagramV2Type::Ip => payload,
            DatagramV2Type::IpWithTrace => {
                if payload.len() < TRACE_IDENTITY_LENGTH {
                    return Err(CloudflaredError::Protocol(
                        "icmp trace payload is too short".to_string(),
                    ));
                }
                let split = payload.len() - TRACE_IDENTITY_LENGTH;
                trace_ctx.traced = true;
                trace_ctx.identity = payload[split..].to_vec();
                &payload[..split]
            }
            other => {
                return Err(CloudflaredError::Protocol(format!(
                    "unsupported v2 icmp datagram type: {other:?}"
                )));
            }
        };
        self.handle_packet(ip_bytes, trace_ctx)
    }

    pub fn handle_v3(&self, payload: &[u8]) -> Result<()> {
        self.handle_packet(payload, TraceContext::default())
    }

    fn handle_packet(&self, payload: &[u8], trace_context: TraceContext) -> Result<()> {
        let mut info = parse_packet(payload)?;
        if !info.is_echo_request() {
            return Ok(());
        }
        if info.ttl_expired() {
            let ttl_pkt = build_ttl_exceeded_packet(&info)?;
            let dgram = encode_datagram(&ttl_pkt, self.wire_version, &trace_context)?;
            return self.sender.send_datagram(dgram);
        }
        info.decrement_ttl()?;

        let Some(handler) = &self.handler else {
            return Ok(());
        };

        let port_opt = {
            let mut guard = self.flows.lock().expect("icmp flows lock");
            let state = guard.entry(info.flow_key()).or_insert_with(|| FlowState {
                writer: Arc::new(ReplyWriter::new(self.sender.clone(), self.wire_version)),
                last_active: Instant::now(),
                route_resolved: false,
                route_port: None,
            });
            state.last_active = Instant::now();
            if trace_context.traced {
                state.writer.register_request_trace(&info, trace_context);
            }
            if !state.route_resolved {
                state.route_resolved = true;
                if let Ok(port) = handler.route_icmp_flow(info.source_ip, info.destination)
                    && port
                        .attach_return(Arc::new(BridgeReturn {
                            flows: self.flows.clone(),
                        }))
                        .is_ok()
                {
                    state.route_port = Some(port);
                }
            }
            state.route_port.clone()
        };

        if let Some(port) = port_opt {
            port.write_packets(&[info.raw_packet])?;
        }
        Ok(())
    }
}

pub fn parse_packet(packet: &[u8]) -> Result<PacketInfo> {
    if packet.is_empty() {
        return Err(CloudflaredError::Protocol("empty IP packet".to_string()));
    }
    match packet[0] >> 4 {
        4 => parse_ipv4_packet(packet),
        6 => parse_ipv6_packet(packet),
        v => Err(CloudflaredError::Protocol(format!(
            "unsupported IP version: {v}"
        ))),
    }
}

fn parse_ipv4_packet(packet: &[u8]) -> Result<PacketInfo> {
    if packet.len() < 20 {
        return Err(CloudflaredError::Protocol("IPv4 packet too short".to_string()));
    }
    let header_len = ((packet[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if header_len < 20 || total_len < header_len + 8 || packet.len() < total_len {
        return Err(CloudflaredError::Protocol("invalid IPv4 header length".to_string()));
    }
    if packet[9] != 1 {
        return Err(CloudflaredError::Protocol("IPv4 packet is not ICMP".to_string()));
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let icmp = &packet[header_len..total_len];
    Ok(PacketInfo {
        ip_version: 4,
        protocol: 1,
        source_ip: IpAddr::V4(src),
        destination: IpAddr::V4(dst),
        icmp_type: icmp[0],
        icmp_code: icmp[1],
        identifier: u16::from_be_bytes([icmp[4], icmp[5]]),
        sequence: u16::from_be_bytes([icmp[6], icmp[7]]),
        ipv4_header_len: header_len,
        ipv4_ttl: packet[8],
        ipv6_hop_limit: 0,
        raw_packet: packet[..total_len].to_vec(),
    })
}

fn parse_ipv6_packet(packet: &[u8]) -> Result<PacketInfo> {
    if packet.len() < 48 {
        return Err(CloudflaredError::Protocol("IPv6 packet too short".to_string()));
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if payload_len < 8 || packet.len() < 40 + payload_len {
        return Err(CloudflaredError::Protocol("invalid IPv6 payload length".to_string()));
    }
    if packet[6] != 58 {
        return Err(CloudflaredError::Protocol("IPv6 packet is not ICMP".to_string()));
    }
    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&packet[8..24]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&packet[24..40]);
    let icmp = &packet[40..40 + payload_len];
    Ok(PacketInfo {
        ip_version: 6,
        protocol: 58,
        source_ip: IpAddr::V6(Ipv6Addr::from(src_bytes)),
        destination: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
        icmp_type: icmp[0],
        icmp_code: icmp[1],
        identifier: u16::from_be_bytes([icmp[4], icmp[5]]),
        sequence: u16::from_be_bytes([icmp[6], icmp[7]]),
        ipv4_header_len: 0,
        ipv4_ttl: 0,
        ipv6_hop_limit: packet[7],
        raw_packet: packet[..40 + payload_len].to_vec(),
    })
}

pub fn build_ttl_exceeded_packet(info: &PacketInfo) -> Result<Vec<u8>> {
    match (info.source_ip, info.destination) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let quoted_len = info.raw_packet.len().min(IPV4_TTL_EXCEEDED_QUOTE_LEN);
            let total_len = 20 + 8 + quoted_len;
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = DEFAULT_PACKET_TTL;
            pkt[9] = 1;
            pkt[12..16].copy_from_slice(&dst.octets());
            pkt[16..20].copy_from_slice(&src.octets());
            let ip_csum = internet_checksum(&pkt[..20], 0);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            pkt[20] = 11; // Time Exceeded
            pkt[21] = 0; // TTL Exceeded
            pkt[28..28 + quoted_len].copy_from_slice(&info.raw_packet[..quoted_len]);
            let icmp_csum = internet_checksum(&pkt[20..], 0);
            pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Ok(pkt)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let quoted_len = info.raw_packet.len().min(IPV6_TTL_EXCEEDED_QUOTE_LEN);
            let icmp_len = 8 + quoted_len;
            let mut pkt = vec![0u8; 40 + icmp_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            pkt[6] = 58; // ICMPv6
            pkt[7] = DEFAULT_PACKET_TTL;
            pkt[8..24].copy_from_slice(&dst.octets());
            pkt[24..40].copy_from_slice(&src.octets());

            pkt[40] = 3; // ICMPv6 Time Exceeded
            pkt[41] = 0; // Hop limit exceeded
            pkt[48..48 + quoted_len].copy_from_slice(&info.raw_packet[..quoted_len]);
            let pseudo_sum = sum_words(&pkt[8..40], 0) + (icmp_len as u32) + 58;
            let icmp_csum = internet_checksum(&pkt[40..], pseudo_sum);
            pkt[42..44].copy_from_slice(&icmp_csum.to_be_bytes());
            Ok(pkt)
        }
        _ => Err(CloudflaredError::Protocol(
            "mismatched IP versions for TTL exceeded".to_string(),
        )),
    }
}

pub fn max_encoded_packet_len(wire_version: WireVersion, trace_context: &TraceContext) -> usize {
    let mut limit = MAX_V3_UDP_PAYLOAD_LEN;
    match wire_version {
        WireVersion::V2 => {
            limit = limit.saturating_sub(TYPE_ID_LENGTH);
            if trace_context.traced {
                limit = limit.saturating_sub(trace_context.identity.len());
            }
        }
        WireVersion::V3 => {
            limit = limit.saturating_sub(1);
        }
    }
    limit
}

pub fn encode_datagram(
    packet: &[u8],
    wire_version: WireVersion,
    _trace_context: &TraceContext,
) -> Result<Vec<u8>> {
    match wire_version {
        WireVersion::V2 => {
            let mut out = Vec::with_capacity(packet.len() + 1);
            out.extend_from_slice(packet);
            out.push(DatagramV2Type::Ip as u8);
            Ok(out)
        }
        WireVersion::V3 => {
            if packet.is_empty() {
                return Err(CloudflaredError::Protocol("icmp payload is missing".to_string()));
            }
            if packet.len() > MAX_PAYLOAD_LEN {
                return Err(CloudflaredError::Protocol("icmp payload is too large".to_string()));
            }
            let mut out = Vec::with_capacity(packet.len() + 1);
            out.push(DatagramV3Type::Icmp as u8);
            out.extend_from_slice(packet);
            Ok(out)
        }
    }
}

pub fn sum_words(bytes: &[u8], mut sum: u32) -> u32 {
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let [rem] = chunks.remainder() {
        sum += (*rem as u32) << 8;
    }
    sum
}

pub fn internet_checksum(bytes: &[u8], initial: u32) -> u16 {
    let mut sum = sum_words(bytes, initial);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
