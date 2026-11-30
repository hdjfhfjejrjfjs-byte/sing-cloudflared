use crate::error::{CloudflaredError, Result};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use capnp::message::{Builder, HeapAllocator, ReaderOptions};
use capnp::private::layout::{PointerBuilder, PointerReader, StructBuilder, StructReader, StructSize};
use capnp::traits::{FromPointerBuilder, FromPointerReader};
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

pub const DATA_STREAM_SIGNATURE: [u8; 6] = [0x0A, 0x36, 0xCD, 0x12, 0xA1, 0x3E];
pub const RPC_STREAM_SIGNATURE: [u8; 6] = [0x52, 0xBB, 0x82, 0x5C, 0xDB, 0x65];
pub const PROTOCOL_VERSION: &[u8; 2] = b"01";

pub const METADATA_HTTP_METHOD: &str = "HttpMethod";
pub const METADATA_HTTP_HOST: &str = "HttpHost";
pub const METADATA_HTTP_HEADER: &str = "HttpHeader";
pub const METADATA_HTTP_HEADER_PREFIX: &str = "HttpHeader:";
pub const METADATA_HTTP_STATUS: &str = "HttpStatus";
pub const METADATA_FLOW_CONNECT_RATE_LIMITED: &str = "FlowConnectRateLimited";

pub const DEFAULT_DATAGRAM_VERSION: &str = "v2";
pub const DATAGRAM_VERSION_V3: &str = "v3";
pub const MAX_V3_UDP_PAYLOAD_LEN: usize = 1280;
pub const TYPE_ID_LENGTH: usize = 1;

pub const H2_HEADER_UPGRADE: &str = "cf-cloudflared-proxy-connection-upgrade";
pub const H2_HEADER_TCP_SRC: &str = "cf-cloudflared-proxy-src";
pub const H2_HEADER_RESPONSE_META: &str = "cf-cloudflared-response-meta";
pub const H2_HEADER_RESPONSE_USER: &str = "cf-cloudflared-response-headers";
pub const H2_UPGRADE_CONTROL_STREAM: &str = "control-stream";
pub const H2_UPGRADE_WEBSOCKET: &str = "websocket";
pub const H2_UPGRADE_CONFIGURATION: &str = "update-configuration";
pub const H2_RESPONSE_META_ORIGIN: &str = r#"{"src":"origin"}"#;
pub const H2_RESPONSE_META_CLOUDFLARED: &str = r#"{"src":"cloudflared"}"#;
pub const H2_RESPONSE_META_CLOUDFLARED_LIMITED: &str =
    r#"{"src":"cloudflared","flow_rate_limited":true}"#;

pub type RequestId = [u8; 16];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    #[serde(rename = "AccountTag")]
    pub account_tag: String,
    #[serde(rename = "TunnelSecret")]
    pub tunnel_secret: Vec<u8>,
    #[serde(rename = "TunnelID")]
    pub tunnel_id: Uuid,
    #[serde(rename = "Endpoint", default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
}

impl Credentials {
    pub fn auth(&self) -> TunnelAuth {
        TunnelAuth {
            account_tag: self.account_tag.clone(),
            tunnel_secret: self.tunnel_secret.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelToken {
    #[serde(rename = "a")]
    pub account_tag: String,
    #[serde(rename = "s", with = "serde_base64_bytes")]
    pub tunnel_secret: Vec<u8>,
    #[serde(rename = "t")]
    pub tunnel_id: Uuid,
    #[serde(rename = "e", default)]
    pub endpoint: String,
}

impl TunnelToken {
    pub fn into_credentials(self) -> Credentials {
        Credentials {
            account_tag: self.account_tag,
            tunnel_secret: self.tunnel_secret,
            tunnel_id: self.tunnel_id,
            endpoint: self.endpoint,
        }
    }
}

pub mod serde_base64_bytes {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawOrB64 {
            B64(String),
            Bytes(Vec<u8>),
        }
        match RawOrB64::deserialize(deserializer)? {
            RawOrB64::B64(s) => STANDARD.decode(s).map_err(serde::de::Error::custom),
            RawOrB64::Bytes(b) => Ok(b),
        }
    }
}

pub fn parse_token(token: &str) -> Result<Credentials> {
    let raw = STANDARD.decode(token.trim())?;
    let parsed: TunnelToken = serde_json::from_slice(&raw)?;
    Ok(parsed.into_credentials())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelAuth {
    pub account_tag: String,
    pub tunnel_secret: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamType {
    Data,
    Rpc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ConnectionType {
    Http = 0,
    Websocket = 1,
    Tcp = 2,
    Unknown(u16),
}

impl ConnectionType {
    pub fn from_u16(v: u16) -> Self {
        match v {
            0 => Self::Http,
            1 => Self::Websocket,
            2 => Self::Tcp,
            other => Self::Unknown(other),
        }
    }

    pub fn to_u16(self) -> u16 {
        match self {
            Self::Http => 0,
            Self::Websocket => 1,
            Self::Tcp => 2,
            Self::Unknown(v) => v,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Websocket => "websocket",
            Self::Tcp => "tcp",
            Self::Unknown(_) => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub key: String,
    pub val: String,
}

pub fn flow_connect_rate_limited_metadata() -> Vec<Metadata> {
    vec![Metadata {
        key: METADATA_FLOW_CONNECT_RATE_LIMITED.to_string(),
        val: "true".to_string(),
    }]
}

pub fn has_flow_connect_rate_limited(metadata: &[Metadata]) -> bool {
    metadata
        .iter()
        .any(|m| m.key == METADATA_FLOW_CONNECT_RATE_LIMITED && m.val == "true")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRequest {
    pub dest: String,
    pub conn_type: ConnectionType,
    pub metadata: Vec<Metadata>,
}

impl ConnectRequest {
    pub fn metadata_map(&self) -> HashMap<String, String> {
        let mut map = HashMap::with_capacity(self.metadata.len());
        for m in &self.metadata {
            map.insert(m.key.clone(), m.val.clone());
        }
        map
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectResponse {
    pub error: String,
    pub metadata: Vec<Metadata>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DatagramV2Type {
    Udp = 0,
    Ip = 1,
    IpWithTrace = 2,
    TracingSpan = 3,
}

impl DatagramV2Type {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Udp),
            1 => Some(Self::Ip),
            2 => Some(Self::IpWithTrace),
            3 => Some(Self::TracingSpan),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DatagramV3Type {
    Registration = 0,
    Payload = 1,
    Icmp = 2,
    RegistrationResponse = 3,
}

impl DatagramV3Type {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Registration),
            1 => Some(Self::Payload),
            2 => Some(Self::Icmp),
            3 => Some(Self::RegistrationResponse),
            _ => None,
        }
    }
}

#[async_trait]
pub trait DatagramSender: Send + Sync {
    fn send_datagram(&self, data: Vec<u8>) -> Result<()>;
    fn datagram_version(&self) -> &str {
        DEFAULT_DATAGRAM_VERSION
    }
    async fn open_rpc_stream(
        &self,
    ) -> Result<Box<dyn crate::transport::AsyncReadWrite + Send + Unpin>> {
        Err(CloudflaredError::Protocol(
            "sender does not support rpc streams".to_string(),
        ))
    }
}

#[async_trait]
pub trait ConnectResponseWriter: Send {
    async fn write_response(&mut self, error: Option<&str>, metadata: &[Metadata]) -> Result<()>;
    fn add_trailer(&mut self, _name: &str, _value: &str) {}
}

#[derive(Debug, Clone)]
pub struct RegistrationClientInfo {
    pub client_id: Vec<u8>,
    pub features: Vec<String>,
    pub version: String,
    pub arch: String,
}

#[derive(Debug, Clone)]
pub struct RegistrationConnectionOptions {
    pub client: RegistrationClientInfo,
    pub origin_local_ip: Option<IpAddr>,
    pub replace_existing: bool,
    pub compression_quality: u8,
    pub num_previous_attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationResult {
    pub connection_id: Uuid,
    pub location: String,
    pub tunnel_is_remotely_managed: bool,
}

pub fn serialize_headers(headers: &HeaderMap) -> String {
    let mut out = String::new();
    for (name, value) in headers {
        if !out.is_empty() {
            out.push(';');
        }
        out.push_str(&STANDARD_NO_PAD.encode(name.as_str().as_bytes()));
        out.push(':');
        out.push_str(&STANDARD_NO_PAD.encode(value.as_bytes()));
    }
    out
}

pub fn is_control_response_header(lower_name: &str) -> bool {
    lower_name.starts_with(':')
        || lower_name.starts_with("cf-int-")
        || lower_name.starts_with("cf-cloudflared-")
        || lower_name.starts_with("cf-proxy-")
}

pub fn is_websocket_client_header(lower_name: &str) -> bool {
    matches!(lower_name, "sec-websocket-accept" | "connection" | "upgrade")
}

pub async fn read_stream_signature<R: AsyncRead + Unpin>(reader: &mut R) -> Result<StreamType> {
    let mut sig = [0u8; 6];
    reader.read_exact(&mut sig).await?;
    if sig == DATA_STREAM_SIGNATURE {
        Ok(StreamType::Data)
    } else if sig == RPC_STREAM_SIGNATURE {
        Ok(StreamType::Rpc)
    } else {
        Err(CloudflaredError::Protocol("unknown stream signature".to_string()))
    }
}

pub async fn write_rpc_stream_signature<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<()> {
    writer.write_all(&RPC_STREAM_SIGNATURE).await?;
    writer.flush().await?;
    Ok(())
}

// Cap'n Proto helpers for ConnectRequest & ConnectResponse (quic_metadata_protocol.capnp)
pub struct RawStructBuilder<'a, const DATA: u16, const PTRS: u16>(pub StructBuilder<'a>);

impl<'a, const DATA: u16, const PTRS: u16> FromPointerBuilder<'a>
    for RawStructBuilder<'a, DATA, PTRS>
{
    fn init_pointer(pointer: PointerBuilder<'a>, _size: u32) -> Self {
        Self(pointer.init_struct(StructSize {
            data: DATA,
            pointers: PTRS,
        }))
    }

    fn get_from_pointer(
        pointer: PointerBuilder<'a>,
        default: Option<&'a [capnp::Word]>,
    ) -> capnp::Result<Self> {
        Ok(Self(pointer.get_struct(
            StructSize {
                data: DATA,
                pointers: PTRS,
            },
            default,
        )?))
    }
}

pub struct RawStructReader<'a>(pub StructReader<'a>);

impl<'a> FromPointerReader<'a> for RawStructReader<'a> {
    fn get_from_pointer(
        reader: &PointerReader<'a>,
        default: Option<&'a [capnp::Word]>,
    ) -> capnp::Result<Self> {
        Ok(Self(reader.get_struct(default)?))
    }
}

const METADATA_SIZE: StructSize = StructSize {
    data: 0,
    pointers: 2,
};

pub fn encode_connect_request_capnp(req: &ConnectRequest) -> Result<Vec<u8>> {
    let mut message = Builder::new_default();
    {
        let root_any: capnp::any_pointer::Builder<'_> = message.init_root();
        let mut st = root_any.init_as::<RawStructBuilder<'_, 1, 2>>().0;
        set_struct_text(&mut st, 0, &req.dest);
        st.set_data_field::<u16>(0, req.conn_type.to_u16());
        write_metadata_list(st.get_pointer_field(1), &req.metadata);
    }
    let mut buf = Vec::new();
    capnp::serialize::write_message(&mut buf, &message)?;
    Ok(buf)
}

pub fn decode_connect_request_capnp(bytes: &[u8]) -> Result<ConnectRequest> {
    let mut slice = bytes;
    let reader = capnp::serialize::read_message_from_flat_slice(&mut slice, ReaderOptions::new())?;
    decode_connect_request_from_reader(&reader)
}

pub fn decode_connect_request_from_reader<S: capnp::message::ReaderSegments>(
    reader: &capnp::message::Reader<S>,
) -> Result<ConnectRequest> {
    let root_any: capnp::any_pointer::Reader<'_> = reader.get_root()?;
    let st = root_any.get_as::<RawStructReader<'_>>()?.0;
    let dest = read_struct_text(&st, 0)?;
    let conn_type = ConnectionType::from_u16(st.get_data_field::<u16>(0));
    let metadata = read_metadata_list(st.get_pointer_field(1))?;
    Ok(ConnectRequest {
        dest,
        conn_type,
        metadata,
    })
}

pub fn encode_connect_response_capnp(resp: &ConnectResponse) -> Result<Vec<u8>> {
    let mut message: Builder<HeapAllocator> = Builder::new_default();
    {
        let root_any: capnp::any_pointer::Builder<'_> = message.init_root();
        let mut st = root_any.init_as::<RawStructBuilder<'_, 0, 2>>().0;
        set_struct_text(&mut st, 0, &resp.error);
        write_metadata_list(st.get_pointer_field(1), &resp.metadata);
    }
    let mut buf = Vec::new();
    capnp::serialize::write_message(&mut buf, &message)?;
    Ok(buf)
}

pub fn decode_connect_response_from_reader<S: capnp::message::ReaderSegments>(
    reader: &capnp::message::Reader<S>,
) -> Result<ConnectResponse> {
    let root_any: capnp::any_pointer::Reader<'_> = reader.get_root()?;
    let st = root_any.get_as::<RawStructReader<'_>>()?.0;
    let error = read_struct_text(&st, 0)?;
    let metadata = read_metadata_list(st.get_pointer_field(1))?;
    Ok(ConnectResponse { error, metadata })
}

pub async fn read_capnp_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<capnp::message::Reader<capnp::serialize::OwnedSegments>> {
    let seg_count_minus_one = reader.read_u32_le().await?;
    let seg_count = (seg_count_minus_one as usize)
        .checked_add(1)
        .ok_or_else(|| CloudflaredError::Protocol("invalid capnp segment count".to_string()))?;
    if seg_count > 512 {
        return Err(CloudflaredError::Protocol(
            "capnp message has too many segments".to_string(),
        ));
    }
    let mut header_words_bytes = Vec::with_capacity((1 + seg_count).div_ceil(2) * 8);
    header_words_bytes.extend_from_slice(&seg_count_minus_one.to_le_bytes());
    let mut total_words: usize = 0;
    for _ in 0..seg_count {
        let len_words = reader.read_u32_le().await?;
        total_words = total_words
            .checked_add(len_words as usize)
            .ok_or_else(|| CloudflaredError::Protocol("capnp message size overflow".to_string()))?;
        header_words_bytes.extend_from_slice(&len_words.to_le_bytes());
    }
    if !(1 + seg_count).is_multiple_of(2) {
        let pad = reader.read_u32_le().await?;
        header_words_bytes.extend_from_slice(&pad.to_le_bytes());
    }
    let body_bytes_len = total_words
        .checked_mul(8)
        .ok_or_else(|| CloudflaredError::Protocol("capnp body length overflow".to_string()))?;
    if body_bytes_len > 32 * 1024 * 1024 {
        return Err(CloudflaredError::Protocol(
            "capnp message exceeds 32 MiB limit".to_string(),
        ));
    }
    let mut full = Vec::with_capacity(header_words_bytes.len() + body_bytes_len);
    full.extend_from_slice(&header_words_bytes);
    let start = full.len();
    full.resize(start + body_bytes_len, 0);
    reader.read_exact(&mut full[start..]).await?;
    let mut slice: &[u8] = &full;
    Ok(capnp::serialize::read_message(
        &mut slice,
        ReaderOptions::new(),
    )?)
}

pub async fn read_connect_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<ConnectRequest> {
    let mut ver = [0u8; 2];
    reader.read_exact(&mut ver).await?;
    let msg = read_capnp_message(reader).await?;
    decode_connect_request_from_reader(&msg)
}

pub async fn write_connect_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &ConnectRequest,
) -> Result<()> {
    let encoded = encode_connect_request_capnp(req)?;
    writer.write_all(&DATA_STREAM_SIGNATURE).await?;
    writer.write_all(PROTOCOL_VERSION).await?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn write_connect_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    error: Option<&str>,
    metadata: &[Metadata],
) -> Result<()> {
    let resp = ConnectResponse {
        error: error.unwrap_or("").to_string(),
        metadata: metadata.to_vec(),
    };
    let encoded = encode_connect_response_capnp(&resp)?;
    writer.write_all(&DATA_STREAM_SIGNATURE).await?;
    writer.write_all(PROTOCOL_VERSION).await?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_connect_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<ConnectResponse> {
    let sig = read_stream_signature(reader).await?;
    if sig != StreamType::Data {
        return Err(CloudflaredError::Protocol(
            "expected data stream signature in connect response".to_string(),
        ));
    }
    let mut ver = [0u8; 2];
    reader.read_exact(&mut ver).await?;
    let msg = read_capnp_message(reader).await?;
    decode_connect_response_from_reader(&msg)
}

pub(crate) fn set_struct_text(st: &mut StructBuilder<'_>, index: usize, value: &str) {
    let mut builder = st
        .reborrow()
        .get_pointer_field(index)
        .init_text(value.len() as u32);
    builder.push_str(value);
}

pub(crate) fn set_struct_data(st: &mut StructBuilder<'_>, index: usize, value: &[u8]) {
    let dst = st
        .reborrow()
        .get_pointer_field(index)
        .init_data(value.len() as u32);
    dst.copy_from_slice(value);
}

pub(crate) fn read_struct_text(st: &StructReader<'_>, index: usize) -> Result<String> {
    let ptr = st.get_pointer_field(index);
    if ptr.is_null() {
        return Ok(String::new());
    }
    let text = capnp::text::Reader::get_from_pointer(&ptr, None)?;
    Ok(text
        .to_str()
        .map_err(|_| CloudflaredError::Protocol("invalid utf-8 in capnp text".to_string()))?
        .to_string())
}

pub(crate) fn read_struct_data(st: &StructReader<'_>, index: usize) -> Result<Vec<u8>> {
    let ptr = st.get_pointer_field(index);
    if ptr.is_null() {
        return Ok(Vec::new());
    }
    let data = capnp::data::Reader::get_from_pointer(&ptr, None)?;
    Ok(data.to_vec())
}

fn write_metadata_list(ptr: PointerBuilder<'_>, items: &[Metadata]) {
    let mut list = ptr.init_struct_list(items.len() as u32, METADATA_SIZE);
    for (idx, item) in items.iter().enumerate() {
        let mut elem = list.reborrow().get_struct_element(idx as u32);
        set_struct_text(&mut elem, 0, &item.key);
        set_struct_text(&mut elem, 1, &item.val);
    }
}

fn read_metadata_list(ptr: PointerReader<'_>) -> Result<Vec<Metadata>> {
    if ptr.is_null() {
        return Ok(Vec::new());
    }
    let list = ptr.get_list(capnp::private::layout::ElementSize::InlineComposite, None)?;
    let mut out = Vec::with_capacity(list.len() as usize);
    for idx in 0..list.len() {
        let elem = list.get_struct_element(idx);
        out.push(Metadata {
            key: read_struct_text(&elem, 0)?,
            val: read_struct_text(&elem, 1)?,
        });
    }
    Ok(out)
}
