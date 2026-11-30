use crate::error::{CloudflaredError, Result};
use crate::icmp::{IcmpBridge, IcmpRouteHandler, WireVersion};
use crate::protocol::{
    DatagramSender, DatagramV2Type, DatagramV3Type, MAX_V3_UDP_PAYLOAD_LEN, RequestId,
    TYPE_ID_LENGTH,
};
use crate::tunnelrpc::unregister_udp_session_over_stream;
use futures::future::BoxFuture;
use parking_lot::{Mutex, RwLock};
use sing::buf::UDP_BUFFER_SIZE;
use sing::{ArcPacketConn, CancelToken, PacketBuf, Socksaddr};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use uuid::Uuid;

pub const SESSION_ID_LENGTH: usize = 16;
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(210);
pub const ORIGIN_UDP_WRITE_TIMEOUT: Duration = Duration::from_millis(200);

pub const V3_REGISTRATION_FLAG_LEN: usize = 1;
pub const V3_REGISTRATION_PORT_LEN: usize = 2;
pub const V3_REGISTRATION_IDLE_LEN: usize = 2;
pub const V3_REQUEST_ID_LENGTH: usize = 16;
pub const V3_IPV4_ADDR_LEN: usize = 4;
pub const V3_IPV6_ADDR_LEN: usize = 16;
pub const V3_PAYLOAD_HEADER_LEN: usize = 1 + V3_REQUEST_ID_LENGTH;
pub const V3_REGISTRATION_RESP_LEN: usize = 1 + 1 + V3_REQUEST_ID_LENGTH + 2;

pub const V3_FLAG_IPV6: u8 = 0x01;
pub const V3_FLAG_TRACED: u8 = 0x02;
pub const V3_FLAG_BUNDLE: u8 = 0x04;

pub const V3_RESPONSE_OK: u8 = 0x00;
pub const V3_RESPONSE_DESTINATION_UNREACHABLE: u8 = 0x01;
pub const V3_RESPONSE_UNABLE_TO_BIND_SOCKET: u8 = 0x02;
pub const V3_RESPONSE_TOO_MANY_ACTIVE_FLOWS: u8 = 0x03;
pub const V3_RESPONSE_ERROR_WITH_MSG: u8 = 0xff;

pub type PacketDialFn =
    Arc<dyn Fn(CancelToken, Socksaddr) -> BoxFuture<'static, Result<ArcPacketConn>> + Send + Sync>;

#[derive(Default)]
pub struct FlowLimiter {
    active: AtomicU64,
}

impl FlowLimiter {
    pub fn new() -> Self {
        Self {
            active: AtomicU64::new(0),
        }
    }

    pub fn acquire(&self, limit: u64) -> bool {
        if limit == 0 {
            return true;
        }
        loop {
            let cur = self.active.load(Ordering::Acquire);
            if cur >= limit {
                return false;
            }
            if self
                .active
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    pub fn release(&self, limit: u64) {
        if limit == 0 {
            return;
        }
        loop {
            let cur = self.active.load(Ordering::Acquire);
            if cur == 0 {
                return;
            }
            if self
                .active
                .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }

    pub fn active_count(&self) -> u64 {
        self.active.load(Ordering::Acquire)
    }
}

#[derive(Clone)]
pub struct MuxerContext {
    pub cancel: CancelToken,
    pub max_active_flows: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub flow_limiter: Arc<FlowLimiter>,
    pub dial_packet: PacketDialFn,
    pub icmp_handler: Option<Arc<dyn IcmpRouteHandler>>,
}

struct UdpSessionState {
    closed_by_remote: bool,
    close_reason: String,
}

pub struct UdpSession {
    id: Uuid,
    destination: SocketAddr,
    close_after_idle: Duration,
    origin: ArcPacketConn,
    sender: Arc<dyn DatagramSender>,
    write_tx: mpsc::Sender<Vec<u8>>,
    write_rx: tokio::sync::Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    cancel: CancelToken,
    closed: AtomicBool,
    active_at: RwLock<Instant>,
    state: RwLock<UdpSessionState>,
}

impl UdpSession {
    fn new(
        parent_cancel: &CancelToken,
        id: Uuid,
        destination: SocketAddr,
        close_after_idle: Duration,
        origin: ArcPacketConn,
        sender: Arc<dyn DatagramSender>,
    ) -> Arc<Self> {
        let (write_tx, write_rx) = mpsc::channel(256);
        Arc::new(Self {
            id,
            destination,
            close_after_idle,
            origin,
            sender,
            write_tx,
            write_rx: tokio::sync::Mutex::new(Some(write_rx)),
            cancel: parent_cancel.child(),
            closed: AtomicBool::new(false),
            active_at: RwLock::new(Instant::now()),
            state: RwLock::new(UdpSessionState {
                closed_by_remote: false,
                close_reason: String::new(),
            }),
        })
    }

    pub fn write_to_origin(&self, payload: &[u8]) {
        let _ = self.write_tx.try_send(payload.to_vec());
    }

    fn mark_active(&self) {
        *self.active_at.write() = Instant::now();
    }

    fn last_active(&self) -> Instant {
        *self.active_at.read()
    }

    fn mark_remote_closed(&self, message: String) {
        let mut st = self.state.write();
        st.closed_by_remote = true;
        if !message.is_empty() {
            st.close_reason = message;
        } else if st.close_reason.is_empty() {
            st.close_reason = "unregistered by edge".to_string();
        }
    }

    fn remote_closed(&self) -> bool {
        self.state.read().closed_by_remote
    }

    fn close_reason(&self) -> String {
        let r = self.state.read().close_reason.clone();
        if r.is_empty() {
            "session closed".to_string()
        } else {
            r
        }
    }

    fn close_with_reason(&self, reason: &str) {
        {
            let mut st = self.state.write();
            if st.close_reason.is_empty() {
                st.close_reason = reason.to_string();
            }
        }
        self.close();
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.cancel.cancel();
            let origin = Arc::clone(&self.origin);
            tokio::spawn(async move {
                let _ = origin.close().await;
            });
        }
    }

    async fn serve(self: &Arc<Self>) {
        let Some(mut write_rx) = self.write_rx.lock().await.take() else {
            return;
        };

        let s_read = Arc::clone(self);
        let read_task = tokio::spawn(async move {
            loop {
                let mut buf = PacketBuf::with_size(UDP_BUFFER_SIZE);
                let res = tokio::select! {
                    _ = s_read.cancel.cancelled() => break,
                    r = s_read.origin.read_packet(&mut buf) => r,
                };
                match res {
                    Ok(_) => {
                        s_read.mark_active();
                        let payload = buf.bytes();
                        let mut dgram =
                            Vec::with_capacity(payload.len() + SESSION_ID_LENGTH + TYPE_ID_LENGTH);
                        dgram.extend_from_slice(payload);
                        dgram.extend_from_slice(s_read.id.as_bytes());
                        dgram.push(DatagramV2Type::Udp as u8);
                        let _ = s_read.sender.send_datagram(dgram);
                    }
                    Err(e) => {
                        s_read.close_with_reason(&e.to_string());
                        break;
                    }
                }
            }
        });

        let s_write = Arc::clone(self);
        let dst_socks = Socksaddr::from_socket_addr(self.destination);
        let write_task = tokio::spawn(async move {
            loop {
                let payload = tokio::select! {
                    _ = s_write.cancel.cancelled() => break,
                    item = write_rx.recv() => match item {
                        Some(p) => p,
                        None => break,
                    }
                };
                let write_res = tokio::time::timeout(
                    ORIGIN_UDP_WRITE_TIMEOUT,
                    s_write
                        .origin
                        .write_packet(PacketBuf::from(payload), &dst_socks),
                )
                .await;
                match write_res {
                    Ok(Ok(())) => s_write.mark_active(),
                    Ok(Err(e)) => {
                        s_write.close_with_reason(&e.to_string());
                        break;
                    }
                    Err(_) => {
                        s_write.close_with_reason("write timeout");
                        break;
                    }
                }
            }
        });

        let mut tick_interval = self.close_after_idle / 2;
        if tick_interval.is_zero() || tick_interval > Duration::from_secs(10) {
            tick_interval = Duration::from_secs(1);
        }
        let mut ticker = tokio::time::interval(tick_interval);
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => {
                    self.close_with_reason("connection closed");
                    break;
                }
                _ = ticker.tick() => {
                    if self.last_active().elapsed() >= self.close_after_idle {
                        self.close_with_reason("idle timeout");
                        break;
                    }
                }
            }
        }

        let _ = read_task.await;
        let _ = write_task.await;
    }
}

pub struct DatagramV2Muxer {
    context: MuxerContext,
    sender: Arc<dyn DatagramSender>,
    icmp: IcmpBridge,
    sessions: Arc<RwLock<HashMap<Uuid, Arc<UdpSession>>>>,
}

impl DatagramV2Muxer {
    pub fn new(context: MuxerContext, sender: Arc<dyn DatagramSender>) -> Arc<Self> {
        let icmp = IcmpBridge::new(
            context.icmp_handler.clone(),
            Arc::clone(&sender),
            WireVersion::V2,
        );
        Arc::new(Self {
            context,
            sender,
            icmp,
            sessions: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn handle_datagram(&self, data: &[u8]) {
        if data.len() < TYPE_ID_LENGTH {
            return;
        }
        let Some(dgram_type) = DatagramV2Type::from_u8(data[data.len() - TYPE_ID_LENGTH]) else {
            return;
        };
        let payload = &data[..data.len() - TYPE_ID_LENGTH];
        match dgram_type {
            DatagramV2Type::Udp => self.handle_udp_datagram(payload),
            DatagramV2Type::Ip | DatagramV2Type::IpWithTrace => {
                let _ = self.icmp.handle_v2(dgram_type, payload);
            }
            DatagramV2Type::TracingSpan => {}
        }
    }

    fn handle_udp_datagram(&self, data: &[u8]) {
        if data.len() < SESSION_ID_LENGTH {
            return;
        }
        let payload = &data[..data.len() - SESSION_ID_LENGTH];
        let Ok(session_id) = Uuid::from_slice(&data[data.len() - SESSION_ID_LENGTH..]) else {
            return;
        };
        let session = self.sessions.read().get(&session_id).cloned();
        if let Some(sess) = session {
            sess.write_to_origin(payload);
        }
    }

    pub async fn register_session(
        self: &Arc<Self>,
        session_id: Uuid,
        destination_ip: IpAddr,
        destination_port: u16,
        mut close_after_idle: Duration,
    ) -> Result<()> {
        if close_after_idle.is_zero() {
            close_after_idle = DEFAULT_UDP_IDLE_TIMEOUT;
        }
        if self.sessions.read().contains_key(&session_id) {
            return Ok(());
        }

        let limit = (self.context.max_active_flows)();
        if !self.context.flow_limiter.acquire(limit) {
            return Err(CloudflaredError::TooManyActiveFlows);
        }

        let destination = SocketAddr::new(destination_ip, destination_port);
        let origin = match (self.context.dial_packet)(
            self.context.cancel.child(),
            Socksaddr::from_socket_addr(destination),
        )
        .await
        {
            Ok(conn) => conn,
            Err(err) => {
                self.context.flow_limiter.release(limit);
                return Err(err);
            }
        };

        let session = UdpSession::new(
            &self.context.cancel,
            session_id,
            destination,
            close_after_idle,
            origin,
            Arc::clone(&self.sender),
        );

        {
            let mut guard = self.sessions.write();
            if guard.contains_key(&session_id) {
                session.close();
                self.context.flow_limiter.release(limit);
                return Ok(());
            }
            guard.insert(session_id, Arc::clone(&session));
        }

        let muxer = Arc::clone(self);
        tokio::spawn(async move {
            session.serve().await;
            {
                let mut guard = muxer.sessions.write();
                if let Some(cur) = guard.get(&session.id)
                    && Arc::ptr_eq(cur, &session)
                {
                    guard.remove(&session.id);
                }
            }
            muxer.context.flow_limiter.release(limit);

            if !session.remote_closed()
                && let Ok(stream) = muxer.sender.open_rpc_stream().await
            {
                let _ = unregister_udp_session_over_stream(
                    stream,
                    session.id,
                    session.close_reason(),
                )
                .await;
            }
        });

        Ok(())
    }

    pub fn unregister_session(&self, session_id: Uuid, message: String) {
        let removed = self.sessions.write().remove(&session_id);
        if let Some(session) = removed {
            session.mark_remote_closed(message);
            session.close();
        }
    }

    pub fn close(&self) {
        let all: Vec<Arc<UdpSession>> = self
            .sessions
            .write()
            .drain()
            .map(|(_, s)| s)
            .collect();
        for s in all {
            s.close();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V3RegistrationState {
    New,
    Existing,
    Migrated,
}

pub struct V3Session {
    id: RequestId,
    destination: SocketAddr,
    close_after_idle: Duration,
    origin: ArcPacketConn,
    write_tx: mpsc::Sender<Vec<u8>>,
    write_rx: tokio::sync::Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    sender: RwLock<Arc<dyn DatagramSender>>,
    conn_cancel: RwLock<CancelToken>,
    cancel_notify_tx: mpsc::Sender<CancelToken>,
    cancel_notify_rx: tokio::sync::Mutex<Option<mpsc::Receiver<CancelToken>>>,
    session_cancel: CancelToken,
    closed: AtomicBool,
    active_at: RwLock<Instant>,
}

impl V3Session {
    fn new(
        id: RequestId,
        destination: SocketAddr,
        close_after_idle: Duration,
        origin: ArcPacketConn,
        sender: Arc<dyn DatagramSender>,
        conn_cancel: CancelToken,
    ) -> Arc<Self> {
        let (write_tx, write_rx) = mpsc::channel(512);
        let (cancel_notify_tx, cancel_notify_rx) = mpsc::channel(2);
        Arc::new(Self {
            id,
            destination,
            close_after_idle,
            origin,
            write_tx,
            write_rx: tokio::sync::Mutex::new(Some(write_rx)),
            sender: RwLock::new(sender),
            conn_cancel: RwLock::new(conn_cancel),
            cancel_notify_tx,
            cancel_notify_rx: tokio::sync::Mutex::new(Some(cancel_notify_rx)),
            session_cancel: CancelToken::new(),
            closed: AtomicBool::new(false),
            active_at: RwLock::new(Instant::now()),
        })
    }

    pub fn write_to_origin(&self, payload: &[u8]) {
        let _ = self.write_tx.try_send(payload.to_vec());
    }

    fn mark_active(&self) {
        *self.active_at.write() = Instant::now();
    }

    fn last_active(&self) -> Instant {
        *self.active_at.read()
    }

    fn update_cancel(&self, cancel: CancelToken) {
        *self.conn_cancel.write() = cancel.clone();
        let _ = self.cancel_notify_tx.try_send(cancel);
    }

    fn migrate(&self, sender: Arc<dyn DatagramSender>, cancel: CancelToken) {
        *self.sender.write() = sender;
        self.update_cancel(cancel);
    }

    fn send_payload_to_edge(&self, payload: &[u8]) -> Result<()> {
        let mut data = Vec::with_capacity(V3_PAYLOAD_HEADER_LEN + payload.len());
        data.push(DatagramV3Type::Payload as u8);
        data.extend_from_slice(&self.id);
        data.extend_from_slice(payload);
        let sender = self.sender.read().clone();
        sender.send_datagram(data)
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.session_cancel.cancel();
            let origin = Arc::clone(&self.origin);
            tokio::spawn(async move {
                let _ = origin.close().await;
            });
        }
    }

    async fn serve(self: &Arc<Self>) {
        let Some(mut write_rx) = self.write_rx.lock().await.take() else {
            return;
        };
        let Some(mut cancel_rx) = self.cancel_notify_rx.lock().await.take() else {
            return;
        };

        let s_read = Arc::clone(self);
        let read_task = tokio::spawn(async move {
            loop {
                let mut buf = PacketBuf::with_size(UDP_BUFFER_SIZE);
                let res = tokio::select! {
                    _ = s_read.session_cancel.cancelled() => break,
                    r = s_read.origin.read_packet(&mut buf) => r,
                };
                match res {
                    Ok(_) => {
                        let payload = buf.bytes();
                        if payload.len() > MAX_V3_UDP_PAYLOAD_LEN {
                            continue;
                        }
                        s_read.mark_active();
                        if s_read.send_payload_to_edge(payload).is_err() {
                            s_read.close();
                            break;
                        }
                    }
                    Err(_) => {
                        s_read.close();
                        break;
                    }
                }
            }
        });

        let s_write = Arc::clone(self);
        let dst_socks = Socksaddr::from_socket_addr(self.destination);
        let write_task = tokio::spawn(async move {
            loop {
                let payload = tokio::select! {
                    _ = s_write.session_cancel.cancelled() => break,
                    item = write_rx.recv() => match item {
                        Some(p) => p,
                        None => break,
                    }
                };
                let write_res = tokio::time::timeout(
                    ORIGIN_UDP_WRITE_TIMEOUT,
                    s_write
                        .origin
                        .write_packet(PacketBuf::from(payload), &dst_socks),
                )
                .await;
                match write_res {
                    Ok(Ok(())) => s_write.mark_active(),
                    Ok(Err(e)) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => continue,
                    Ok(Err(_)) => {
                        s_write.close();
                        break;
                    }
                }
            }
        });

        let mut active_conn_cancel = self.conn_cancel.read().clone();
        let mut tick_interval = self.close_after_idle / 2;
        if tick_interval.is_zero() || tick_interval > Duration::from_secs(10) {
            tick_interval = Duration::from_secs(1);
        }
        let mut ticker = tokio::time::interval(tick_interval);
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = self.session_cancel.cancelled() => break,
                _ = active_conn_cancel.cancelled() => {
                    let latest = self.conn_cancel.read().clone();
                    if !latest.is_cancelled() {
                        active_conn_cancel = latest;
                        continue;
                    }
                    self.close();
                    break;
                }
                Some(new_cancel) = cancel_rx.recv() => {
                    active_conn_cancel = new_cancel;
                }
                _ = ticker.tick() => {
                    if self.last_active().elapsed() >= self.close_after_idle {
                        self.close();
                        break;
                    }
                }
            }
        }

        let _ = read_task.await;
        let _ = write_task.await;
    }
}

#[derive(Default)]
pub struct DatagramV3SessionManager {
    sessions: Mutex<HashMap<RequestId, Arc<V3Session>>>,
}

impl DatagramV3SessionManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(HashMap::new()),
        })
    }

    pub async fn register(
        self: &Arc<Self>,
        muxer_ctx: &MuxerContext,
        conn_cancel: CancelToken,
        request_id: RequestId,
        destination: SocketAddr,
        close_after_idle: Duration,
        sender: Arc<dyn DatagramSender>,
    ) -> Result<(Arc<V3Session>, V3RegistrationState)> {
        {
            let guard = self.sessions.lock();
            if let Some(existing) = guard.get(&request_id).cloned() {
                let same_sender = {
                    let cur = existing.sender.read();
                    Arc::ptr_eq(&*cur, &sender)
                };
                if same_sender {
                    existing.update_cancel(conn_cancel);
                    existing.mark_active();
                    return Ok((existing, V3RegistrationState::Existing));
                }
                existing.migrate(sender, conn_cancel);
                existing.mark_active();
                return Ok((existing, V3RegistrationState::Migrated));
            }
        }

        let limit = (muxer_ctx.max_active_flows)();
        if !muxer_ctx.flow_limiter.acquire(limit) {
            return Err(CloudflaredError::TooManyActiveFlows);
        }

        let origin = match (muxer_ctx.dial_packet)(
            conn_cancel.child(),
            Socksaddr::from_socket_addr(destination),
        )
        .await
        {
            Ok(conn) => conn,
            Err(err) => {
                muxer_ctx.flow_limiter.release(limit);
                return Err(err);
            }
        };

        let session = V3Session::new(
            request_id,
            destination,
            close_after_idle,
            origin,
            sender,
            conn_cancel,
        );

        {
            let mut guard = self.sessions.lock();
            if let Some(existing) = guard.get(&request_id).cloned() {
                session.close();
                muxer_ctx.flow_limiter.release(limit);
                existing.mark_active();
                return Ok((existing, V3RegistrationState::Existing));
            }
            guard.insert(request_id, Arc::clone(&session));
        }

        let mgr = Arc::clone(self);
        let limiter = Arc::clone(&muxer_ctx.flow_limiter);
        let session_bg = Arc::clone(&session);
        tokio::spawn(async move {
            session_bg.serve().await;
            {
                let mut guard = mgr.sessions.lock();
                if let Some(cur) = guard.get(&session_bg.id)
                    && Arc::ptr_eq(cur, &session_bg)
                {
                    guard.remove(&session_bg.id);
                }
            }
            limiter.release(limit);
        });

        Ok((session, V3RegistrationState::New))
    }

    pub fn get(&self, request_id: &RequestId) -> Option<Arc<V3Session>> {
        self.sessions.lock().get(request_id).cloned()
    }

    pub fn close_all(&self) {
        let sessions: Vec<Arc<V3Session>> = self
            .sessions
            .lock()
            .drain()
            .map(|(_, s)| s)
            .collect();
        for s in sessions {
            s.close();
        }
    }
}

pub struct DatagramV3Muxer {
    context: MuxerContext,
    sender: Arc<dyn DatagramSender>,
    icmp: IcmpBridge,
    manager: Arc<DatagramV3SessionManager>,
}

impl DatagramV3Muxer {
    pub fn new(
        context: MuxerContext,
        sender: Arc<dyn DatagramSender>,
        manager: Arc<DatagramV3SessionManager>,
    ) -> Arc<Self> {
        let icmp = IcmpBridge::new(
            context.icmp_handler.clone(),
            Arc::clone(&sender),
            WireVersion::V3,
        );
        Arc::new(Self {
            context,
            sender,
            icmp,
            manager,
        })
    }

    pub async fn handle_datagram(self: &Arc<Self>, conn_cancel: CancelToken, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let Some(dtype) = DatagramV3Type::from_u8(data[0]) else {
            return;
        };
        let payload = &data[1..];
        match dtype {
            DatagramV3Type::Registration => self.handle_registration(conn_cancel, payload).await,
            DatagramV3Type::Payload => self.handle_payload(payload),
            DatagramV3Type::Icmp => {
                let _ = self.icmp.handle_v3(payload);
            }
            DatagramV3Type::RegistrationResponse => {}
        }
    }

    async fn handle_registration(&self, conn_cancel: CancelToken, data: &[u8]) {
        let base = V3_REGISTRATION_FLAG_LEN
            + V3_REGISTRATION_PORT_LEN
            + V3_REGISTRATION_IDLE_LEN
            + V3_REQUEST_ID_LENGTH;
        if data.len() < base {
            return;
        }
        let flags = data[0];
        let dst_port = u16::from_be_bytes([data[1], data[2]]);
        let idle_secs = u16::from_be_bytes([data[3], data[4]]);
        let mut req_id: RequestId = [0u8; V3_REQUEST_ID_LENGTH];
        req_id.copy_from_slice(&data[5..5 + V3_REQUEST_ID_LENGTH]);

        let mut offset = 5 + V3_REQUEST_ID_LENGTH;
        let dst_ip = if (flags & V3_FLAG_IPV6) != 0 {
            if data.len() < offset + V3_IPV6_ADDR_LEN {
                self.send_registration_response(
                    req_id,
                    V3_RESPONSE_ERROR_WITH_MSG,
                    "registration too short for IPv6",
                );
                return;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[offset..offset + V3_IPV6_ADDR_LEN]);
            offset += V3_IPV6_ADDR_LEN;
            IpAddr::V6(Ipv6Addr::from(octets))
        } else {
            if data.len() < offset + V3_IPV4_ADDR_LEN {
                self.send_registration_response(
                    req_id,
                    V3_RESPONSE_ERROR_WITH_MSG,
                    "registration too short for IPv4",
                );
                return;
            }
            let octets = [
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ];
            offset += V3_IPV4_ADDR_LEN;
            IpAddr::V4(Ipv4Addr::from(octets))
        };

        if dst_ip.is_unspecified() || dst_port == 0 {
            self.send_registration_response(req_id, V3_RESPONSE_DESTINATION_UNREACHABLE, "");
            return;
        }

        let mut close_after_idle = Duration::from_secs(u64::from(idle_secs));
        if close_after_idle.is_zero() {
            close_after_idle = DEFAULT_UDP_IDLE_TIMEOUT;
        }

        let destination = SocketAddr::new(dst_ip, dst_port);
        match self
            .manager
            .register(
                &self.context,
                conn_cancel,
                req_id,
                destination,
                close_after_idle,
                Arc::clone(&self.sender),
            )
            .await
        {
            Ok((session, _state)) => {
                self.send_registration_response(req_id, V3_RESPONSE_OK, "");
                if (flags & V3_FLAG_BUNDLE) != 0 && data.len() > offset {
                    session.write_to_origin(&data[offset..]);
                }
            }
            Err(CloudflaredError::TooManyActiveFlows) => {
                self.send_registration_response(req_id, V3_RESPONSE_TOO_MANY_ACTIVE_FLOWS, "");
            }
            Err(_) => {
                self.send_registration_response(req_id, V3_RESPONSE_UNABLE_TO_BIND_SOCKET, "");
            }
        }
    }

    fn handle_payload(&self, data: &[u8]) {
        if data.len() < V3_REQUEST_ID_LENGTH
            || data.len() > V3_REQUEST_ID_LENGTH + MAX_V3_UDP_PAYLOAD_LEN
        {
            return;
        }
        let mut req_id: RequestId = [0u8; V3_REQUEST_ID_LENGTH];
        req_id.copy_from_slice(&data[..V3_REQUEST_ID_LENGTH]);
        let payload = &data[V3_REQUEST_ID_LENGTH..];
        if let Some(session) = self.manager.get(&req_id) {
            session.write_to_origin(payload);
        }
    }

    fn send_registration_response(&self, req_id: RequestId, code: u8, err_msg: &str) {
        let err_bytes = err_msg.as_bytes();
        let mut buf = Vec::with_capacity(V3_REGISTRATION_RESP_LEN + err_bytes.len());
        buf.push(DatagramV3Type::RegistrationResponse as u8);
        buf.push(code);
        buf.extend_from_slice(&req_id);
        buf.extend_from_slice(&(err_bytes.len() as u16).to_be_bytes());
        buf.extend_from_slice(err_bytes);
        let _ = self.sender.send_datagram(buf);
    }

    pub fn close(&self) {}
}
