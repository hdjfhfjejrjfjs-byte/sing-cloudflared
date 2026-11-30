use crate::access::{AccessValidatorCache, JwksFetcher};
use crate::config::{ConfigManager, IpRulePolicy, UpdateResult};
use crate::datagram::{
    DatagramV2Muxer, DatagramV3Muxer, DatagramV3SessionManager, FlowLimiter, MuxerContext,
};
use crate::discovery::{
    DEFAULT_FEATURE_REFRESH_INTERVAL, EdgeAddr, EdgeAddrPool, FeatureSelector, Resolver,
    discover_edge,
};
use crate::dispatch::RequestDispatcher;
use crate::error::{CloudflaredError, Result};
use crate::icmp::IcmpRouteHandler;
use crate::protocol::{
    ConnectRequest, ConnectResponseWriter, Credentials, DATAGRAM_VERSION_V3,
    DEFAULT_DATAGRAM_VERSION, DatagramSender, parse_token,
};
use crate::transport::{
    BoxReadWrite, DEFAULT_PROTOCOL_RETRY, FEATURE_POST_QUANTUM, Http2Connection,
    Http2ConnectionParams, Http2TunnelHandler, PROTOCOL_HTTP2, PROTOCOL_QUIC, ProtocolSelector,
    QuicConnection, QuicConnectionParams, QuicSharedStream, TunnelStreamHandler, has_feature,
    normalize_protocol,
};
use crate::tunnelrpc::{CloudflaredRpcHandler, serve_rpc_stream};
use async_trait::async_trait;
use futures::future::BoxFuture;
use parking_lot::Mutex;
use rand::Rng;
use sing::{CancelToken, Dialer, Logger, NopLogger, Socksaddr, SystemDialer};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use uuid::Uuid;

pub const DEFAULT_GRACE_PERIOD: Duration = Duration::from_secs(30);
pub const FIRST_CONNECTION_READY_TIMEOUT: Duration = Duration::from_secs(15);
pub const BACKOFF_BASE_TIME: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX_TIME: Duration = Duration::from_secs(120);

pub type RenewCredentialsFn =
    Arc<dyn Fn(CancelToken) -> BoxFuture<'static, Result<Credentials>> + Send + Sync>;

#[derive(Clone)]
pub struct LocallyManagedOptions {
    pub credentials: Option<Credentials>,
    pub service: String,
    pub renew: Option<RenewCredentialsFn>,
}

pub struct ServiceOptions {
    pub logger: Option<Arc<dyn Logger>>,
    pub connection_dialer: Option<Arc<dyn Dialer>>,
    pub control_dialer: Option<Arc<dyn Dialer>>,
    pub tunnel_dialer: Option<Arc<dyn Dialer>>,
    pub control_resolver: Option<Arc<dyn Resolver>>,
    pub tunnel_resolver: Option<Arc<dyn Resolver>>,
    pub icmp_handler: Option<Arc<dyn IcmpRouteHandler>>,
    pub token: String,
    pub locally_managed: Option<LocallyManagedOptions>,
    pub ha_connections: usize,
    pub protocol: String,
    pub post_quantum: bool,
    pub edge_ip_version: u8,
    pub datagram_version: String,
    pub grace_period: Duration,
    pub region: String,
    pub client_version: String,
    pub custom_edge_tls: Option<Arc<rustls::ClientConfig>>,
    pub custom_jwks_fetcher: Option<Arc<dyn JwksFetcher>>,
}

impl Default for ServiceOptions {
    fn default() -> Self {
        Self {
            logger: None,
            connection_dialer: None,
            control_dialer: None,
            tunnel_dialer: None,
            control_resolver: None,
            tunnel_resolver: None,
            icmp_handler: None,
            token: String::new(),
            locally_managed: None,
            ha_connections: 0,
            protocol: String::new(),
            post_quantum: false,
            edge_ip_version: 0,
            datagram_version: String::new(),
            grace_period: DEFAULT_GRACE_PERIOD,
            region: String::new(),
            client_version: "sing-cloudflared".to_string(),
            custom_edge_tls: None,
            custom_jwks_fetcher: None,
        }
    }
}

#[derive(Debug, Clone)]
struct ConnectionState {
    protocol: String,
    retries: u8,
}

pub fn connection_retry_decision(err: &CloudflaredError) -> (bool, bool) {
    if err.is_non_remote_managed() {
        (false, true)
    } else if err.is_permanent_registration() || err.is_unauthorized() {
        (false, false)
    } else {
        (true, false)
    }
}

pub fn backoff_duration(retries: u8) -> Duration {
    let shift = retries.min(7) as u32;
    let mut backoff = BACKOFF_BASE_TIME.saturating_mul(1u32 << shift);
    if backoff > BACKOFF_MAX_TIME {
        backoff = BACKOFF_MAX_TIME;
    }
    let half_ms = (backoff.as_millis() as u64 / 2).max(1);
    let jitter_ms = rand::thread_rng().gen_range(0..half_ms);
    Duration::from_millis(half_ms + jitter_ms)
}

pub fn effective_ha_connections(requested: usize, available_addrs: usize) -> usize {
    requested.min(available_addrs).max(1)
}

pub struct Service {
    cancel: CancelToken,
    logger: Arc<dyn Logger>,
    connection_dialer: Option<Arc<dyn Dialer>>,
    control_dialer: Arc<dyn Dialer>,
    tunnel_dialer: Arc<dyn Dialer>,
    control_resolver: Option<Arc<dyn Resolver>>,
    tunnel_resolver: Option<Arc<dyn Resolver>>,
    icmp_handler: Option<Arc<dyn IcmpRouteHandler>>,
    client_version: String,
    locally_managed: Option<LocallyManagedOptions>,
    credentials: Mutex<Credentials>,
    connector_id: Uuid,
    ha_connections: Mutex<usize>,
    post_quantum: bool,
    protocol_selector: ProtocolSelector,
    region: String,
    edge_ip_version: u8,
    feature_selector: Arc<FeatureSelector>,
    grace_period: Duration,
    config_manager: Arc<ConfigManager>,
    flow_limiter: Arc<FlowLimiter>,
    access_cache: Arc<AccessValidatorCache>,
    dispatcher: Arc<RequestDispatcher>,
    custom_edge_tls: Option<Arc<rustls::ClientConfig>>,

    datagram_v2_muxers: Mutex<HashMap<usize, Arc<DatagramV2Muxer>>>,
    datagram_v3_muxers: Mutex<HashMap<usize, Arc<DatagramV3Muxer>>>,
    datagram_v3_manager: Arc<DatagramV3SessionManager>,

    connected_indices: Mutex<HashSet<u8>>,
    connected_tx: mpsc::UnboundedSender<u8>,
    connected_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<u8>>,
    connection_states: Mutex<Vec<ConnectionState>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Service {
    pub fn new(options: ServiceOptions) -> Result<Arc<Self>> {
        let mut ha_connections = options.ha_connections;
        let (credentials, config_manager) = if let Some(lm) = &options.locally_managed {
            if !options.token.is_empty() {
                return Err(CloudflaredError::Config(
                    "token and locally managed tunnel are mutually exclusive".to_string(),
                ));
            }
            let creds = match &lm.credentials {
                Some(c) => c.clone(),
                None => {
                    if lm.renew.is_none() {
                        return Err(CloudflaredError::Config("missing credentials".to_string()));
                    }
                    Credentials {
                        account_tag: String::new(),
                        tunnel_secret: Vec::new(),
                        tunnel_id: Uuid::nil(),
                        endpoint: String::new(),
                    }
                }
            };
            if ha_connections == 0 {
                ha_connections = 1;
            }
            (creds, Arc::new(ConfigManager::new_local(&lm.service)?))
        } else {
            if options.token.is_empty() {
                return Err(CloudflaredError::Config("missing token".to_string()));
            }
            let creds = parse_token(&options.token)?;
            if ha_connections == 0 {
                ha_connections = 4;
            }
            (creds, Arc::new(ConfigManager::new()?))
        };

        let normalized_protocol = normalize_protocol(&options.protocol)?;
        let protocol_selector = ProtocolSelector::new(&normalized_protocol, options.post_quantum)?;

        if !matches!(options.edge_ip_version, 0 | 4 | 6) {
            return Err(CloudflaredError::Config(format!(
                "unsupported edge_ip_version: {}, expected 0, 4 or 6",
                options.edge_ip_version
            )));
        }

        if !options.datagram_version.is_empty()
            && options.datagram_version != DEFAULT_DATAGRAM_VERSION
            && options.datagram_version != DATAGRAM_VERSION_V3
        {
            return Err(CloudflaredError::Config(format!(
                "unsupported datagram_version: {}, expected v2 or v3",
                options.datagram_version
            )));
        }

        if !options.region.is_empty() && !credentials.endpoint.is_empty() {
            return Err(CloudflaredError::Config(
                "region cannot be specified when credentials already include an endpoint"
                    .to_string(),
            ));
        }
        let region = if options.region.is_empty() {
            credentials.endpoint.clone()
        } else {
            options.region.clone()
        };

        let grace_period = if options.grace_period.is_zero() {
            DEFAULT_GRACE_PERIOD
        } else {
            options.grace_period
        };

        let client_version = if options.client_version.is_empty() {
            "sing-cloudflared".to_string()
        } else {
            options.client_version
        };

        let logger: Arc<dyn Logger> = options
            .logger
            .unwrap_or_else(|| Arc::new(NopLogger));
        let control_dialer: Arc<dyn Dialer> = options
            .control_dialer
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));
        let tunnel_dialer: Arc<dyn Dialer> = options
            .tunnel_dialer
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));

        let feature_selector = Arc::new(FeatureSelector::new(
            credentials.account_tag.clone(),
            options.datagram_version.clone(),
            options.control_resolver.clone(),
        ));

        let flow_limiter = Arc::new(FlowLimiter::new());
        let access_cache = Arc::new(match options.custom_jwks_fetcher {
            Some(fetcher) => AccessValidatorCache::with_fetcher(fetcher),
            None => AccessValidatorCache::new(Arc::clone(&control_dialer)),
        });

        let dispatcher = Arc::new(RequestDispatcher {
            config_manager: Arc::clone(&config_manager),
            flow_limiter: Arc::clone(&flow_limiter),
            access_cache: Arc::clone(&access_cache),
            connection_dialer: options.connection_dialer.clone(),
        });

        let initial_states = (0..ha_connections)
            .map(|_| ConnectionState {
                protocol: protocol_selector.current().to_string(),
                retries: 0,
            })
            .collect();

        let (connected_tx, connected_rx) = mpsc::unbounded_channel();

        Ok(Arc::new(Self {
            cancel: CancelToken::new(),
            logger,
            connection_dialer: options.connection_dialer,
            control_dialer,
            tunnel_dialer,
            control_resolver: options.control_resolver,
            tunnel_resolver: options.tunnel_resolver,
            icmp_handler: options.icmp_handler,
            client_version,
            locally_managed: options.locally_managed,
            credentials: Mutex::new(credentials),
            connector_id: Uuid::new_v4(),
            ha_connections: Mutex::new(ha_connections),
            post_quantum: options.post_quantum,
            protocol_selector,
            region,
            edge_ip_version: options.edge_ip_version,
            feature_selector,
            grace_period,
            config_manager,
            flow_limiter,
            access_cache,
            dispatcher,
            custom_edge_tls: options.custom_edge_tls,
            datagram_v2_muxers: Mutex::new(HashMap::new()),
            datagram_v3_muxers: Mutex::new(HashMap::new()),
            datagram_v3_manager: DatagramV3SessionManager::new(),
            connected_indices: Mutex::new(HashSet::new()),
            connected_tx,
            connected_rx: tokio::sync::Mutex::new(connected_rx),
            connection_states: Mutex::new(initial_states),
            tasks: Mutex::new(Vec::new()),
        }))
    }

    pub fn config_manager(&self) -> &Arc<ConfigManager> {
        &self.config_manager
    }

    pub fn flow_limiter(&self) -> &Arc<FlowLimiter> {
        &self.flow_limiter
    }

    pub fn access_cache(&self) -> &Arc<AccessValidatorCache> {
        &self.access_cache
    }

    pub fn dispatcher(&self) -> &Arc<RequestDispatcher> {
        &self.dispatcher
    }

    pub fn apply_config(&self, version: i32, config_data: &[u8]) -> UpdateResult {
        self.config_manager.apply(version, config_data)
    }

    pub async fn start(self: &Arc<Self>) -> Result<()> {
        let result = self.start_inner().await;
        if result.is_err() {
            self.cancel.cancel();
        }
        result
    }

    async fn start_inner(self: &Arc<Self>) -> Result<()> {
        self.feature_selector.refresh_once().await;
        {
            let fs = Arc::clone(&self.feature_selector);
            let cancel = self.cancel.child();
            let handle = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(DEFAULT_FEATURE_REFRESH_INTERVAL);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = ticker.tick() => fs.refresh_once().await,
                    }
                }
            });
            self.tasks.lock().push(handle);
        }

        if self.locally_managed.is_some() && self.current_credentials().tunnel_id.is_nil() {
            self.renew_credentials(Uuid::nil()).await?;
        }

        let regions = discover_edge(
            &self.region,
            &*self.control_dialer,
            self.control_resolver.as_deref(),
            self.tunnel_resolver.as_deref(),
        )
        .await?;

        let pool = Arc::new(EdgeAddrPool::new(regions, self.edge_ip_version));
        let available = pool.available_addrs();
        if available == 0 {
            return Err(CloudflaredError::Other(
                "no edge addresses available".to_string(),
            ));
        }

        let effective_ha = {
            let mut ha_guard = self.ha_connections.lock();
            let capped = effective_ha_connections(*ha_guard, available);
            *ha_guard = capped;
            capped
        };

        self.logger.info(&format!(
            "starting Cloudflare Tunnel with {effective_ha} HA connections"
        ));

        for idx in 0..effective_ha {
            let conn_index = idx as u8;
            let (stopped_tx, mut stopped_rx) = tokio::sync::oneshot::channel::<Result<()>>();
            let svc = Arc::clone(self);
            let pool_clone = Arc::clone(&pool);
            let handle = tokio::spawn(async move {
                let res = svc.supervise_connection(conn_index, pool_clone).await;
                let _ = stopped_tx.send(res);
            });
            self.tasks.lock().push(handle);

            let mut rx_guard = self.connected_rx.lock().await;
            tokio::select! {
                _ = rx_guard.recv() => {}
                _ = tokio::time::sleep(FIRST_CONNECTION_READY_TIMEOUT) => {}
                stop_res = &mut stopped_rx => {
                    match stop_res {
                        Ok(Err(e)) => {
                            let any_connected = !self.connected_indices.lock().is_empty();
                            if !any_connected || self.cancel.is_cancelled() {
                                return Err(e);
                            }
                        }
                        _ => {
                            if self.cancel.is_cancelled() {
                                return Err(CloudflaredError::Other("service cancelled".to_string()));
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }

    pub async fn close(&self) {
        self.cancel.cancel();
        let handles: Vec<JoinHandle<()>> = self.tasks.lock().drain(..).collect();
        for h in handles {
            let _ = h.await;
        }
        let v2_muxers: Vec<Arc<DatagramV2Muxer>> = self
            .datagram_v2_muxers
            .lock()
            .drain()
            .map(|(_, m)| m)
            .collect();
        for m in v2_muxers {
            m.close();
        }
        self.datagram_v3_manager.close_all();
    }

    fn current_credentials(&self) -> Credentials {
        self.credentials.lock().clone()
    }

    async fn renew_credentials(&self, previous: Uuid) -> Result<()> {
        let Some(lm) = &self.locally_managed else {
            return Err(CloudflaredError::Config(
                "cannot renew non-locally-managed tunnel".to_string(),
            ));
        };
        let Some(renew_fn) = &lm.renew else {
            return Err(CloudflaredError::Config(
                "missing renew callback".to_string(),
            ));
        };
        if self.credentials.lock().tunnel_id != previous {
            return Ok(());
        }
        let fresh = (renew_fn)(self.cancel.child()).await?;
        *self.credentials.lock() = fresh;
        Ok(())
    }

    fn notify_connected_inner(&self, conn_index: u8) {
        {
            let mut states = self.connection_states.lock();
            if usize::from(conn_index) >= states.len() {
                states.resize(
                    usize::from(conn_index) + 1,
                    ConnectionState {
                        protocol: self.protocol_selector.current().to_string(),
                        retries: 0,
                    },
                );
            }
            states[usize::from(conn_index)].retries = 0;
        }
        let mut connected = self.connected_indices.lock();
        if connected.insert(conn_index) {
            let _ = self.connected_tx.send(conn_index);
        }
    }

    fn record_connection_failure(&self, conn_index: u8, err: &CloudflaredError) -> (u8, Option<String>) {
        let mut states = self.connection_states.lock();
        if usize::from(conn_index) >= states.len() {
            states.resize(
                usize::from(conn_index) + 1,
                ConnectionState {
                    protocol: self.protocol_selector.current().to_string(),
                    retries: 0,
                },
            );
        }
        let st = &mut states[usize::from(conn_index)];
        if st.retries < DEFAULT_PROTOCOL_RETRY {
            st.retries += 1;
        }
        let backoff_retries = st.retries;
        if st.protocol == PROTOCOL_QUIC
            && (backoff_retries >= DEFAULT_PROTOCOL_RETRY || err.is_quic_broken())
            && let Some(fallback) = self.protocol_selector.fallback()
            && st.protocol != fallback
        {
            st.protocol = fallback.to_string();
            st.retries = 0;
            return (backoff_retries, Some(fallback.to_string()));
        }
        (backoff_retries, None)
    }

    fn connection_state(&self, conn_index: u8) -> ConnectionState {
        let mut states = self.connection_states.lock();
        if usize::from(conn_index) >= states.len() {
            states.resize(
                usize::from(conn_index) + 1,
                ConnectionState {
                    protocol: self.protocol_selector.current().to_string(),
                    retries: 0,
                },
            );
        }
        states[usize::from(conn_index)].clone()
    }

    fn current_connection_features(&self) -> (String, Vec<String>) {
        let (ver, mut features) = self.feature_selector.snapshot();
        if self.post_quantum && !has_feature(&features, FEATURE_POST_QUANTUM) {
            features.push(FEATURE_POST_QUANTUM.to_string());
        }
        (ver, features)
    }

    async fn supervise_connection(
        self: &Arc<Self>,
        conn_index: u8,
        pool: Arc<EdgeAddrPool>,
    ) -> Result<()> {
        let _release_guard = PoolReleaseGuard {
            pool: Arc::clone(&pool),
            conn_index,
        };
        let mut edge_addr_opt = pool.next(conn_index);

        loop {
            if self.cancel.is_cancelled() {
                return Ok(());
            }
            let Some(edge_addr) = edge_addr_opt else {
                return Err(CloudflaredError::Other(
                    "no edge address available in pool".to_string(),
                ));
            };

            let tunnel_id = self.current_credentials().tunnel_id;
            let res = self.serve_single_connection(conn_index, edge_addr).await;
            let Err(err) = res else {
                return Ok(());
            };
            if self.cancel.is_cancelled() {
                return Ok(());
            }

            if self
                .locally_managed
                .as_ref()
                .is_some_and(|lm| lm.renew.is_some())
                && err.is_unauthorized()
                && self.renew_credentials(tunnel_id).await.is_ok()
            {
                continue;
            }

            let (retry, cancel_all) = connection_retry_decision(&err);
            if cancel_all {
                self.cancel.cancel();
                return Err(err);
            }
            if !retry {
                return Err(err);
            }

            let (retries, switched) = self.record_connection_failure(conn_index, &err);
            if let Some(proto) = switched {
                self.logger.warn(&format!(
                    "connection {conn_index} switching to fallback protocol {proto}: {err}"
                ));
            }
            edge_addr_opt = pool.next(conn_index);
            let wait = err.retry_delay().unwrap_or_else(|| backoff_duration(retries));
            self.logger.error(&format!(
                "connection {conn_index} failed: {err}, retrying in {wait:?}"
            ));

            tokio::select! {
                _ = self.cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    async fn serve_single_connection(
        self: &Arc<Self>,
        conn_index: u8,
        edge_addr: EdgeAddr,
    ) -> Result<()> {
        let state = self.connection_state(conn_index);
        let (datagram_version, features) = self.current_connection_features();
        match state.protocol.as_str() {
            PROTOCOL_QUIC => {
                let conn = QuicConnection::connect(
                    &self.cancel,
                    QuicConnectionParams {
                        edge_addr,
                        conn_index,
                        credentials: self.current_credentials(),
                        connector_id: self.connector_id,
                        client_version: self.client_version.clone(),
                        datagram_version,
                        features,
                        num_previous_attempts: state.retries,
                        grace_period: self.grace_period,
                        locally_managed: self.locally_managed.is_some(),
                        custom_tls: self.custom_edge_tls.clone(),
                    },
                    &*self.tunnel_dialer,
                )
                .await?;

                let sender_key = sender_ptr_key(&(Arc::clone(&conn) as Arc<dyn DatagramSender>));
                let svc_cb = Arc::clone(self);
                let on_connected: Box<dyn FnOnce() + Send> = Box::new(move || {
                    svc_cb.notify_connected_inner(conn_index);
                });

                let res = conn
                    .serve(
                        self.cancel.child(),
                        Arc::new(ServiceStreamAdapter(Arc::clone(self))),
                        Some(on_connected),
                    )
                    .await;

                if let Some(muxer) = self.datagram_v2_muxers.lock().remove(&sender_key) {
                    muxer.close();
                }
                self.datagram_v3_muxers.lock().remove(&sender_key);
                res
            }
            PROTOCOL_HTTP2 => {
                Http2Connection::serve_new(
                    self.cancel.child(),
                    Http2ConnectionParams {
                        edge_addr,
                        conn_index,
                        credentials: self.current_credentials(),
                        connector_id: self.connector_id,
                        client_version: self.client_version.clone(),
                        features,
                        num_previous_attempts: state.retries,
                        grace_period: self.grace_period,
                        locally_managed: self.locally_managed.is_some(),
                        custom_tls: self.custom_edge_tls.clone(),
                    },
                    &*self.tunnel_dialer,
                    Arc::clone(self) as Arc<dyn Http2TunnelHandler>,
                )
                .await
            }
            other => Err(CloudflaredError::Config(format!(
                "unsupported protocol: {other}"
            ))),
        }
    }

    fn muxer_context(&self) -> MuxerContext {
        let cfg_mgr = Arc::clone(&self.config_manager);
        let max_flows = Arc::new(move || cfg_mgr.snapshot().warp_routing.max_active_flows);

        let conn_dialer = self.connection_dialer.clone();
        let cfg_mgr_dial = Arc::clone(&self.config_manager);
        let dial_packet = Arc::new(move |cancel: CancelToken, dest: Socksaddr| -> BoxFuture<'static, Result<_>> {
            let dialer_opt = conn_dialer.clone();
            let timeout = cfg_mgr_dial.snapshot().warp_routing.connect_timeout;
            Box::pin(async move {
                let Some(dialer) = dialer_opt else {
                    return Err(CloudflaredError::Config(
                        "connection dialer not configured".to_string(),
                    ));
                };
                if timeout.is_zero() {
                    Ok(dialer.listen_packet(&cancel, &dest).await?)
                } else {
                    let res = tokio::time::timeout(timeout, dialer.listen_packet(&cancel, &dest))
                        .await
                        .map_err(|_| {
                            CloudflaredError::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "dial UDP packet origin timed out",
                            ))
                        })??;
                    Ok(res)
                }
            })
        });

        MuxerContext {
            cancel: self.cancel.child(),
            max_active_flows: max_flows,
            flow_limiter: Arc::clone(&self.flow_limiter),
            dial_packet,
            icmp_handler: self.icmp_handler.clone(),
        }
    }

    pub fn get_or_create_v2_muxer(&self, sender: &Arc<dyn DatagramSender>) -> Arc<DatagramV2Muxer> {
        let key = sender_ptr_key(sender);
        let mut guard = self.datagram_v2_muxers.lock();
        guard
            .entry(key)
            .or_insert_with(|| DatagramV2Muxer::new(self.muxer_context(), Arc::clone(sender)))
            .clone()
    }

    pub fn get_or_create_v3_muxer(&self, sender: &Arc<dyn DatagramSender>) -> Arc<DatagramV3Muxer> {
        let key = sender_ptr_key(sender);
        let mut guard = self.datagram_v3_muxers.lock();
        guard
            .entry(key)
            .or_insert_with(|| {
                DatagramV3Muxer::new(
                    self.muxer_context(),
                    Arc::clone(sender),
                    Arc::clone(&self.datagram_v3_manager),
                )
            })
            .clone()
    }

    pub fn socks_policy_for_testing(rules: &[crate::config::IpRule]) -> Result<IpRulePolicy> {
        IpRulePolicy::new(rules)
    }
}

fn sender_ptr_key(sender: &Arc<dyn DatagramSender>) -> usize {
    Arc::as_ptr(sender) as *const () as usize
}

struct PoolReleaseGuard {
    pool: Arc<EdgeAddrPool>,
    conn_index: u8,
}

impl Drop for PoolReleaseGuard {
    fn drop(&mut self) {
        self.pool.release(self.conn_index);
    }
}

struct ServiceRpcAdapter {
    service: Arc<Service>,
    v2_muxer: Option<Arc<DatagramV2Muxer>>,
}

#[async_trait]
impl CloudflaredRpcHandler for ServiceRpcAdapter {
    async fn register_udp_session(
        &self,
        session_id: Uuid,
        dst_ip: IpAddr,
        dst_port: u16,
        close_after_idle: Duration,
    ) -> std::result::Result<(), String> {
        let Some(muxer) = &self.v2_muxer else {
            return Err("datagram v2 muxer unavailable".to_string());
        };
        muxer
            .register_session(session_id, dst_ip, dst_port, close_after_idle)
            .await
            .map_err(|e| e.to_string())
    }

    fn unregister_udp_session(
        &self,
        session_id: Uuid,
        message: String,
    ) -> std::result::Result<(), String> {
        if let Some(muxer) = &self.v2_muxer {
            muxer.unregister_session(session_id, message);
        }
        Ok(())
    }

    fn update_configuration(&self, version: i32, config: Vec<u8>) -> UpdateResult {
        self.service.apply_config(version, &config)
    }
}

struct ServiceStreamAdapter(Arc<Service>);

#[async_trait]
impl TunnelStreamHandler for ServiceStreamAdapter {
    async fn handle_data_stream(
        &self,
        cancel: CancelToken,
        stream: BoxReadWrite,
        request: ConnectRequest,
        _conn_index: u8,
    ) {
        let (shared_stream, resp_writer) = QuicSharedStream::split_with_writer(stream);
        self.0
            .dispatcher
            .dispatch_request(cancel, shared_stream, Box::new(resp_writer), request)
            .await;
    }

    async fn handle_rpc_stream(
        &self,
        _cancel: CancelToken,
        stream: BoxReadWrite,
        _conn_index: u8,
        sender: Arc<dyn DatagramSender>,
    ) {
        let dv = sender.datagram_version().to_string();
        let v2_muxer = if dv == DATAGRAM_VERSION_V3 {
            None
        } else {
            Some(self.0.get_or_create_v2_muxer(&sender))
        };
        let rpc_handler: Arc<dyn CloudflaredRpcHandler> = Arc::new(ServiceRpcAdapter {
            service: Arc::clone(&self.0),
            v2_muxer,
        });
        serve_rpc_stream(stream, dv, rpc_handler).await;
    }

    async fn handle_datagram(
        &self,
        cancel: CancelToken,
        datagram: Vec<u8>,
        sender: Arc<dyn DatagramSender>,
    ) {
        if sender.datagram_version() == DATAGRAM_VERSION_V3 {
            let muxer = self.0.get_or_create_v3_muxer(&sender);
            muxer.handle_datagram(cancel, &datagram).await;
        } else {
            let muxer = self.0.get_or_create_v2_muxer(&sender);
            muxer.handle_datagram(&datagram);
        }
    }
}

#[async_trait]
impl Http2TunnelHandler for Service {
    async fn dispatch_request(
        &self,
        cancel: CancelToken,
        stream: BoxReadWrite,
        writer: Box<dyn ConnectResponseWriter>,
        request: ConnectRequest,
    ) {
        self.dispatcher
            .dispatch_request(cancel, stream, writer, request)
            .await;
    }

    fn apply_config(&self, version: i32, config: &[u8]) -> UpdateResult {
        self.apply_config(version, config)
    }

    fn notify_connected(&self, conn_index: u8, _protocol: &str) {
        self.notify_connected_inner(conn_index);
    }
}
