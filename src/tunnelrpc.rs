use crate::config::UpdateResult;
use crate::error::{CloudflaredError, Result};
use crate::protocol::{
    DATAGRAM_VERSION_V3, DEFAULT_DATAGRAM_VERSION, RawStructBuilder, RawStructReader,
    RegistrationClientInfo, RegistrationConnectionOptions, RegistrationResult, TunnelAuth,
    read_struct_data, read_struct_text, set_struct_data, set_struct_text,
};
use crate::transport::AsyncReadWrite;
use capnp::capability::{
    Client, DispatchCallResult, FromClientHook, FromServer, Params, Promise, Results, Server,
};
use capnp::private::capability::ClientHook;
use capnp::private::layout::StructSize;
use capnp::traits::FromPointerBuilder;
use capnp_rpc::twoparty::VatNetwork;
use capnp_rpc::{RpcSystem, rpc_twoparty_capnp};
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use uuid::Uuid;

pub const RPC_TIMEOUT: Duration = Duration::from_secs(5);
pub const REGISTRATION_SERVER_INTERFACE_ID: u64 = 0xf71695ec7fe85497;
pub const SESSION_MANAGER_INTERFACE_ID: u64 = 0x839445a59fb01686;
pub const CONFIGURATION_MANAGER_INTERFACE_ID: u64 = 0xb48edfbdaa25db04;

const TUNNEL_AUTH_SIZE: StructSize = StructSize {
    data: 0,
    pointers: 2,
};
const CONN_OPTIONS_SIZE: StructSize = StructSize {
    data: 1,
    pointers: 2,
};
const CLIENT_INFO_SIZE: StructSize = StructSize {
    data: 0,
    pointers: 4,
};
const CONN_RESPONSE_SIZE: StructSize = StructSize {
    data: 1,
    pointers: 1,
};
const CONN_ERROR_SIZE: StructSize = StructSize {
    data: 2,
    pointers: 1,
};
const CONN_DETAILS_SIZE: StructSize = StructSize {
    data: 1,
    pointers: 2,
};
const REGISTER_UDP_RESP_SIZE: StructSize = StructSize {
    data: 0,
    pointers: 2,
};
const UPDATE_CONFIG_RESP_SIZE: StructSize = StructSize {
    data: 1,
    pointers: 1,
};

pub struct RawCapClient(pub Client);

impl FromClientHook for RawCapClient {
    fn new(hook: Box<dyn ClientHook>) -> Self {
        Self(Client::new(hook))
    }

    fn into_client_hook(self) -> Box<dyn ClientHook> {
        self.0.hook
    }

    fn as_client_hook(&self) -> &dyn ClientHook {
        &*self.0.hook
    }
}

pub struct RawServerDispatch<S>(pub S);

impl<S> Deref for RawServerDispatch<S> {
    type Target = S;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S> DerefMut for RawServerDispatch<S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S: Server> Server for RawServerDispatch<S> {
    fn dispatch_call(
        &mut self,
        interface_id: u64,
        method_id: u16,
        params: Params<capnp::any_pointer::Owned>,
        results: Results<capnp::any_pointer::Owned>,
    ) -> DispatchCallResult {
        self.0.dispatch_call(interface_id, method_id, params, results)
    }
}

impl<S: Server + 'static> FromServer<S> for RawCapClient {
    type Dispatch = RawServerDispatch<S>;
    fn from_server(s: S) -> Self::Dispatch {
        RawServerDispatch(s)
    }
}

pub fn new_raw_cap_client<S: Server + 'static>(server: S) -> Client {
    capnp_rpc::new_client::<RawCapClient, S>(server).0
}

pub fn default_features(datagram_version: &str) -> Vec<String> {
    let mut base = vec![
        "serialized_headers".to_string(),
        "support_datagram_v2".to_string(),
        "support_quic_eof".to_string(),
        "allow_remote_config".to_string(),
    ];
    if datagram_version == DATAGRAM_VERSION_V3 {
        base.push("support_datagram_v3_2".to_string());
    }
    base
}

pub fn build_connection_options(
    connector_id: Uuid,
    features: Vec<String>,
    num_previous_attempts: u8,
    origin_local_ip: Option<IpAddr>,
    client_version: &str,
) -> RegistrationConnectionOptions {
    RegistrationConnectionOptions {
        client: RegistrationClientInfo {
            client_id: connector_id.as_bytes().to_vec(),
            features,
            version: if client_version.is_empty() {
                "sing-cloudflared".to_string()
            } else {
                client_version.to_string()
            },
            arch: format!("{}_{}", std::env::consts::OS, std::env::consts::ARCH),
        },
        origin_local_ip,
        replace_existing: false,
        compression_quality: 0,
        num_previous_attempts,
    }
}

pub fn validate_registration_result(result: &RegistrationResult) -> Result<()> {
    if result.tunnel_is_remotely_managed {
        Ok(())
    } else {
        Err(CloudflaredError::NonRemoteManagedTunnelUnsupported)
    }
}

enum RegistrationCommand {
    Register {
        auth: TunnelAuth,
        tunnel_id: Uuid,
        conn_index: u8,
        options: RegistrationConnectionOptions,
        reply: oneshot::Sender<Result<RegistrationResult>>,
    },
    Unregister {
        reply: oneshot::Sender<Result<()>>,
    },
    Close,
}

/// Thread-safe `Send + Sync` Cap'n Proto RPC client for `RegistrationServer`.
pub struct RegistrationClient {
    tx: mpsc::UnboundedSender<RegistrationCommand>,
}

impl RegistrationClient {
    pub fn spawn<S>(stream: S) -> Self
    where
        S: AsyncReadWrite + Send + Unpin + 'static,
    {
        let (tx, mut rx) = mpsc::unbounded_channel::<RegistrationCommand>();
        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            let local = tokio::task::LocalSet::new();
            local.block_on(&rt, async move {
                let (rd, wr) = tokio::io::split(stream);
                let network = Box::new(VatNetwork::new(
                    futures::io::BufReader::new(rd.compat()),
                    futures::io::BufWriter::new(wr.compat_write()),
                    rpc_twoparty_capnp::Side::Client,
                    Default::default(),
                ));
                let mut rpc_system = RpcSystem::new(network, None);
                let client: Client = rpc_system
                    .bootstrap::<RawCapClient>(rpc_twoparty_capnp::Side::Server)
                    .0;
                let disconnector = rpc_system.get_disconnector();
                tokio::task::spawn_local(async move {
                    let _ = rpc_system.await;
                });

                while let Some(cmd) = rx.recv().await {
                    match cmd {
                        RegistrationCommand::Register {
                            auth,
                            tunnel_id,
                            conn_index,
                            options,
                            reply,
                        } => {
                            let res = tokio::time::timeout(
                                RPC_TIMEOUT,
                                call_register_connection(
                                    &client,
                                    &auth,
                                    tunnel_id,
                                    conn_index,
                                    &options,
                                ),
                            )
                            .await
                            .unwrap_or_else(|_| {
                                Err(CloudflaredError::Io(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "registration RPC timeout",
                                )))
                            });
                            let _ = reply.send(res);
                        }
                        RegistrationCommand::Unregister { reply } => {
                            let res = tokio::time::timeout(
                                RPC_TIMEOUT,
                                call_unregister_connection(&client),
                            )
                            .await
                            .unwrap_or_else(|_| {
                                Err(CloudflaredError::Io(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "unregister RPC timeout",
                                )))
                            });
                            let _ = reply.send(res);
                        }
                        RegistrationCommand::Close => {
                            let _ = disconnector.await;
                            break;
                        }
                    }
                }
            });
        });
        Self { tx }
    }

    pub async fn register_connection(
        &self,
        auth: TunnelAuth,
        tunnel_id: Uuid,
        conn_index: u8,
        options: RegistrationConnectionOptions,
    ) -> Result<RegistrationResult> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RegistrationCommand::Register {
                auth,
                tunnel_id,
                conn_index,
                options,
                reply: reply_tx,
            })
            .map_err(|_| CloudflaredError::Protocol("registration RPC worker closed".to_string()))?;
        reply_rx
            .await
            .map_err(|_| CloudflaredError::Protocol("registration RPC reply dropped".to_string()))?
    }

    pub async fn unregister(&self) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RegistrationCommand::Unregister { reply: reply_tx })
            .map_err(|_| CloudflaredError::Protocol("registration RPC worker closed".to_string()))?;
        reply_rx
            .await
            .map_err(|_| CloudflaredError::Protocol("unregister RPC reply dropped".to_string()))?
    }

    pub fn close(&self) {
        let _ = self.tx.send(RegistrationCommand::Close);
    }
}

async fn call_register_connection(
    client: &Client,
    auth: &TunnelAuth,
    tunnel_id: Uuid,
    conn_index: u8,
    options: &RegistrationConnectionOptions,
) -> Result<RegistrationResult> {
    let mut req = client.new_call::<capnp::any_pointer::Owned, capnp::any_pointer::Owned>(
        REGISTRATION_SERVER_INTERFACE_ID,
        0,
        None,
    );
    {
        let mut params = req.get().init_as::<RawStructBuilder<'_, 1, 3>>().0;

        let mut auth_st = params
            .reborrow()
            .get_pointer_field(0)
            .init_struct(TUNNEL_AUTH_SIZE);
        set_struct_text(&mut auth_st, 0, &auth.account_tag);
        set_struct_data(&mut auth_st, 1, &auth.tunnel_secret);

        set_struct_data(&mut params, 1, tunnel_id.as_bytes());
        params.set_data_field::<u8>(0, conn_index);

        let mut opt_st = params
            .reborrow()
            .get_pointer_field(2)
            .init_struct(CONN_OPTIONS_SIZE);
        opt_st.set_bool_field(0, options.replace_existing);
        opt_st.set_data_field::<u8>(1, options.compression_quality);
        opt_st.set_data_field::<u8>(2, options.num_previous_attempts);
        if let Some(ip) = options.origin_local_ip {
            match ip {
                IpAddr::V4(v4) => set_struct_data(&mut opt_st, 1, &v4.octets()),
                IpAddr::V6(v6) => set_struct_data(&mut opt_st, 1, &v6.octets()),
            }
        }
        let mut client_st = opt_st
            .reborrow()
            .get_pointer_field(0)
            .init_struct(CLIENT_INFO_SIZE);
        set_struct_data(&mut client_st, 0, &options.client.client_id);
        {
            let mut feat_list = capnp::text_list::Builder::init_pointer(
                client_st.reborrow().get_pointer_field(1),
                options.client.features.len() as u32,
            );
            for (i, feat) in options.client.features.iter().enumerate() {
                feat_list.set(i as u32, feat.as_str());
            }
        }
        set_struct_text(&mut client_st, 2, &options.client.version);
        set_struct_text(&mut client_st, 3, &options.client.arch);
    }

    let resp = req.send().promise.await?;
    let results_st = resp.get()?.get_as::<RawStructReader<'_>>()?.0;
    let conn_resp_st = results_st.get_pointer_field(0).get_struct(None)?;
    let which = conn_resp_st.get_data_field::<u16>(0);
    match which {
        0 => {
            let err_st = conn_resp_st.get_pointer_field(0).get_struct(None)?;
            let cause = read_struct_text(&err_st, 0)?;
            let retry_after_ns = err_st.get_data_field::<i64>(0);
            let should_retry = err_st.get_bool_field(64);
            if cause == "EDUPCONN" {
                return Err(CloudflaredError::Other(
                    "already connected to this edge server".to_string(),
                ));
            }
            if let Some(detail) = cause.strip_prefix("Unauthorized: ") {
                if should_retry {
                    return Err(CloudflaredError::RetryableRegistration {
                        err: format!("Unauthorized: {detail}"),
                        delay: Duration::from_nanos(retry_after_ns.max(0) as u64),
                    });
                }
                return Err(CloudflaredError::Unauthorized(detail.to_string()));
            }
            if should_retry {
                return Err(CloudflaredError::RetryableRegistration {
                    err: cause,
                    delay: Duration::from_nanos(retry_after_ns.max(0) as u64),
                });
            }
            Err(CloudflaredError::PermanentRegistration(cause))
        }
        1 => {
            let details_st = conn_resp_st.get_pointer_field(0).get_struct(None)?;
            let uuid_bytes = read_struct_data(&details_st, 0)?;
            let connection_id = Uuid::from_slice(&uuid_bytes)
                .map_err(|e| CloudflaredError::Protocol(format!("parse connection UUID: {e}")))?;
            let location = read_struct_text(&details_st, 1)?;
            let tunnel_is_remotely_managed = details_st.get_bool_field(0);
            Ok(RegistrationResult {
                connection_id,
                location,
                tunnel_is_remotely_managed,
            })
        }
        other => Err(CloudflaredError::Protocol(format!(
            "unexpected registration response union tag: {other}"
        ))),
    }
}

async fn call_unregister_connection(client: &Client) -> Result<()> {
    let req = client.new_call::<capnp::any_pointer::Owned, capnp::any_pointer::Owned>(
        REGISTRATION_SERVER_INTERFACE_ID,
        1,
        None,
    );
    let _ = req.send().promise.await?;
    Ok(())
}

/// Client call to edge `SessionManager.unregisterUdpSession` on a freshly opened RPC stream.
pub async fn unregister_udp_session_over_stream<S>(
    stream: S,
    session_id: Uuid,
    message: String,
) -> Result<()>
where
    S: AsyncReadWrite + Send + Unpin + 'static,
{
    let (reply_tx, reply_rx) = oneshot::channel();
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async move {
            let (rd, wr) = tokio::io::split(stream);
            let network = Box::new(VatNetwork::new(
                futures::io::BufReader::new(rd.compat()),
                futures::io::BufWriter::new(wr.compat_write()),
                rpc_twoparty_capnp::Side::Client,
                Default::default(),
            ));
            let mut rpc_system = RpcSystem::new(network, None);
            let client: Client = rpc_system
                .bootstrap::<RawCapClient>(rpc_twoparty_capnp::Side::Server)
                .0;
            let disconnector = rpc_system.get_disconnector();
            tokio::task::spawn_local(async move {
                let _ = rpc_system.await;
            });

            let res = tokio::time::timeout(RPC_TIMEOUT, async {
                let mut req = client
                    .new_call::<capnp::any_pointer::Owned, capnp::any_pointer::Owned>(
                        SESSION_MANAGER_INTERFACE_ID,
                        1,
                        None,
                    );
                {
                    let mut st = req.get().init_as::<RawStructBuilder<'_, 0, 2>>().0;
                    set_struct_data(&mut st, 0, session_id.as_bytes());
                    set_struct_text(&mut st, 1, &message);
                }
                req.send()
                    .promise
                    .await
                    .map(|_| ())
                    .map_err(CloudflaredError::from)
            })
            .await
            .unwrap_or_else(|_| {
                Err(CloudflaredError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "unregisterUdpSession RPC timeout",
                )))
            });
            let _ = disconnector.await;
            let _ = reply_tx.send(res);
        });
    });
    reply_rx
        .await
        .map_err(|_| CloudflaredError::Protocol("unregisterUdpSession worker dropped".to_string()))?
}

#[async_trait::async_trait]
pub trait CloudflaredRpcHandler: Send + Sync + 'static {
    async fn register_udp_session(
        &self,
        session_id: Uuid,
        dst_ip: IpAddr,
        dst_port: u16,
        close_after_idle: Duration,
    ) -> std::result::Result<(), String>;

    fn unregister_udp_session(
        &self,
        session_id: Uuid,
        message: String,
    ) -> std::result::Result<(), String>;

    fn update_configuration(&self, version: i32, config: Vec<u8>) -> UpdateResult;
}

struct LocalRpcServer {
    handler: Arc<dyn CloudflaredRpcHandler>,
    datagram_version: String,
    main_runtime: tokio::runtime::Handle,
}

impl Server for LocalRpcServer {
    fn dispatch_call(
        &mut self,
        interface_id: u64,
        method_id: u16,
        params: Params<capnp::any_pointer::Owned>,
        mut results: Results<capnp::any_pointer::Owned>,
    ) -> DispatchCallResult {
        let promise = match (interface_id, method_id) {
            (SESSION_MANAGER_INTERFACE_ID, 0) => {
                if self.datagram_version == DATAGRAM_VERSION_V3 {
                    let results_st = results.get().init_as::<RawStructBuilder<'_, 0, 1>>().0;
                    let mut resp_st = results_st
                        .get_pointer_field(0)
                        .init_struct(REGISTER_UDP_RESP_SIZE);
                    set_struct_text(
                        &mut resp_st,
                        0,
                        "datagram v3 does not support RegisterUdpSession RPC",
                    );
                    set_struct_data(&mut resp_st, 1, &[]);
                    Promise::ok(())
                } else {
                    let parsed = (|| -> std::result::Result<
                        (Uuid, Option<IpAddr>, u16, Duration),
                        capnp::Error,
                    > {
                        let st = params.get()?.get_as::<RawStructReader<'_>>()?.0;
                        let sid_bytes = read_struct_data(&st, 0)
                            .map_err(|e| capnp::Error::failed(e.to_string()))?;
                        let sid = Uuid::from_slice(&sid_bytes)
                            .map_err(|e| capnp::Error::failed(e.to_string()))?;
                        let ip_bytes = read_struct_data(&st, 1)
                            .map_err(|e| capnp::Error::failed(e.to_string()))?;
                        let dst_ip = match ip_bytes.len() {
                            0 => None,
                            4 => Some(IpAddr::from([
                                ip_bytes[0],
                                ip_bytes[1],
                                ip_bytes[2],
                                ip_bytes[3],
                            ])),
                            16 => {
                                let mut arr = [0u8; 16];
                                arr.copy_from_slice(&ip_bytes);
                                Some(IpAddr::from(arr))
                            }
                            _ => None,
                        };
                        let dst_port = st.get_data_field::<u16>(0);
                        let idle_ns = st.get_data_field::<i64>(1);
                        Ok((
                            sid,
                            dst_ip,
                            dst_port,
                            Duration::from_nanos(idle_ns.max(0) as u64),
                        ))
                    })();
                    match parsed {
                        Err(e) => Promise::err(e),
                        Ok((sid, dst_ip_opt, dst_port, idle)) => {
                            let handler = self.handler.clone();
                            let main_rt = self.main_runtime.clone();
                            Promise::from_future(async move {
                                let err_msg = match dst_ip_opt {
                                    None => Some("missing destination IP".to_string()),
                                    Some(ip) => main_rt
                                        .spawn(async move {
                                            handler.register_udp_session(sid, ip, dst_port, idle).await
                                        })
                                        .await
                                        .unwrap_or_else(|e| Err(e.to_string()))
                                        .err(),
                                };
                                let results_st =
                                    results.get().init_as::<RawStructBuilder<'_, 0, 1>>().0;
                                let mut resp_st = results_st
                                    .get_pointer_field(0)
                                    .init_struct(REGISTER_UDP_RESP_SIZE);
                                set_struct_data(&mut resp_st, 1, &[]);
                                if let Some(msg) = err_msg {
                                    set_struct_text(&mut resp_st, 0, &msg);
                                }
                                Ok(())
                            })
                        }
                    }
                }
            }
            (SESSION_MANAGER_INTERFACE_ID, 1) => {
                if self.datagram_version == DATAGRAM_VERSION_V3 {
                    Promise::err(capnp::Error::failed(
                        "datagram v3 does not support UnregisterUdpSession RPC".to_string(),
                    ))
                } else {
                    let parsed = (|| -> std::result::Result<(Uuid, String), capnp::Error> {
                        let st = params.get()?.get_as::<RawStructReader<'_>>()?.0;
                        let sid_bytes = read_struct_data(&st, 0)
                            .map_err(|e| capnp::Error::failed(e.to_string()))?;
                        let sid = Uuid::from_slice(&sid_bytes)
                            .map_err(|e| capnp::Error::failed(e.to_string()))?;
                        let message = read_struct_text(&st, 1)
                            .map_err(|e| capnp::Error::failed(e.to_string()))?;
                        Ok((sid, message))
                    })();
                    match parsed {
                        Err(e) => Promise::err(e),
                        Ok((sid, message)) => match self.handler.unregister_udp_session(sid, message)
                        {
                            Ok(()) => Promise::ok(()),
                            Err(e) => Promise::err(capnp::Error::failed(e)),
                        },
                    }
                }
            }
            (CONFIGURATION_MANAGER_INTERFACE_ID, 0) => {
                let parsed = (|| -> std::result::Result<(i32, Vec<u8>), capnp::Error> {
                    let st = params.get()?.get_as::<RawStructReader<'_>>()?.0;
                    let version = st.get_data_field::<i32>(0);
                    let cfg =
                        read_struct_data(&st, 0).map_err(|e| capnp::Error::failed(e.to_string()))?;
                    Ok((version, cfg))
                })();
                match parsed {
                    Err(e) => Promise::err(e),
                    Ok((version, cfg)) => {
                        let update = self.handler.update_configuration(version, cfg);
                        let results_st = results.get().init_as::<RawStructBuilder<'_, 0, 1>>().0;
                        let mut resp_st = results_st
                            .get_pointer_field(0)
                            .init_struct(UPDATE_CONFIG_RESP_SIZE);
                        resp_st.set_data_field::<i32>(0, update.last_applied_version);
                        set_struct_text(&mut resp_st, 0, update.err.as_deref().unwrap_or(""));
                        Promise::ok(())
                    }
                }
            }
            _ => Promise::err(capnp::Error::unimplemented(format!(
                "unimplemented RPC method {interface_id:#x}:{method_id}"
            ))),
        };
        DispatchCallResult::new(promise, false)
    }
}

pub async fn serve_rpc_stream<S>(
    stream: S,
    datagram_version: String,
    handler: Arc<dyn CloudflaredRpcHandler>,
) where
    S: AsyncReadWrite + Send + Unpin + 'static,
{
    let main_runtime = tokio::runtime::Handle::current();
    let (done_tx, done_rx) = oneshot::channel();
    let dv = if datagram_version.is_empty() {
        DEFAULT_DATAGRAM_VERSION.to_string()
    } else {
        datagram_version
    };
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            let _ = done_tx.send(());
            return;
        };
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async move {
            let (rd, wr) = tokio::io::split(stream);
            let client = new_raw_cap_client(LocalRpcServer {
                handler,
                datagram_version: dv,
                main_runtime,
            });
            let network = Box::new(VatNetwork::new(
                futures::io::BufReader::new(rd.compat()),
                futures::io::BufWriter::new(wr.compat_write()),
                rpc_twoparty_capnp::Side::Server,
                Default::default(),
            ));
            let rpc_system = RpcSystem::new(network, Some(client));
            let _ = tokio::time::timeout(RPC_TIMEOUT, rpc_system).await;
            let _ = done_tx.send(());
        });
    });
    let _ = done_rx.await;
}

/// Helper for tests (mock Cloudflare edge `RegistrationServer`).
pub fn build_mock_registration_response(
    results: &mut Results<capnp::any_pointer::Owned>,
    outcome: std::result::Result<RegistrationResult, (String, i64, bool)>,
) {
    let results_st = results.get().init_as::<RawStructBuilder<'_, 0, 1>>().0;
    let conn_resp = results_st
        .get_pointer_field(0)
        .init_struct(CONN_RESPONSE_SIZE);
    match outcome {
        Ok(ok) => {
            conn_resp.set_data_field::<u16>(0, 1);
            let mut details = conn_resp
                .get_pointer_field(0)
                .init_struct(CONN_DETAILS_SIZE);
            set_struct_data(&mut details, 0, ok.connection_id.as_bytes());
            set_struct_text(&mut details, 1, &ok.location);
            details.set_bool_field(0, ok.tunnel_is_remotely_managed);
        }
        Err((cause, retry_after_ns, should_retry)) => {
            conn_resp.set_data_field::<u16>(0, 0);
            let mut err_st = conn_resp.get_pointer_field(0).init_struct(CONN_ERROR_SIZE);
            set_struct_text(&mut err_st, 0, &cause);
            err_st.set_data_field::<i64>(0, retry_after_ns);
            err_st.set_bool_field(64, should_retry);
        }
    }
}
