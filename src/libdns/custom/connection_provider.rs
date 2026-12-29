use crate::dns_client::{BootstrapResolver, GenericResolverExt};
use crate::dns_url::{DnsUrl, Host, HttpsPrefer, ProtocolConfig};
use crate::infra::packet_debug::{self, InspectedStream};
use crate::libdns::custom::warmup::DnsHandleWarmpup;
use crate::log;
use crate::proxy::{self, ProxyConfig};
use crate::proxy::{TcpStream, UdpSocket};
use crate::third_ext::FutureTimeoutExt;
use async_trait::async_trait;
use futures::FutureExt;
use hickory_resolver::config::NameServerConfig;
use smallvec::{SmallVec, smallvec, smallvec_inline};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::task::ready;
use std::time::{Duration, Instant};
use std::{io, net::SocketAddr, pin::Pin};

use crate::libdns::{
    proto::{
        self, ProtoError, ProtoErrorKind,
        runtime::{
            QuicSocketBinder, RuntimeProvider as _, Spawn, TokioHandle, TokioTime,
            iocompat::AsyncIoTokioAsStd,
        },
        xfer::{DnsExchange, DnsExchangeConnect, DnsMultiplexer, DnsMultiplexerConnect},
    },
    resolver::config::{ConnectionConfig, ResolverOpts},
};
use std::borrow::Cow;

pub enum Connection {
    Udp(super::udp_client::UdpClient),
    Other(crate::libdns::resolver::name_server::NameServer<ConnectionProvider>),
}

impl Connection {
    pub async fn lookup(
        &self,
        query: &proto::op::Query,
        options: proto::xfer::DnsRequestOptions,
        edns: Option<&proto::op::Edns>,
    ) -> Result<crate::dns::DnsResponse, ProtoError> {
        use proto::xfer::{DnsHandle, FirstAnswer};
        match self {
            Self::Udp(client) => client.lookup(query, options, edns).await,
            Self::Other(client) => {
                let mut message = proto::op::Message::query();
                message
                    .add_query(query.clone())
                    .set_recursion_desired(options.recursion_desired);
                *message.extensions_mut() = edns.cloned();
                let request = proto::xfer::DnsRequest::new(message, options);
                let client = client.clone();
                // A faster upstream cancels this lookup. In its own task the handshake
                // still completes and the connection is kept; otherwise a slower upstream
                // starts a new connection for every query and never gets one.
                let lookup = async move {
                    match client.send(request.clone()).first_answer().await {
                        // The cached connection was already closed by the peer (e.g. a TCP
                        // upstream that drops idle connections). `NameServer` has marked it
                        // failed, so sending again establishes a fresh connection.
                        Err(err) if is_closed_connection_error(&err) => {
                            log::debug!(
                                "upstream connection closed ({err}), retrying on a new one"
                            );
                            client.send(request).first_answer().await
                        }
                        res => res,
                    }
                };
                tokio::spawn(lookup.timeout(LOOKUP_LIMIT))
                    .await
                    .map_err(|err| ProtoError::from(format!("upstream lookup task failed: {err}")))?
                    .map_err(|_| ProtoError::from(ProtoErrorKind::Timeout))?
                    .map(Into::into)
            }
        }
    }

    pub async fn warmup(&self) -> Result<(), ProtoError> {
        let request = &*super::warmup::DEFAULT_QUERY;
        let mut options = *request.options();
        options.recursion_desired = request.recursion_desired();
        self.lookup(
            &request.queries()[0],
            options,
            request.extensions().as_ref(),
        )
        .await?;
        Ok(())
    }
}

/// Errors that mean the connection was gone before the query got an answer, so the
/// query is worth one more try on a new connection. Timeouts and DNS-level errors
/// (`NoRecordsFound`, which also carries SERVFAIL/REFUSED replies) are not retried.
fn is_closed_connection_error(err: &ProtoError) -> bool {
    match err.kind() {
        // the background task of the connection has exited, its request channel is closed
        ProtoErrorKind::Busy => true,
        ProtoErrorKind::Message(msg) => matches!(*msg, "stream closed" | "receiver was canceled"),
        ProtoErrorKind::Io(err) => matches!(
            err.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::NotConnected
        ),
        _ => false,
    }
}

type RuntimeProvider = TokioRuntimeProvider;
type Handle = TokioHandle;
type Time = TokioTime;
type Tcp = AsyncIoTokioAsStd<TcpStream>;
type Udp = UdpSocket;
type ConnectionFuture = Pin<Box<dyn Send + Future<Output = Result<DnsExchange, ProtoError>>>>;

static FAKE_SERVER_CONFIG: std::sync::LazyLock<NameServerConfig> =
    std::sync::LazyLock::new(|| NameServerConfig::udp(Ipv4Addr::UNSPECIFIED.into()));

#[derive(Clone)]
pub struct ConnectionProvider {
    server: DnsUrl,
    resolver: Option<Arc<BootstrapResolver>>,
    options: Arc<ResolverOpts>,
    runtime_provider: RuntimeProvider,
    retry_after: Arc<Mutex<Option<Instant>>>,
}

/// The longest a lookup may take, connecting and one retry included. It goes on after its
/// client has given up, and an upstream can keep a connection open without ever answering.
const LOOKUP_LIMIT: Duration = Duration::from_secs(15);

/// Connection attempts that fail sooner are simply tried again by the next lookup.
const SLOW_FAILURE: Duration = Duration::from_millis(50);

/// After a slow failure further attempts fail at once for as long as it took, at most this long.
const MAX_COOLDOWN: Duration = Duration::from_secs(1);

impl Connection {
    pub fn new(
        server: DnsUrl,
        options: Arc<ResolverOpts>,
        resolver: Option<Arc<BootstrapResolver>>,
        proxy: Option<ProxyConfig>,
        so_mark: Option<u32>,
        device: Option<String>,
    ) -> Self {
        let config = (&server).into();
        let runtime_provider = TokioRuntimeProvider::new(proxy, so_mark, device);
        if matches!(server.proto(), ProtocolConfig::Udp)
            && let Some(ip) = server.ip()
            && !ip.is_multicast()
        {
            return Connection::Udp(super::udp_client::UdpClient::new(
                SocketAddr::new(ip, server.port()),
                options,
                runtime_provider,
            ));
        }

        Connection::Other(crate::libdns::resolver::name_server::NameServer::new(
            &FAKE_SERVER_CONFIG, // use ip and trust_negative_responses
            config,              // use protocol
            options.clone(),
            ConnectionProvider {
                server,
                resolver,
                options,
                runtime_provider,
                retry_after: Default::default(),
            },
        ))
    }
}

impl crate::libdns::resolver::name_server::ConnectionProvider for ConnectionProvider {
    type Conn = DnsExchange;

    type FutureConn = ConnectionFuture;

    type RuntimeProvider = RuntimeProvider;

    fn new_connection(
        &self,
        _ip: IpAddr,
        _config: &ConnectionConfig,
        _options: &ResolverOpts,
    ) -> Result<Self::FutureConn, io::Error> {
        // `NameServer` connects while holding a lock that every other lookup waits for, and each
        // of them tries again when that fails. An upstream that accepts connections and then
        // stays silent, such as a proxy whose own node is down, would let one lookup go per
        // timeout while the rest pile up without limit. So they fail together with the attempt
        // they waited for; one that failed quickly holds up nobody.
        let retry_after = self.retry_after.clone();
        if retry_after
            .lock()
            .unwrap()
            .is_some_and(|time| Instant::now() < time)
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the last attempt to connect to the upstream just failed",
            ));
        }
        let connecting = self.connect();
        Ok(async move {
            let started = Instant::now();
            let result = connecting.await;
            let elapsed = started.elapsed();
            if result.is_err() && elapsed >= SLOW_FAILURE {
                let cooldown = elapsed.min(MAX_COOLDOWN);
                *retry_after.lock().unwrap() = Some(Instant::now() + cooldown);
            }
            result
        }
        .boxed())
    }
}

impl ConnectionProvider {
    fn connect(&self) -> ConnectionFuture {
        let server = self.server.clone();
        let options = self.options.clone();
        let runtime_proviver = self.runtime_provider.clone();
        let resolver = self.resolver.clone();
        type StackVec<T> = SmallVec<[T; 2]>;
        type Stack2xVec<T> = SmallVec<[T; 4]>;

        async move {
            let bind_addr = None;

            let ip_addrs: StackVec<(_, StackVec<_>)> = match (server.host(), server.proto()) {
                (_, ProtocolConfig::System) => {
                    let (resolv_conf, _) = crate::libdns::resolver::system_conf::read_system_conf()?;
                    let (urls, _) = crate::own_listeners::without_own(
                        &crate::own_listeners::get(),
                        resolv_conf.name_servers.iter().map(DnsUrl::from),
                    );
                    if urls.is_empty() {
                        return Err(ProtoErrorKind::NoConnections.into());
                    }
                    urls.into_iter().filter_map(|mut url| {
                        let ip = url.ip()?;
                        *url = (*server).clone(); // params
                        Some((Cow::Owned(url), smallvec![ip]))
                    }).collect()
                },
                (_, ProtocolConfig::Dhcp { interface }) => {
                    use crate::infra::dhcp::{discover_v4, DhcpMessageExt};
                    let interface = interface.as_deref();

                    let msg = discover_v4(interface).await.map_err(|err| {
                        log::warn!("dhcp discover failed: {}", err);
                        io::Error::other("dhcp discover failed")
                    })?;

                    let (urls, _) = crate::own_listeners::without_own(
                        &crate::own_listeners::get(),
                        msg.nameservers().into_iter().map(DnsUrl::from),
                    );

                    if urls.is_empty() {
                        return Err(ProtoErrorKind::NoConnections.into());
                    }

                    urls.into_iter().filter_map(|url| {
                        let ip = url.ip()?;
                        Some((Cow::Owned(url), smallvec![ip]))
                    }).collect()
                },
                (Host::Domain(domain), _) => {
                    match server.get_param::<IpAddr>("ip") {
                        Some(ip) => smallvec![(Cow::Borrowed(&server), smallvec![ip])],
                        None => {
                            let Some(resolver) = resolver.as_ref() else {
                                log::warn!("resolver must be set when using domain name");
                                return Err(ProtoErrorKind::NoConnections.into());
                            };

                            let ip_addrs = match resolver.lookup_ip(domain).await {
                                Ok(lookup_ip) => lookup_ip.ip_addrs().into_iter().collect(),
                                Err(err) => {
                                    log::warn!("lookup ip: {domain} failed, {err}");
                                    smallvec![]
                                }
                            };

                            if ip_addrs.is_empty() {
                                return Err(ProtoErrorKind::NoConnections.into());
                            }
                            smallvec![(Cow::Borrowed(&server), ip_addrs)]
                        }
                    }
                }
                (Host::Ipv4(ipv4_addr), _) => {
                    smallvec![(Cow::Borrowed(&server), smallvec![(*ipv4_addr).into()])]
                }
                (Host::Ipv6(ipv6_addr), _) => {
                    smallvec![(Cow::Borrowed(&server), smallvec![(*ipv6_addr).into()])]
                }
            };

            let server_addrs: StackVec<(_, StackVec<_>)> = ip_addrs
                .into_iter()
                .map(|(server, ip)| {
                    let port = server.port();
                    (server, ip.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
                })
                .collect();

            if let [(server, server_addrs)] = &*server_addrs
                && let [server_addr] = &**server_addrs
                && !matches!(server.proto(), ProtocolConfig::Https { prefer, .. } if *prefer != HttpsPrefer::H2)
            {
                return new_connection(server, *server_addr, bind_addr, &options, runtime_proviver).await;
            }

            let mut h3_server_addrs = Stack2xVec::<(Cow<DnsUrl>, _, _)>::new();
            for (server, server_addrs) in &server_addrs {
                let server = Cow::Borrowed(&**server);
                match server.proto() {
                    ProtocolConfig::Https { prefer, path, .. } if *prefer != HttpsPrefer::H2 => {
                        let h3_proto = ProtocolConfig::H3 {
                            path: path.clone(),
                            disable_grease: server.is_set("disable_grease"),
                        };
                        let delay_h2 = *prefer == HttpsPrefer::H3;
                        h3_server_addrs.extend(server_addrs.iter().flat_map(|server_addr| {
                            let h2_server = server.clone();
                            let mut h3_server = server.clone();
                            h3_server.to_mut().set_proto(h3_proto.clone());
                            smallvec_inline![
                                (h3_server, server_addr, false),
                                (h2_server, server_addr, delay_h2),
                            ]
                        }));
                    },
                    _ => h3_server_addrs.extend(server_addrs.iter().map(|server_addr| (server.clone(), server_addr, false)))
                }
            }
            let server_addrs = h3_server_addrs;

            let conns = server_addrs.into_iter().map(|(server, server_addr, delay)| {
                let options = options.clone();
                let runtime_proviver = runtime_proviver.clone();
                async move {
                    let conn = new_connection(&server, *server_addr, bind_addr, &options, runtime_proviver).await?;

                    let ok = conn.warmup().await.is_ok();

                    if !ok || delay {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }

                    Ok(conn)
                }
                .boxed()
            });

            let conn = match futures::future::select_ok(conns).await {
                Ok((conn, _)) => conn,
                Err(err) => {
                    log::error!("Failed to connect to any nameserver: {} {}", server, err);
                    return Err(err);
                }
            };

            Ok(conn)
        }
        .boxed()
    }
}

async fn new_connection(
    server: &DnsUrl,
    server_addr: SocketAddr,
    bind_addr: Option<SocketAddr>,
    options: &ResolverOpts,
    runtime_proviver: RuntimeProvider,
) -> Result<DnsExchange, ProtoError> {
    let mut spawner = runtime_proviver.create_handle();
    let conn = match (&server.proto(), runtime_proviver.quic_binder()) {
        (ProtocolConfig::Udp, _) => {
            #[cfg(feature = "mdns")]
            {
                use crate::libdns::proto::multicast::MDNS_IPV4;
                use crate::libdns::proto::multicast::MdnsClientConnect;
                use crate::libdns::proto::multicast::MdnsClientStream;
                use crate::libdns::proto::multicast::MdnsQueryType;
                type Connecting = DnsExchangeConnect<
                    DnsMultiplexerConnect<MdnsClientConnect, MdnsClientStream>,
                    DnsMultiplexer<MdnsClientStream>,
                    Time,
                >;

                if server_addr == *MDNS_IPV4 {
                    let timeout = options.timeout;

                    // let (stream, handle) =
                    //     MdnsClientStream::new(socket_addr, MdnsQueryType::OneShot, None, None, Some(32));

                    let (stream, handle) = MdnsClientStream::new(
                        server_addr,
                        MdnsQueryType::OneShotJoin,
                        None,
                        None,
                        Some(32),
                    );

                    // TODO: need config for Signer...
                    let dns_conn = DnsMultiplexer::with_timeout(stream, handle, timeout, None);

                    let exchange: Connecting = DnsExchange::connect(dns_conn);

                    let (conn, bg) = exchange.await?;
                    spawner.spawn_bg(bg);

                    return Ok(conn);
                }
            }

            use crate::libdns::proto::udp::UdpClientConnect;
            use crate::libdns::proto::udp::UdpClientStream;
            type Connecting = DnsExchangeConnect<
                UdpClientConnect<RuntimeProvider>,
                UdpClientStream<RuntimeProvider>,
                Time,
            >;
            let provider_handle = runtime_proviver.clone();
            let stream = UdpClientStream::builder(server_addr, provider_handle)
                .with_timeout(Some(options.timeout))
                .with_os_port_selection(options.os_port_selection)
                .avoid_local_ports(options.avoid_local_udp_ports.clone())
                .with_bind_addr(bind_addr)
                .build();
            let exchange: Connecting = DnsExchange::connect(stream);
            let (conn, bg) = exchange.await?;
            spawner.spawn_bg(bg);

            conn
        }
        (ProtocolConfig::Tcp, _) => {
            use crate::libdns::proto::tcp::TcpClientStream;

            let (future, handle) = TcpClientStream::new(
                server_addr,
                bind_addr,
                Some(options.timeout),
                runtime_proviver,
            );

            // TODO: need config for Signer...
            let future = future
                .map(|result| result.map(|stream| InspectedStream::new(stream, "tcp")))
                .boxed();
            let dns_conn = DnsMultiplexer::with_timeout(future, handle, options.timeout, None);
            let exchange = DnsExchange::connect::<_, _, Time>(dns_conn);
            let (conn, bg) = exchange.await?;
            spawner.spawn_bg(bg);

            conn
        }
        #[cfg(feature = "dns-over-tls")]
        (ProtocolConfig::Tls, _) => {
            use crate::libdns::proto::rustls::tls_client_stream::tls_client_connect_with_future;
            use rustls::pki_types::ServerName;

            let timeout = options.timeout;
            let tcp_future = runtime_proviver.connect_tcp(server_addr, None, None);

            let server_name = server.host().to_string();

            let Ok(server_name) = ServerName::try_from(server_name.as_str()) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid server name: {server_name}"),
                ))?;
            };

            let mut tls_config = options.tls_config.clone();
            // The port (853) of DOT is for dns dedicated, SNI is unnecessary. (ISP block by the SNI name)
            tls_config.enable_sni = false;

            let (stream, handle) = tls_client_connect_with_future(
                tcp_future,
                server_addr,
                server_name.to_owned(),
                Arc::new(tls_config),
            );

            let stream = stream
                .map(|result| result.map(|stream| InspectedStream::new(stream, "tls")))
                .boxed();
            let exchange = DnsExchange::connect::<_, _, Time>(DnsMultiplexer::with_timeout(
                stream, handle, timeout, None,
            ));

            let (conn, bg) = exchange.await?;
            spawner.spawn_bg(bg);

            conn
        }
        #[cfg(feature = "dns-over-https")]
        (ProtocolConfig::Https { path, .. }, _) => {
            use crate::libdns::proto::h2::HttpsClientConnect;
            use crate::libdns::proto::h2::HttpsClientStream;
            type Connecting = DnsExchangeConnect<HttpsClientConnect<Tcp>, HttpsClientStream, Time>;

            let server_name = server.name();

            let exchange: Connecting = DnsExchange::connect(HttpsClientConnect::new(
                runtime_proviver.connect_tcp(server_addr, None, None),
                Arc::new(options.tls_config.clone()),
                server_addr,
                server_name.clone(),
                path.clone(),
            ));

            let (conn, bg) = exchange.await?;
            spawner.spawn_bg(bg);

            conn
        }
        #[cfg(feature = "dns-over-quic")]
        (ProtocolConfig::Quic, Some(binder)) => {
            use crate::libdns::proto::quic::QuicClientConnect;
            use crate::libdns::proto::quic::QuicClientStream;
            use std::net::Ipv4Addr;
            use std::net::Ipv6Addr;
            type Connecting = DnsExchangeConnect<QuicClientConnect, QuicClientStream, Time>;
            let bind_addr = bind_addr.unwrap_or(match server_addr {
                SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            });

            let server_name = server.name();

            let exchange: Connecting = DnsExchange::connect(
                QuicClientStream::builder()
                    .crypto_config(options.tls_config.clone())
                    .build_with_future(
                        binder.bind_quic(bind_addr, server_addr)?,
                        server_addr,
                        server_name.clone(),
                    ),
            );

            let (conn, bg) = exchange.await?;
            spawner.spawn_bg(bg);

            conn
        }
        #[cfg(feature = "dns-over-h3")]
        (
            ProtocolConfig::H3 {
                path,
                disable_grease,
                ..
            },
            Some(binder),
        ) => {
            use crate::libdns::proto::h3::H3ClientConnect;
            use crate::libdns::proto::h3::H3ClientStream;
            use std::net::Ipv4Addr;
            use std::net::Ipv6Addr;
            type Connecting = DnsExchangeConnect<H3ClientConnect, H3ClientStream, Time>;
            let bind_addr = bind_addr.unwrap_or(match server_addr {
                SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            });

            let server_name = server.name();

            let exchange: Connecting = DnsExchange::connect(
                H3ClientStream::builder()
                    .crypto_config(options.tls_config.clone())
                    .disable_grease(*disable_grease)
                    .build_with_future(
                        binder.bind_quic(bind_addr, server_addr)?,
                        server_addr,
                        server_name.clone(),
                        path.clone(),
                    ),
            );

            let (conn, bg) = exchange.await?;
            spawner.spawn_bg(bg);

            conn
        }
        #[cfg(feature = "dns-over-quic")]
        (ProtocolConfig::Quic, None) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime provider does not support QUIC",
        ))?,
        #[cfg(feature = "dns-over-h3")]
        (ProtocolConfig::H3 { .. }, None) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime provider does not support QUIC",
        ))?,
        (p, _) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported protocol configuration: {p:?}"),
        ))?,
    };
    Ok(conn)
}

/// The Tokio Runtime for async execution
#[derive(Clone, Default)]
pub struct TokioRuntimeProvider {
    proxy: Option<ProxyConfig>,
    so_mark: Option<u32>,
    device: Option<String>,
    handle: TokioHandle,
}

impl TokioRuntimeProvider {
    pub fn new(proxy: Option<ProxyConfig>, so_mark: Option<u32>, device: Option<String>) -> Self {
        Self {
            proxy,
            so_mark,
            device,
            handle: TokioHandle::default(),
        }
    }
}

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
fn setup_socket<F: std::os::fd::AsFd, S: std::ops::Deref<Target = F> + Sized>(
    socket: S,
    bind_addr: Option<SocketAddr>,
    mark: Option<u32>,
    device: Option<String>,
) -> S {
    if mark.is_some() || device.is_some() || bind_addr.is_some() {
        use socket2::SockRef;
        let sock_ref = SockRef::from(socket.deref());
        if let Some(mark) = mark {
            sock_ref.set_mark(mark).unwrap_or_else(|err| {
                log::warn!("set so_mark failed: {:?}", err);
            });
        }

        if let Some(device) = device {
            sock_ref
                .bind_device(Some(device.as_bytes()))
                .unwrap_or_else(|err| {
                    log::warn!("bind device failed: {:?}", err);
                });
        }

        if let Some(bind_addr) = bind_addr {
            sock_ref.bind(&bind_addr.into()).unwrap_or_else(|err| {
                log::warn!("bind addr failed: {:?}", err);
            });
        }
    }
    socket
}

#[cfg(not(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))]
#[inline]
fn setup_socket<S>(
    socket: S,
    _bind_addr: Option<SocketAddr>,
    _mark: Option<u32>,
    _device: Option<String>,
) -> S {
    socket
}

impl crate::libdns::proto::runtime::RuntimeProvider for TokioRuntimeProvider {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = UdpSocket;
    type Tcp = AsyncIoTokioAsStd<TcpStream>;

    fn create_handle(&self) -> Self::Handle {
        self.handle.clone()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
        let proxy_config = self.proxy.clone();

        let so_mark = self.so_mark;
        let device = self.device.clone();
        let setup_socket = move |tcp| {
            setup_socket(&tcp, bind_addr, so_mark, device);
            tcp
        };
        let wait_for = timeout.unwrap_or_else(|| Duration::from_secs(5));

        Box::pin(async move {
            async move {
                proxy::connect_tcp(server_addr, proxy_config.as_ref())
                    .await
                    .map(setup_socket)
                    .map(AsyncIoTokioAsStd)
            }
            .timeout(wait_for)
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connection to {server_addr:?} timed out after {wait_for:?}"),
                ))
            })
        })
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
        let proxy_config = self.proxy.clone();

        let so_mark = self.so_mark;
        let device = self.device.clone();
        let setup_socket = move |udp| setup_socket(udp, None, so_mark, device);

        Box::pin(async move {
            proxy::connect_udp(server_addr, local_addr, proxy_config.as_ref())
                .await
                .map(setup_socket)
        })
    }

    #[cfg(any(feature = "dns-over-quic", feature = "dns-over-h3"))]
    fn quic_binder(&self) -> Option<&dyn QuicSocketBinder> {
        Some(&TokioQuicSocketBinder)
    }
}

#[cfg(any(feature = "dns-over-quic", feature = "dns-over-h3"))]
struct TokioQuicSocketBinder;

#[cfg(any(feature = "dns-over-quic", feature = "dns-over-h3"))]
impl QuicSocketBinder for TokioQuicSocketBinder {
    fn bind_quic(
        &self,
        local_addr: SocketAddr,
        _server_addr: SocketAddr,
    ) -> Result<Arc<dyn quinn::AsyncUdpSocket>, io::Error> {
        use quinn::Runtime;
        let socket = next_random_udp(local_addr)?;
        quinn::TokioRuntime.wrap_udp_socket(socket)
    }
}

#[async_trait]
impl proto::udp::DnsUdpSocket for UdpSocket {
    type Time = TokioTime;

    fn poll_recv_from(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<io::Result<(usize, SocketAddr)>> {
        match self {
            UdpSocket::Tokio(s) => {
                let mut buf = tokio::io::ReadBuf::new(buf);
                let addr = ready!(tokio::net::UdpSocket::poll_recv_from(s, cx, &mut buf))?;
                let len = buf.filled().len();
                packet_debug::check_received(addr, "udp", buf.filled());
                Poll::Ready(Ok((len, addr)))
            }
            UdpSocket::Proxy(s) => {
                let (len, addr) = ready!(s.poll_recv_from(cx, buf))
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let addr = match addr {
                    async_socks5::AddrKind::Ip(addr) => addr,
                    async_socks5::AddrKind::Domain(_, _) => {
                        Err(io::Error::other("Expect IP address"))?
                    }
                };
                packet_debug::check_received(addr, "udp", &buf[..len]);
                Poll::Ready(Ok((len, addr)))
            }
        }
    }

    fn poll_send_to(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> std::task::Poll<io::Result<usize>> {
        match self {
            UdpSocket::Tokio(s) => tokio::net::UdpSocket::poll_send_to(s, cx, buf, target),
            UdpSocket::Proxy(s) => {
                let res = ready!(s.poll_send_to(cx, buf, target))
                    .map_err(|err| io::Error::other(err.to_string()));
                Poll::Ready(res)
            }
        }
    }

    /// Receive data from the socket and returns the number of bytes read and the address from
    /// where the data came on success.
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        use UdpSocket::*;
        let (len, addr) = match self {
            Tokio(s) => s.recv_from(buf).await,
            Proxy(s) => {
                let (len, addr) = s
                    .recv_from(buf)
                    .await
                    .map_err(|err| io::Error::other(err.to_string()))?;

                let addr = match addr {
                    async_socks5::AddrKind::Ip(addr) => addr,
                    async_socks5::AddrKind::Domain(_, _) => {
                        Err(io::Error::other("Expect IP address"))?
                    }
                };
                Ok((len, addr))
            }
        }?;
        packet_debug::check_received(addr, "udp", &buf[..len]);
        Ok((len, addr))
    }

    /// Send data to the given address.
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        use UdpSocket::*;
        match self {
            Tokio(s) => s.send_to(buf, target).await,
            Proxy(s) => s
                .send_to(buf, target)
                .await
                .map_err(|err| io::Error::other(err.to_string())),
        }
    }
}

fn next_random_udp(bind_addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    const ATTEMPT_RANDOM: usize = 10;
    if bind_addr.port() == 0 {
        for attempt in 0..ATTEMPT_RANDOM {
            // Per RFC 6056 Section 3.2:
            //
            // As mentioned in Section 2.1, the dynamic ports consist of the range
            // 49152-65535.  However, ephemeral port selection algorithms should use
            // the whole range 1024-65535.
            let port = rand::random_range(1024..=u16::MAX);

            let bind_addr = SocketAddr::new(bind_addr.ip(), port);

            match std::net::UdpSocket::bind(bind_addr) {
                Ok(socket) => {
                    log::debug!("created socket successfully");
                    return Ok(socket);
                }
                Err(err) => {
                    log::debug!("unable to bind port, attempt: {}: {err}", attempt);
                }
            }
        }
    }
    std::net::UdpSocket::bind(bind_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::libdns::proto::{
        op::Query,
        rr::{Name, RecordType},
        xfer::DnsRequestOptions,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Accepts connections and never says anything.
    async fn silent_server() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn({
            let accepted = accepted.clone();
            async move {
                let mut streams = Vec::new();
                loop {
                    streams.push(listener.accept().await.unwrap());
                    accepted.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        (addr, accepted, task)
    }

    async fn lookup(connection: &Connection, i: usize) -> bool {
        let name: Name = format!("q{i}.example.").parse().unwrap();
        connection
            .lookup(
                &Query::query(name, RecordType::A),
                DnsRequestOptions::default(),
                None,
            )
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn lookups_waiting_for_a_stalled_connection_fail_together() {
        let (addr, accepted, server) = silent_server().await;
        let mut options = ResolverOpts::default();
        options.timeout = Duration::from_millis(300);
        let url = "tcp://192.0.2.1";
        let proxy = Some(format!("socks5://{addr}").parse().unwrap());
        let connection = Connection::new(
            url.parse().unwrap(),
            Arc::new(options),
            None,
            proxy,
            None,
            None,
        );

        let started = Instant::now();
        let lookups = (0..50).map(|i| lookup(&connection, i));
        let answered = futures::future::join_all(lookups).await;
        assert!(answered.iter().all(|ok| !ok));
        assert!(started.elapsed() < MAX_COOLDOWN, "{:?}", started.elapsed());
        assert_eq!(accepted.load(Ordering::Relaxed), 1, "one attempt for all");

        assert!(!lookup(&connection, 50).await);
        assert_eq!(accepted.load(Ordering::Relaxed), 1, "still cooling down");
        tokio::time::sleep(MAX_COOLDOWN).await;
        assert!(!lookup(&connection, 51).await);
        assert_eq!(accepted.load(Ordering::Relaxed), 2, "tried again");
        server.abort();
    }
}
