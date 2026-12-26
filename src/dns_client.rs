use std::{
    collections::{HashMap, HashSet},
    ops::Deref,
    path::PathBuf,
    slice::Iter,
    sync::Arc,
};

use tokio::sync::RwLock;

use crate::third_ext::FutureJoinAllExt;
use crate::{
    dns::DnsResponse,
    dns_conf::NameServerInfo,
    dns_error::LookupError,
    log::{self, debug, info, warn},
    proxy::ProxyConfig,
    rustls::TlsClientConfigBundle,
};

use crate::libdns::{
    proto::{
        ProtoError,
        op::{Edns, Query},
        rr::{
            Record, RecordType,
            domain::{IntoName, Name},
            rdata::opt::{ClientSubnet, EdnsOption},
        },
        xfer::DnsRequestOptions,
    },
    resolver::config::{ResolverOpts, ServerOrderingStrategy},
};
pub use bootstrap::BootstrapResolver;
pub use name_server::NameServer;
pub use name_server_group::NameServerGroup;

/// Maximum TTL as defined in https://tools.ietf.org/html/rfc2181, 2147483647
///   Setting this to a value of 1 day, in seconds
pub const MAX_TTL: u32 = 86400_u32;

#[derive(Default)]
pub struct DnsClientBuilder {
    server_infos: Vec<NameServerInfo>,
    ca_file: Option<PathBuf>,
    ca_path: Option<PathBuf>,
    proxies: Arc<HashMap<String, ProxyConfig>>,
    client_subnet: Option<ClientSubnet>,
    own_listeners: Vec<crate::own_listeners::Listener>,
}

impl DnsClientBuilder {
    /// The server's own listeners: an upstream that is one of them would send
    /// every query back to this server, so it is left out.
    pub fn with_own_listeners(mut self, listeners: Vec<crate::own_listeners::Listener>) -> Self {
        self.own_listeners = listeners;
        self
    }

    pub fn add_servers<S: Into<NameServerInfo>>(self, servers: Vec<S>) -> Self {
        servers.into_iter().fold(self, |b, s| b.add_server(s))
    }

    pub fn add_server<S: Into<NameServerInfo>>(mut self, server: S) -> Self {
        self.server_infos.push(server.into());
        self
    }

    pub fn with_ca_file(mut self, file: PathBuf) -> Self {
        self.ca_file = Some(file);
        self
    }

    pub fn with_ca_path(mut self, file: PathBuf) -> Self {
        self.ca_path = Some(file);
        self
    }

    pub fn with_proxies(mut self, proxies: Arc<HashMap<String, ProxyConfig>>) -> Self {
        self.proxies = proxies;

        self
    }

    pub fn with_client_subnet<S: Into<ClientSubnet>>(mut self, subnet: S) -> Self {
        self.client_subnet = Some(subnet.into());
        self
    }

    pub async fn build(self) -> DnsClient {
        let DnsClientBuilder {
            server_infos,
            ca_file,
            ca_path,
            proxies,
            client_subnet,
            own_listeners,
        } = self;

        let tls_client_config = TlsClientConfigBundle::new(ca_path, ca_file);

        // A server that is this server would send each query back to it.
        let server_infos = {
            let local_ips = if own_listeners.is_empty() {
                vec![]
            } else {
                crate::own_listeners::local_ips()
            };
            server_infos
                .into_iter()
                .filter(|info| {
                    let own =
                        crate::own_listeners::is_own(&own_listeners, &info.server, &local_ips);
                    if own {
                        warn!(
                            "server {} is this server itself; skipped to avoid a query loop",
                            info.server
                        );
                    }
                    !own
                })
                .collect::<Vec<_>>()
        };

        let mut server_instances = HashMap::<&NameServerInfo, _>::new();
        let mut make_server = |server_config, resolver, dedup| {
            let entry = server_instances.entry(server_config);
            if let std::collections::hash_map::Entry::Occupied(_) = entry
                && dedup
            {
                return None;
            }
            let server = entry.or_insert_with(|| {
                let proxy = server_config
                    .proxy
                    .as_deref()
                    .map(|n| proxies.get(n))
                    .unwrap_or_default()
                    .cloned();
                match NameServer::new(
                    server_config.clone(),
                    proxy,
                    Some(tls_client_config.clone()),
                    resolver,
                    client_subnet,
                ) {
                    Ok(server) => Some(Arc::new(server)),
                    Err(err) => {
                        let url = server_config.server.to_string();
                        log::error!("failed to create nameserver {url}, error: {err}");
                        None
                    }
                }
            });
            server.clone()
        };

        let mut bootstrap_servers;
        let bootstrap = {
            bootstrap_servers = server_infos
                .iter()
                .filter(|info| info.bootstrap_dns)
                .filter(|info| {
                    let ok = info.server.has_ip();
                    if !ok {
                        warn!("bootstrap-dns must use ip addess, {:?}", info.server.host());
                    }
                    ok
                })
                .collect::<Vec<_>>();

            if bootstrap_servers.is_empty() {
                bootstrap_servers = server_infos
                    .iter()
                    .filter(|info| info.server.has_ip() && info.proxy.is_none())
                    .collect::<Vec<_>>()
            }

            if bootstrap_servers.is_empty() {
                warn!("not bootstrap-dns found, use system_conf instead.");
            }

            if !bootstrap_servers.is_empty() {
                for info in &bootstrap_servers {
                    info!("bootstrap-dns {}", info.server.to_string());
                }
            }

            let boot = Arc::new(BootstrapResolver::from_system_conf(
                &own_listeners,
                &tls_client_config,
            ));

            let resolver: Arc<BootstrapResolver> = if !bootstrap_servers.is_empty() {
                let servers = bootstrap_servers
                    .iter()
                    .flat_map(|server_config| make_server(server_config, None, true))
                    .collect();

                let new_resolver = NameServerGroup {
                    resolver_opts: boot.resolver_opts.clone(),
                    servers,
                };

                Arc::new(BootstrapResolver::new(new_resolver.into()))
            } else {
                boot
            };

            resolver
        };

        assert!(!bootstrap.is_empty(), "no bootstrap nameserver found.");

        let mut server_config_groups = HashMap::<Option<&str>, HashSet<&NameServerInfo>>::new();
        for (g, server_config) in server_infos.iter().flat_map(|serv_conf| {
            let group = serv_conf.group.iter().map(move |g| (Some(&**g), serv_conf));
            let default = (!serv_conf.exclude_default_group).then_some((None, serv_conf));
            group.chain(default)
        }) {
            server_config_groups
                .entry(g)
                .or_default()
                .insert(server_config);
        }

        let mut server_groups = HashMap::with_capacity(server_config_groups.len());
        let mut default_group_servers = (*bootstrap).clone();

        let resolver_opts = Arc::new(bootstrap.options().clone());

        for (group_name, group) in &server_config_groups {
            let servers = group
                .iter()
                .flat_map(|server_config| {
                    make_server(*server_config, Some(bootstrap.clone()), false)
                })
                .collect();

            let server_group = NameServerGroup {
                resolver_opts: resolver_opts.clone(),
                servers,
            };

            debug!(
                "create nameserver group {:?}, servers {}",
                group_name,
                server_group.len()
            );

            if let Some(group_name) = group_name {
                server_groups.insert(group_name.to_string(), Arc::new(server_group));
            } else {
                default_group_servers = Arc::new(server_group);
            }
        }

        server_groups.values().map(|s| s.warmup()).join_all().await;

        DnsClient {
            default: default_group_servers,
            bootstrap,
            servers: server_groups,
        }
    }
}

pub struct DnsClient {
    default: Arc<NameServerGroup>,
    bootstrap: Arc<BootstrapResolver>,
    servers: HashMap<String, Arc<NameServerGroup>>,
}

impl DnsClient {
    pub fn builder() -> DnsClientBuilder {
        DnsClientBuilder::default()
    }

    pub async fn default(&self) -> Arc<NameServerGroup> {
        self.deref().clone()
    }

    pub async fn get_server_group(&self, name: &str) -> Option<Arc<NameServerGroup>> {
        if name.is_empty() || name.eq_ignore_ascii_case("default") {
            return Some(self.default.clone());
        }
        self.servers.get(name).cloned()
    }

    pub async fn lookup_nameserver(
        &self,
        name: &Name,
        record_type: RecordType,
    ) -> Option<DnsResponse> {
        self.bootstrap.local_lookup(name, record_type).await
    }
}

impl std::ops::Deref for DnsClient {
    type Target = Arc<NameServerGroup>;

    fn deref(&self) -> &Self::Target {
        &self.default
    }
}

#[derive(Clone)]
pub struct NameServerOpts {
    /// filter result with blacklist ip
    pub blacklist_ip: bool,

    /// filter result with whitelist ip,  result in whitelist-ip will be accepted.
    pub whitelist_ip: bool,

    /// result must exist edns RR, or discard result.
    pub check_edns: bool,

    pub client_subnet: Option<ClientSubnet>,

    resolver_opts: ResolverOpts,
}

impl NameServerOpts {
    #[inline]
    pub fn new(
        blacklist_ip: bool,
        whitelist_ip: bool,
        check_edns: bool,
        client_subnet: Option<ClientSubnet>,
        resolver_opts: ResolverOpts,
    ) -> Self {
        Self {
            blacklist_ip,
            whitelist_ip,
            check_edns,
            client_subnet,
            resolver_opts,
        }
    }

    pub fn with_resolver_opts(mut self, resolver_opts: ResolverOpts) -> Self {
        self.resolver_opts = resolver_opts;
        self
    }
}

impl Default for NameServerOpts {
    fn default() -> Self {
        let mut resolver_opts = ResolverOpts::default();
        resolver_opts.edns0 = true;

        Self {
            blacklist_ip: Default::default(),
            whitelist_ip: Default::default(),
            check_edns: Default::default(),
            client_subnet: Default::default(),
            resolver_opts,
        }
    }
}

impl Deref for NameServerOpts {
    type Target = ResolverOpts;

    fn deref(&self) -> &Self::Target {
        &self.resolver_opts
    }
}

#[derive(Clone)]
pub struct LookupOptions {
    pub is_dnssec: bool,
    pub record_type: RecordType,
    pub client_subnet: Option<ClientSubnet>,
}

impl Default for LookupOptions {
    fn default() -> Self {
        Self {
            is_dnssec: false,
            record_type: RecordType::A,
            client_subnet: Default::default(),
        }
    }
}

mod name_server_group {
    use super::*;

    pub(super) async fn select_response<F>(
        mut tasks: Vec<F>,
        prefer_nonempty: bool,
    ) -> Result<DnsResponse, LookupError>
    where
        F: std::future::Future<Output = Result<DnsResponse, LookupError>> + Unpin,
    {
        use futures_util::future::select_all;

        let mut empty_response = None;
        let mut no_records_error = None;
        let mut last_error = None;

        loop {
            let (res, _idx, rest) = select_all(tasks).await;

            match res {
                Ok(response) if !response.records().is_empty() => return Ok(response),
                Ok(response) if !prefer_nonempty => return Ok(response),
                Ok(response) => {
                    empty_response.get_or_insert(response);
                }
                Err(err) if err.is_negative_response() && !prefer_nonempty => return Err(err),
                Err(err) if err.is_negative_response() => {
                    no_records_error.get_or_insert(err);
                }
                Err(err) => last_error = Some(err),
            }

            if rest.is_empty() {
                if let Some(response) = empty_response {
                    return Ok(response);
                }
                if let Some(err) = no_records_error {
                    return Err(err);
                }
                return Err(last_error.expect("at least one lookup completed"));
            }

            tasks = rest;
        }
    }

    #[derive(Default)]
    pub struct NameServerGroup {
        pub resolver_opts: Arc<ResolverOpts>,
        pub servers: Vec<Arc<NameServer>>,
    }

    impl NameServerGroup {
        pub async fn warmup(&self) {
            let futures = self.servers.iter().map(|server| {
                tokio::time::timeout(std::time::Duration::from_secs(5), server.warmup())
            });
            futures.join_all().await;
        }
        #[inline]
        pub fn iter(&self) -> Iter<'_, Arc<NameServer>> {
            self.servers.iter()
        }

        #[inline]
        pub fn len(&self) -> usize {
            self.servers.len()
        }

        #[inline]
        pub fn is_empty(&self) -> bool {
            self.servers.is_empty()
        }

        fn options(&self) -> &Arc<ResolverOpts> {
            &self.resolver_opts
        }
    }

    impl GenericResolver for NameServerGroup {
        fn options(&self) -> &ResolverOpts {
            &self.resolver_opts
        }

        async fn lookup<N: IntoName + Send, O: Into<LookupOptions> + Send + Clone>(
            &self,
            name: N,
            options: O,
        ) -> Result<DnsResponse, LookupError> {
            let name = name.into_name()?;
            let options: LookupOptions = options.into();
            if let [server] = self.servers.as_slice() {
                return server.lookup(name, options).await;
            }
            let prefer_nonempty = options.record_type.is_ip_addr();
            let tasks = self
                .servers
                .iter()
                .map(|ns| {
                    Box::pin(GenericResolver::lookup(
                        ns.as_ref(),
                        name.clone(),
                        options.clone(),
                    ))
                })
                .collect::<Vec<_>>();

            select_response(tasks, prefer_nonempty).await
        }
    }
}

mod name_server {
    use super::*;
    use crate::libdns::custom::connection_provider::Connection;

    pub struct NameServer {
        options: Arc<NameServerOpts>,
        connection: Connection,
        statistics: Arc<crate::stats::Upstream>,
    }

    impl Drop for NameServer {
        fn drop(&mut self) {
            self.statistics
                .registered
                .store(false, std::sync::atomic::Ordering::Relaxed);
            self.statistics
                .alive
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }

    impl NameServer {
        pub fn new(
            config: NameServerInfo,
            proxy: Option<ProxyConfig>,
            tls_client_config: Option<TlsClientConfigBundle>,
            resolver: Option<Arc<BootstrapResolver>>,
            default_client_subnet: Option<ClientSubnet>,
        ) -> anyhow::Result<Self> {
            let url = &config.server;
            let statistics = crate::stats::Upstream::new(config.clone());

            if !url.has_ip() && resolver.is_none() {
                anyhow::bail!("Parameter resolver is required for non-ip upstream");
            }

            let tls_config = if url.proto().is_encrypted() {
                let Some(tls_client_config) = tls_client_config else {
                    anyhow::bail!("Parameter tls_client_config is required for Encrypted upstream");
                };

                Some(tls_client_config.for_upstream(
                    url.ssl_verify(),
                    !url.sni_off(),
                    config.spki_pin.as_deref(),
                )?)
            } else {
                None
            };

            let mut options = NameServerOpts::new(
                config.blacklist_ip,
                config.whitelist_ip,
                config.check_edns,
                config.subnet.map(|x| x.into()).or(default_client_subnet),
                resolver
                    .as_ref()
                    .map(|r| r.options().clone())
                    .unwrap_or_default(),
            );

            if let Some(tls_config) = tls_config.as_deref() {
                options.resolver_opts.tls_config = tls_config.clone();
            }

            options.resolver_opts.server_ordering_strategy =
                ServerOrderingStrategy::QueryStatistics;

            let so_mark = config.so_mark;
            let device = config.interface;

            let connection = Connection::new(
                config.server,
                Arc::new(options.deref().clone()),
                resolver,
                proxy,
                so_mark,
                device,
            );

            Ok(Self {
                options: options.into(),
                connection,
                statistics,
            })
        }

        pub async fn warmup(&self) -> Result<(), ProtoError> {
            self.connection.warmup().await?;
            Ok(())
        }

        #[inline]
        pub fn options(&self) -> &NameServerOpts {
            &self.options
        }
    }

    impl GenericResolver for NameServer {
        fn options(&self) -> &ResolverOpts {
            &self.options().resolver_opts
        }

        async fn lookup<N: IntoName + Send, O: Into<LookupOptions> + Send + Clone>(
            &self,
            name: N,
            options: O,
        ) -> Result<DnsResponse, LookupError> {
            let name = name.into_name()?;
            let options: LookupOptions = options.into();

            let query = Query::query(name, options.record_type);

            let client_subnet = options.client_subnet.or(self.options().client_subnet);

            if options.client_subnet.is_none()
                && let Some(subnet) = client_subnet.as_ref()
            {
                log::debug!(
                    "query name: {} type: {} subnet: {}/{}",
                    query.name(),
                    query.query_type(),
                    subnet.addr(),
                    subnet.scope_prefix(),
                );
            }

            let request_options = {
                let opts = &self.options();
                let mut request_opts = DnsRequestOptions::default();
                request_opts.recursion_desired = opts.recursion_desired;
                request_opts.use_edns = true;
                request_opts
            };

            // Every query advertises the payload size, as in C SmartDNS: without
            // it a server may only send 512 bytes over UDP.
            let edns = build_edns(client_subnet, options.is_dnssec);
            let keep_edns = self.options().edns0 || client_subnet.is_some() || options.is_dnssec;

            let started = std::time::Instant::now();
            self.statistics
                .stats
                .total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let response = {
                let ns = &self.connection;
                ns.lookup(&query, request_options, Some(&edns)).await
            };
            self.statistics.completed(&response, started.elapsed());
            let mut res = response?;

            if self.options().check_edns && res.extensions().is_none() {
                return Err(ProtoError::from("upstream reply has no required EDNS record").into());
            }

            // An OPT record that only answers the payload size is between this
            // server and the upstream. Clients did not ask for it.
            if !keep_edns && res.extensions().is_some() {
                *res.extensions_mut() = None;
            }

            Ok(res)
        }
    }

    /// > An EDNS buffer size of 1232 bytes will avoid fragmentation on nearly all current networks.
    /// > https://dnsflagday.net/2020/
    const MAX_PAYLOAD_LEN: u16 = 1232;

    fn build_edns(client_subnet: Option<ClientSubnet>, is_dnssec: bool) -> Edns {
        let mut edns = Edns::new();
        edns.set_max_payload(MAX_PAYLOAD_LEN)
            .set_version(0)
            .set_dnssec_ok(is_dnssec);
        if let Some(subnet) = client_subnet {
            edns.options_mut().insert(EdnsOption::Subnet(subnet));
        }
        edns
    }
}

mod bootstrap {
    use super::*;
    use crate::{dns_url::DnsUrl, libdns::resolver::config::ResolverConfig};
    use std::sync::atomic::{AtomicBool, Ordering};

    pub struct BootstrapResolver<T: GenericResolver = NameServerGroup>
    where
        T: Send + Sync,
    {
        resolver: Arc<T>,
        ip_store: RwLock<HashMap<Query, Arc<[Record]>>>,
        has_records: AtomicBool,
    }

    impl<T: GenericResolver + Sync + Send> BootstrapResolver<T> {
        pub fn new(resolver: Arc<T>) -> Self {
            Self {
                resolver,
                ip_store: Default::default(),
                has_records: AtomicBool::new(false),
            }
        }

        pub fn with_new_resolver(self, resolver: Arc<T>) -> Self {
            Self {
                resolver,
                ip_store: self.ip_store,
                has_records: self.has_records,
            }
        }

        pub async fn local_lookup(
            &self,
            name: &Name,
            record_type: RecordType,
        ) -> Option<DnsResponse> {
            if !self.has_records.load(Ordering::Acquire) {
                return None;
            }
            let mut name = name.clone();
            name.set_fqdn(true);
            let query = Query::query(name, record_type);
            let store = self.ip_store.read().await;

            let lookup = store.get(&query).cloned();

            lookup.map(|records| DnsResponse::new_with_max_ttl(query, records.to_vec()))
        }
    }

    impl BootstrapResolver<NameServerGroup> {
        /// The system resolvers that are not one of `own_listeners`. If there
        /// are none, AliDNS and Cloudflare over HTTPS stand in.
        pub fn from_system_conf(
            own_listeners: &[crate::own_listeners::Listener],
            tls_client_config: &TlsClientConfigBundle,
        ) -> Self {
            use crate::preset_ns::{ALIDNS, CLOUDFLARE};

            let presets = || {
                let name_servers = ALIDNS.https().chain(CLOUDFLARE.https()).collect::<Vec<_>>();
                ResolverConfig::from_parts(None, vec![], name_servers)
            };
            let (resolv_config, resolv_opts) =
                crate::libdns::resolver::system_conf::read_system_conf().unwrap_or_else(|err| {
                    warn!("read system conf failed, {}", err);
                    (presets(), ResolverOpts::default())
                });

            // On OpenWrt the system resolver is usually this server itself.
            let (mut urls, skipped) = crate::own_listeners::without_own(
                own_listeners,
                resolv_config.name_servers().iter().map(DnsUrl::from),
            );
            if urls.is_empty() && skipped > 0 {
                warn!("the system resolver is this server; using AliDNS and Cloudflare instead");
                urls = presets().name_servers().iter().map(DnsUrl::from).collect();
            }

            let mut name_servers = vec![];
            for url in urls {
                let tls = Some(tls_client_config.clone());
                match NameServer::new(url.into(), None, tls, None, None) {
                    Ok(ns) => name_servers.push(Arc::new(ns)),
                    Err(err) => warn!("failed to create system nameserver: {err}"),
                }
            }

            let resolv_opts = Arc::new(resolv_opts);

            Self::new(Arc::new(NameServerGroup {
                resolver_opts: resolv_opts.clone(),
                servers: name_servers,
            }))
        }
    }

    impl<T: GenericResolver + Sync + Send> std::ops::Deref for BootstrapResolver<T> {
        type Target = Arc<T>;

        fn deref(&self) -> &Self::Target {
            &self.resolver
        }
    }

    impl<T: GenericResolver + Sync + Send> GenericResolver for BootstrapResolver<T> {
        fn options(&self) -> &ResolverOpts {
            self.resolver.options()
        }

        #[inline]
        async fn lookup<N: IntoName + Send, O: Into<LookupOptions> + Send + Clone>(
            &self,
            name: N,
            options: O,
        ) -> Result<DnsResponse, LookupError> {
            let name = name.into_name()?;
            let options: LookupOptions = options.into();
            let record_type = options.record_type;
            if let Some(lookup) = self.local_lookup(&name, record_type).await {
                return Ok(lookup);
            }

            match GenericResolver::lookup(self.resolver.as_ref(), name.clone(), options).await {
                Ok(lookup) => {
                    let records = lookup.records().to_vec();

                    debug!(
                        "lookup nameserver {} {}, {:?}",
                        name,
                        record_type,
                        records
                            .iter()
                            .flat_map(|r| r.data().ip_addr())
                            .collect::<Vec<_>>()
                    );

                    self.ip_store.write().await.insert(
                        Query::query(
                            {
                                let mut name = name.clone();
                                name.set_fqdn(true);
                                name
                            },
                            record_type,
                        ),
                        records.into(),
                    );
                    self.has_records.store(true, Ordering::Release);

                    Ok(lookup)
                }
                err => err,
            }
        }
    }

    impl<T: GenericResolver + Sync + Send> From<Arc<T>> for BootstrapResolver<T> {
        fn from(resolver: Arc<T>) -> Self {
            Self::new(resolver)
        }
    }

    impl<T: GenericResolver + Sync + Send> From<&BootstrapResolver<T>> for Arc<T> {
        fn from(value: &BootstrapResolver<T>) -> Self {
            value.resolver.clone()
        }
    }
}

pub trait GenericResolver {
    fn options(&self) -> &ResolverOpts;

    /// Lookup any RecordType
    ///
    /// # Arguments
    ///
    /// * `name` - name of the record to lookup, if name is not a valid domain name, an error will be returned
    /// * `record_type` - type of record to lookup, all RecordData responses will be filtered to this type
    ///
    /// # Returns
    ///
    ///  A future for the returned Lookup RData
    fn lookup<N: IntoName + Send, O: Into<LookupOptions> + Send + Clone>(
        &self,
        name: N,
        options: O,
    ) -> impl std::future::Future<Output = Result<DnsResponse, LookupError>> + Send;
}

pub trait GenericResolverExt {
    /// Performs a dual-stack DNS lookup for the IP for the given hostname.
    ///
    /// See the configuration and options parameters for controlling the way in which A(Ipv4) and AAAA(Ipv6) lookups will be performed. For the least expensive query a fully-qualified-domain-name, FQDN, which ends in a final `.`, e.g. `www.example.com.`, will only issue one query. Anything else will always incur the cost of querying the `ResolverConfig::domain` and `ResolverConfig::search`.
    ///
    /// # Arguments
    /// * `host` - string hostname, if this is an invalid hostname, an error will be returned.
    fn lookup_ip<N: IntoName + Send>(
        &self,
        host: N,
    ) -> impl std::future::Future<Output = Result<DnsResponse, LookupError>> + Send;
}

impl<T> GenericResolverExt for T
where
    T: GenericResolver + Sync,
{
    /// * `host` - string hostname, if this is an invalid hostname, an error will be returned.
    async fn lookup_ip<N: IntoName + Send>(&self, host: N) -> Result<DnsResponse, LookupError> {
        let mut finally_ip_addr: Option<Record> = None;
        let maybe_ip = host.to_ip();
        let maybe_name: Result<Name, ProtoError> = host.into_name();

        // if host is a ip address, return directly.
        if let Some(ip_addr) = maybe_ip {
            let ip_addr = ip_addr.into();
            let name = maybe_name.clone().unwrap_or_default();
            let record = Record::from_rdata(name.clone(), MAX_TTL, Clone::clone(&ip_addr));

            // if ndots are greater than 4, then we can't assume the name is an IpAddr
            //   this accepts IPv6 as well, b/c IPv6 can take the form: 2001:db8::198.51.100.35
            //   but `:` is not a valid DNS character, so technically this will fail parsing.
            //   TODO: should we always do search before returning this?
            if self.options().ndots > 4 {
                finally_ip_addr = Some(record);
            } else {
                let query = Query::query(name, ip_addr.record_type());
                let lookup = DnsResponse::new_with_max_ttl(query, vec![record]);
                return Ok(lookup);
            }
        }

        let name = match (maybe_name, finally_ip_addr.as_ref()) {
            (Ok(name), _) => name,
            (Err(_), Some(ip_addr)) => {
                // it was a valid IP, return that...
                let query = Query::query(ip_addr.name().clone(), ip_addr.record_type());
                let lookup = DnsResponse::new_with_max_ttl(query, vec![ip_addr.clone()]);
                return Ok(lookup);
            }
            (Err(err), None) => {
                return Err(err.into());
            }
        };

        let strategy = self.options().ip_strategy;
        use crate::libdns::resolver::config::LookupIpStrategy::*;

        match strategy {
            Ipv4Only => self.lookup(name.clone(), RecordType::A).await,
            Ipv6Only => self.lookup(name.clone(), RecordType::AAAA).await,
            Ipv4AndIpv6 => {
                use futures_util::future::{Either, select};
                let ipv4 = std::pin::pin!(self.lookup(name.clone(), RecordType::A));
                let ipv6 = std::pin::pin!(self.lookup(name, RecordType::AAAA));
                match select(ipv4, ipv6).await {
                    Either::Left((res, _)) => res,
                    Either::Right((res, _)) => res,
                }
            }
            Ipv6thenIpv4 => match self.lookup(name.clone(), RecordType::AAAA).await {
                Ok(lookup) => Ok(lookup),
                Err(_err) => self.lookup(name.clone(), RecordType::A).await,
            },
            Ipv4thenIpv6 => match self.lookup(name.clone(), RecordType::A).await {
                Ok(lookup) => Ok(lookup),
                Err(_err) => self.lookup(name.clone(), RecordType::AAAA).await,
            },
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::libdns::proto::op::Message;
    use crate::{
        dns_url::DnsUrl,
        libdns::proto::{AuthorityData, ProtoErrorKind, op::ResponseCode},
        preset_ns::{ALIDNS, CLOUDFLARE},
        third_ext::{FutureJoinAllExt, FutureTimeoutExt},
    };
    use std::net::IpAddr;
    use std::str::FromStr;

    #[tokio::test]
    async fn bootstrap_cache_normalizes_names_and_survives_resolver_replacement() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Default)]
        struct Resolver {
            options: ResolverOpts,
            calls: AtomicUsize,
        }
        impl GenericResolver for Resolver {
            fn options(&self) -> &ResolverOpts {
                &self.options
            }

            async fn lookup<N: IntoName + Send, O: Into<LookupOptions> + Send + Clone>(
                &self,
                name: N,
                options: O,
            ) -> Result<DnsResponse, LookupError> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                Ok(DnsResponse::from_rdata(
                    Query::query(name.into_name()?, options.into().record_type),
                    "192.0.2.7".parse::<IpAddr>().unwrap().into(),
                ))
            }
        }

        let upstream = Arc::new(Resolver::default());
        let bootstrap = BootstrapResolver::new(upstream.clone());
        let name = "bootstrap.example".parse().unwrap();
        assert!(bootstrap.local_lookup(&name, RecordType::A).await.is_none());
        for spelling in [
            "bootstrap.example",
            "bootstrap.example.",
            "BOOTSTRAP.EXAMPLE",
        ] {
            let response = bootstrap.lookup(spelling, RecordType::A).await.unwrap();
            assert_eq!(
                response.ip_addrs(),
                ["192.0.2.7".parse::<IpAddr>().unwrap()]
            );
        }
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
        assert!(
            bootstrap
                .local_lookup(&name, RecordType::AAAA)
                .await
                .is_none()
        );
        let replacement = Arc::new(Resolver::default());
        let bootstrap = bootstrap.with_new_resolver(replacement.clone());
        let response = bootstrap.lookup(name, RecordType::A).await.unwrap();
        assert_eq!(
            response.ip_addrs(),
            ["192.0.2.7".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(replacement.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn test_c_compat_check_edns_rejects_missing_opt() {
        use crate::{config::NameServerInfo, libdns::proto::rr::RData};
        for (require_edns, reply_edns) in [(false, false), (true, false), (true, true)] {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut config = NameServerInfo::from(
                format!("udp://{}", socket.local_addr().unwrap())
                    .parse::<DnsUrl>()
                    .unwrap(),
            );
            config.check_edns = require_edns;
            let server = NameServer::new(config, None, None, None, None).unwrap();
            let upstream = tokio::spawn(async move {
                let mut bytes = [0; 4096];
                let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
                let request = Message::from_vec(&bytes[..len]).unwrap();
                assert_eq!(request.extensions().as_ref().unwrap().max_payload(), 1232);
                let query = request.queries()[0].clone();
                let mut response = Message::response(request.id(), request.op_code());
                response.set_recursion_available(true);
                response.add_query(query.clone());
                response.add_answer(Record::from_rdata(
                    query.name().clone(),
                    30,
                    RData::A("192.0.2.1".parse().unwrap()),
                ));
                if reply_edns {
                    response.set_edns(Edns::new());
                }
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            });
            let result = server.lookup("edns.example.", RecordType::A).await;
            if require_edns && !reply_edns {
                assert!(result.unwrap_err().to_string().contains("required EDNS"));
            } else {
                let response = result.unwrap();
                assert_eq!(
                    response.ip_addrs(),
                    vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
                );
                assert!(response.extensions().is_none());
            }
            upstream.await.unwrap();
        }
    }

    /// A lookup that loses to a faster upstream is dropped, but the connection it was
    /// setting up must not be: the next lookup has to use it instead of starting another.
    #[tokio::test]
    async fn test_dropped_lookup_keeps_the_connection_being_set_up() {
        use crate::config::NameServerInfo;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        // Accepts connections but never finishes the TLS handshake.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tls://{}", listener.local_addr().unwrap());
        let accepted = Arc::new(AtomicUsize::new(0));
        let upstream = tokio::spawn({
            let accepted = accepted.clone();
            async move {
                let mut streams = Vec::new();
                loop {
                    streams.push(listener.accept().await.unwrap());
                    accepted.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        let server = NameServer::new(
            NameServerInfo::from(url.parse::<DnsUrl>().unwrap()),
            None,
            Some(TlsClientConfigBundle::new(None, None)),
            None,
            None,
        )
        .unwrap();

        for i in 0..5 {
            let lookup = server.lookup(format!("q{i}.example."), RecordType::A);
            assert!(lookup.timeout(Duration::from_millis(50)).await.is_err());
        }
        assert_eq!(accepted.load(Ordering::Relaxed), 1);
        upstream.abort();
    }

    /// A TCP upstream that closes connections must not fail the query that would reuse the
    /// closed connection: it is retried once on a new connection.
    #[tokio::test]
    async fn test_tcp_upstream_retries_on_closed_connection() {
        use crate::{config::NameServerInfo, libdns::proto::rr::RData};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn read_query(stream: &mut tokio::net::TcpStream) -> Option<Message> {
            let len = stream.read_u16().await.ok()?;
            let mut bytes = vec![0; len as usize];
            stream.read_exact(&mut bytes).await.ok()?;
            Message::from_vec(&bytes).ok()
        }

        #[derive(Clone, Copy, Debug)]
        enum Close {
            /// close the connection after it has been idle for a while
            WhenIdle,
            /// read the next query and close the connection without answering it
            OnNextQuery,
        }

        for close in [Close::WhenIdle, Close::OnNextQuery] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("tcp://{}", listener.local_addr().unwrap());
            let accepted = Arc::new(AtomicUsize::new(0));
            let upstream = tokio::spawn({
                let accepted = accepted.clone();
                async move {
                    loop {
                        let (mut stream, _) = listener.accept().await.unwrap();
                        accepted.fetch_add(1, Ordering::Relaxed);
                        tokio::spawn(async move {
                            let Some(request) = read_query(&mut stream).await else {
                                return;
                            };
                            let query = request.queries()[0].clone();
                            let mut response = Message::response(request.id(), request.op_code());
                            response.set_recursion_available(true);
                            response.add_query(query.clone());
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                30,
                                RData::A("192.0.2.1".parse().unwrap()),
                            ));
                            let bytes = response.to_vec().unwrap();
                            stream.write_u16(bytes.len() as u16).await.unwrap();
                            stream.write_all(&bytes).await.unwrap();
                            match close {
                                Close::WhenIdle => {
                                    tokio::time::sleep(Duration::from_millis(50)).await
                                }
                                Close::OnNextQuery => {
                                    read_query(&mut stream).await;
                                }
                            }
                        });
                    }
                }
            });

            let server = NameServer::new(
                NameServerInfo::from(url.parse::<DnsUrl>().unwrap()),
                None,
                None,
                None,
                None,
            )
            .unwrap();

            const QUERIES: usize = 3;
            for i in 0..QUERIES {
                if i > 0 && matches!(close, Close::WhenIdle) {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                let result = server
                    .lookup(format!("q{i}.example."), RecordType::A)
                    .timeout(Duration::from_secs(3))
                    .await
                    .unwrap_or_else(|_| panic!("{close:?}: query {i} timed out"));
                let response =
                    result.unwrap_or_else(|err| panic!("{close:?}: query {i} failed: {err}"));
                assert_eq!(
                    response.ip_addrs(),
                    vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
                );
            }
            assert_eq!(accepted.load(Ordering::Relaxed), QUERIES, "{close:?}");
            upstream.abort();
        }
    }

    #[tokio::test]
    async fn test_query_non_ip_upstream_failure_does_not_hide_success() {
        use crate::libdns::proto::rr::RData;
        use futures_util::FutureExt as _;
        use std::time::Duration;
        let query = Query::query("txt.example.".parse().unwrap(), RecordType::TXT);
        let authority = AuthorityData::new(Box::new(query.clone()), None, true, false, None);
        let mut no_records: crate::libdns::proto::NoRecords = authority.into();
        no_records.response_code = ResponseCode::ServFail;
        let record = Record::from_rdata(
            query.name().clone(),
            30,
            RData::TXT(crate::libdns::proto::rr::rdata::TXT::new(vec![
                "available".into(),
            ])),
        );
        let response = DnsResponse::new_with_max_ttl(query, [record.clone()]);
        let tasks = vec![
            async { Err(ProtoErrorKind::NoRecordsFound(no_records).into()) }.boxed(),
            async {
                tokio::time::sleep(Duration::from_millis(30)).await;
                Ok(response)
            }
            .boxed(),
        ];
        let response = super::name_server_group::select_response(tasks, false)
            .await
            .unwrap();
        assert_eq!(response.answers(), &[record]);
    }

    #[tokio::test]
    async fn test_nameserver_group_preserves_empty_response_over_late_error() {
        use futures_util::FutureExt as _;
        use tokio::time::{Duration, sleep};

        let query = Query::query(
            Name::from_str("no-https-record.example.").unwrap(),
            RecordType::HTTPS,
        );
        let empty_response = DnsResponse::new_with_max_ttl(query, Vec::new());
        let tasks = vec![
            async move {
                sleep(Duration::from_millis(1)).await;
                Ok(empty_response)
            }
            .boxed(),
            async move {
                sleep(Duration::from_millis(10)).await;
                Err(ProtoErrorKind::Timeout.into())
            }
            .boxed(),
        ];

        let response = super::name_server_group::select_response(tasks, true)
            .await
            .expect("a valid empty response must not be replaced by a later timeout");

        assert!(response.records().is_empty());
        assert_eq!(response.response_code(), ResponseCode::NoError);
    }

    #[tokio::test]
    async fn test_nameserver_group_returns_non_ip_nodata_without_waiting_for_timeout() {
        use futures_util::FutureExt as _;
        use tokio::time::{Duration, sleep, timeout};

        let query = Query::query(
            Name::from_str("no-https-record.example.").unwrap(),
            RecordType::HTTPS,
        );
        let tasks = vec![
            async move {
                sleep(Duration::from_millis(1)).await;
                let authority = AuthorityData::new(Box::new(query), None, true, false, None);
                Err(ProtoErrorKind::NoRecordsFound(authority.into()).into())
            }
            .boxed(),
            async move {
                sleep(Duration::from_secs(1)).await;
                Err(ProtoErrorKind::Timeout.into())
            }
            .boxed(),
        ];

        let err = timeout(
            Duration::from_millis(100),
            super::name_server_group::select_response(tasks, false),
        )
        .await
        .expect("a valid NODATA response should return before another server times out")
        .expect_err("the result should remain a no-records response");

        assert!(err.is_negative_response());
    }

    #[tokio::test]
    async fn test_nameserver_group_returns_non_ip_nxdomain_without_waiting_for_timeout() {
        use futures_util::FutureExt as _;
        use tokio::time::{Duration, sleep, timeout};

        let query = Query::query(
            Name::from_str("missing.example.").unwrap(),
            RecordType::HTTPS,
        );
        let tasks = vec![
            async move {
                sleep(Duration::from_millis(1)).await;
                let authority = AuthorityData::new(Box::new(query), None, true, true, None);
                Err(ProtoErrorKind::NoRecordsFound(authority.into()).into())
            }
            .boxed(),
            async move {
                sleep(Duration::from_secs(1)).await;
                Err(ProtoErrorKind::Timeout.into())
            }
            .boxed(),
        ];

        let err = timeout(
            Duration::from_millis(100),
            super::name_server_group::select_response(tasks, false),
        )
        .await
        .expect("an NXDOMAIN response should return before another server times out")
        .expect_err("the result should remain NXDOMAIN");

        assert!(err.is_nx_domain());
    }

    #[tokio::test]
    async fn test_with_default() {
        let client = DnsClient::builder().build().await;
        let lookup_ip = client
            .lookup("dns.alidns.com", RecordType::A)
            .await
            .unwrap();
        assert!(
            lookup_ip
                .ip_addrs()
                .into_iter()
                .any(|i| i == "223.5.5.5".parse::<IpAddr>().unwrap()
                    || i == "223.6.6.6".parse::<IpAddr>().unwrap())
        );
    }

    #[tokio::test]
    async fn test_own_listener_is_not_an_upstream() {
        use crate::own_listeners::{Listener, Transport};

        let client = DnsClient::builder()
            .add_server(DnsUrl::from_str("udp://127.0.0.1:53").unwrap())
            .add_server(DnsUrl::from_str("udp://127.0.0.1:5399").unwrap())
            .with_own_listeners(vec![Listener {
                transport: Transport::Plain,
                addr: "[::]:53".parse().unwrap(),
            }])
            .build()
            .await;
        let default = client.get_server_group("default").await.unwrap();
        assert_eq!(default.len(), 1);
    }

    async fn query_google(client: &DnsClient) -> bool {
        let name = "dns.google";
        let addrs = match client
            .lookup_ip(name)
            .timeout(std::time::Duration::from_secs(5))
            .await
        {
            Ok(Ok(lookup)) => lookup
                .ip_addrs()
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(" "),
            Ok(Err(e)) => e.to_string(),
            Err(e) => e.to_string(),
        };
        // println!("name: {} addrs => {}", name, addrs);
        addrs.contains("8.8.8.8") || addrs.contains("8.8.4.4")
    }

    async fn query_alidns(client: &DnsClient) -> bool {
        let name = "dns.alidns.com";
        let addrs = match client
            .lookup_ip(name)
            .timeout(std::time::Duration::from_secs(5))
            .await
        {
            Ok(Ok(lookup)) => lookup
                .ip_addrs()
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(" "),
            Ok(Err(e)) => e.to_string(),
            Err(e) => e.to_string(),
        };

        // println!("name: {} addrs => {}", name, addrs);
        addrs.contains("223.5.5.5") || addrs.contains("223.6.6.6")
    }

    #[tokio::test]
    #[cfg(feature = "dns-over-tls")]
    async fn test_nameserver_tls_resolve() {
        let urls = [
            DnsUrl::from_str("tls://dns.google?enable_sni=false").unwrap(),
            DnsUrl::from_str("tls://dns.cloudflare.com?enable_sni=false").unwrap(),
            DnsUrl::from_str("tls://dns.quad9.net?enable_sni=false").unwrap(),
            DnsUrl::from_str("tls://dns.alidns.com").unwrap(),
            DnsUrl::from_str("tls://dot.pub").unwrap(),
        ];

        let results = urls
            .into_iter()
            .map(|url| async move {
                let client = DnsClient::builder().add_server(url).build().await;
                query_google(&client).await && query_alidns(&client).await
            })
            .join_all()
            .await;

        let total = results.len() as f32;
        let success = results.into_iter().filter(|r| *r).count();
        println!("test_nameserver_tls_resolve, success: {success}/{total}");
        assert!(success > 0);
    }

    #[tokio::test]
    #[cfg(feature = "dns-over-https")]
    async fn test_nameserver_https_resolve() {
        let urls = [
            DnsUrl::from_str("https://dns.cloudflare.com/dns-query").unwrap(),
            DnsUrl::from_str("https://dns.alidns.com/dns-query").unwrap(),
            DnsUrl::from_str("https://223.5.5.5/dns-query").unwrap(),
            DnsUrl::from_str("https://doh.pub/dns-query").unwrap(),
            DnsUrl::from_str("https://dns.adguard-dns.com/dns-query").unwrap(),
            DnsUrl::from_str("https://dns.quad9.net/dns-query").unwrap(),
        ];

        let results = urls
            .into_iter()
            .map(|url| async move {
                let client = DnsClient::builder().add_server(url).build().await;
                query_google(&client).await && query_alidns(&client).await
            })
            .join_all()
            .await;

        assert!(results.into_iter().any(|r| r));
    }

    #[tokio::test]
    #[cfg(feature = "dns-over-h3")]
    async fn test_nameserver_h3_resolve() {
        let urls = [DnsUrl::from_str("h3://dns.adguard-dns.com/dns-query").unwrap()];

        let results = urls
            .into_iter()
            .map(|url| async move {
                let client = DnsClient::builder().add_server(url).build().await;
                query_google(&client).await && query_alidns(&client).await
            })
            .join_all()
            .await;

        assert!(results.into_iter().all(|r| r));
    }

    #[tokio::test]
    #[cfg(feature = "dns-over-h3")]
    async fn test_nameserver_h3_with_ipv6_address_resolve() {
        // Skip the test if the IPv6 address is not reachable.
        if crate::infra::ping::ping(
            "https://2001:4860:4860::8888".parse().unwrap(),
            Default::default(),
        )
        .await
        .is_err()
        {
            return;
        }

        let urls = [DnsUrl::from_str("h3://[2001:4860:4860::8888]").unwrap()];

        let results = urls
            .into_iter()
            .map(|url| async move {
                let client = DnsClient::builder().add_server(url).build().await;
                query_google(&client).await && query_alidns(&client).await
            })
            .join_all()
            .await;

        assert!(results.into_iter().all(|r| r));
    }

    #[tokio::test]
    async fn test_nameserver_cloudflare_resolve() {
        let dns_urls = CLOUDFLARE
            .ips
            .iter()
            .copied()
            .map(DnsUrl::from)
            .collect::<Vec<_>>();

        let client = DnsClient::builder().add_servers(dns_urls).build().await;
        assert!(query_google(&client).await);
        assert!(query_alidns(&client).await);
    }

    #[tokio::test]
    async fn test_nameserver_alidns_resolve() {
        let dns_urls = ALIDNS
            .ips
            .iter()
            .copied()
            .map(DnsUrl::from)
            .collect::<Vec<_>>();
        let client = DnsClient::builder().add_servers(dns_urls).build().await;
        assert!(query_google(&client).await);
        assert!(query_alidns(&client).await);
    }

    #[tokio::test]
    #[cfg(feature = "dns-over-quic")]
    async fn test_nameserver_quic_resolve() {
        let urls = [
            DnsUrl::from_str("quic://dns.adguard-dns.com").unwrap(),
            DnsUrl::from_str("quic://unfiltered.adguard-dns.com?enable_sni=true").unwrap(),
        ];

        let results = urls
            .into_iter()
            .map(|url| async move {
                let client = DnsClient::builder().add_server(url).build().await;
                query_google(&client).await && query_alidns(&client).await
            })
            .join_all()
            .await;

        assert!(results.into_iter().all(|r| r));
    }

    #[tokio::test]
    #[cfg(feature = "dns-over-quic")]
    async fn test_nameserver_quic_over_proxy_resolve() {
        let urls = [
            DnsUrl::from_str("quic://dns.adguard-dns.com").unwrap(),
            DnsUrl::from_str("quic://unfiltered.adguard-dns.com?enable_sni=true").unwrap(),
        ];

        let results = urls
            .into_iter()
            .map(|url| async move {
                let client = DnsClient::builder().add_server(url).build().await;
                query_google(&client).await && query_alidns(&client).await
            })
            .join_all()
            .await;

        assert!(results.into_iter().all(|r| r));
    }

    // #[test]
    // fn test_bootstrap_resolver() {
    //     assert_eq!(bootstrap::RESOLVER.deref(), &99);
    //     *once_cell::sync::Lazy::force_mut(&mut lazy) = 88;
    //     assert_eq!(bootstrap::RESOLVER.deref(), &88);
    // }
}
