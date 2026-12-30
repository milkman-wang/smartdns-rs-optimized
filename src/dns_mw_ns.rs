use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;
use std::{borrow::Borrow, net::IpAddr, time::Duration};

use crate::dns_client::{LookupOptions, NameServer};

use crate::infra::ipset::{IpMap, IpSet};
use crate::infra::ping::{PingError, PingOutput};
use crate::{
    config::{ResponseMode, SpeedCheckMode, SpeedCheckModeList},
    dns::*,
    dns_client::{DnsClient, GenericResolver, NameServerGroup},
    dns_conf::RuntimeConfig,
    dns_error::LookupError,
    dns_rule::DomainRuleTreeNode,
    log::{debug, error, warn},
    middleware::*,
};

use crate::libdns::proto::rr::domain::usage::LOCAL;
use crate::libdns::proto::{AuthorityData, op::ResponseCode, rr::rdata::opt::EdnsCode};
use futures::{
    FutureExt,
    future::{BoxFuture, Either, select},
};
use rr::rdata::opt::EdnsOption;
use tokio::sync::{Semaphore, oneshot};
use tokio::time::sleep;

/// Lookups that may go on probing after their first answer at once. Beyond
/// this, as under a flood of unique names, lookups answer as plain
/// `fastest-response` and their entries stay unprobed until prefetch or expiry
/// refreshes them.
const MAX_DEFERRED_SPEED_CHECKS: usize = 128;

pub struct NameServerMiddleware {
    client: DnsClient,
    deferred_speed_checks: Arc<Semaphore>,
}

impl NameServerMiddleware {
    pub fn new(client: DnsClient) -> Self {
        Self {
            client,
            deferred_speed_checks: Arc::new(Semaphore::new(MAX_DEFERRED_SPEED_CHECKS)),
        }
    }
}

#[async_trait::async_trait]
impl Middleware<DnsContext, DnsRequest, DnsResponse, DnsError> for NameServerMiddleware {
    #[inline]
    async fn handle(
        &self,
        ctx: &mut DnsContext,
        req: &DnsRequest,
        _next: crate::middleware::Next<'_, DnsContext, DnsRequest, DnsResponse, DnsError>,
    ) -> Result<DnsResponse, DnsError> {
        let name: &Name = req.query().name().borrow();
        let rtype = req.query().query_type();

        let client = &self.client;

        if rtype.is_ip_addr()
            && let Some(lookup) = client.lookup_nameserver(name, rtype).await
        {
            debug!(
                "lookup nameserver {} {} ip {:?}",
                name,
                rtype,
                lookup
                    .answers()
                    .iter()
                    .filter_map(|record| record.data().ip_addr())
                    .collect::<Vec<_>>()
            );
            ctx.no_cache = true;
            return Ok(lookup);
        }

        let lookup_options = LookupOptions {
            is_dnssec: req.is_dnssec(),
            record_type: rtype,
            client_subnet: req
                .extensions()
                .as_ref()
                .and_then(|edns| {
                    edns.option(EdnsCode::Subnet).and_then(|opt| match opt {
                        EdnsOption::Subnet(subnet) => Some(*subnet),
                        _ => None,
                    })
                })
                .or_else(|| ctx.domain_rule.get_ref(|r| r.subnet.as_ref()).cloned()),
        };

        // skip nameserver rule
        if ctx.server_opts.no_rule_nameserver() {
            let mut res = client.lookup(name.clone(), lookup_options).await;
            if rtype.is_ip_addr()
                && !req.is_dnssec()
                && let Ok(answer) = &mut res
            {
                keep_preferred_ips(answer, ctx.cfg().prefer_ip());
            }
            return res;
        }

        let group_name = ctx.server_group_name().to_string();

        let mdns_lookup = ctx.cfg().mdns_lookup() && LOCAL.zone_of(name);

        let name_server = {
            let name_server = if mdns_lookup {
                client.get_server_group("mdns").await
            } else {
                None
            };

            let name_server = match name_server {
                Some(ns) => Some(ns),
                None => client.get_server_group(group_name.as_ref()).await,
            };

            match name_server {
                Some(ns) => ns,
                None => {
                    error!("no available nameserver found for {}", name);
                    return Err(ProtoErrorKind::NoConnections.into());
                }
            }
        };

        debug!(
            "query name: {} type: {}{} via [Group: {}]",
            name,
            rtype,
            match lookup_options.client_subnet.as_ref() {
                Some(subnet) => format!("\tsubnet: {}/{}", subnet.addr(), subnet.scope_prefix()),
                None => String::with_capacity(0),
            },
            group_name
        );

        ctx.source = LookupFrom::Server(group_name.to_string());

        if !rtype.is_ip_addr() {
            return name_server
                .lookup(name.clone(), lookup_options)
                .await
                .map(|res| res.with_name_server_group(group_name));
        }

        let recheck = if mdns_lookup {
            None
        } else {
            Recheck::find(ctx.domain_rule.as_deref(), &group_name)
        };

        // A recheck needs the whole answer, so it skips the early answer.
        if recheck.is_none()
            && let Some(speed_check_mode) = deferred_speed_check_mode(ctx, req)
            && let Ok(permit) = self.deferred_speed_checks.clone().try_acquire_owned()
        {
            let (first, rest) = lookup_ip_answering_first(
                name_server,
                name.clone(),
                ctx.cfg().clone(),
                speed_check_mode.clone(),
                lookup_options,
                ctx.cfg()
                    .force_no_cname(ctx.server_opts.rule_group.as_deref().unwrap_or_default()),
            )
            .await;
            if let Some(rest) = rest {
                let group_name = group_name.clone();
                ctx.pending_speed_check.set(
                    async move {
                        let _permit = permit;
                        rest.await.map(|res| res.with_name_server_group(group_name))
                    }
                    .boxed(),
                );
            }
            return first.map(|res| res.with_name_server_group(group_name));
        }

        let (res, rechecked_by) = {
            let cfg = ctx.cfg();

            let mut opts = LookupIpOptions {
                response_strategy: ctx
                    .domain_rule
                    .get(|rule| rule.response_mode)
                    .unwrap_or_else(|| cfg.response_mode()),
                speed_check_mode: ctx
                    .domain_rule
                    .as_ref()
                    .and_then(|rule| rule.speed_check_mode.as_ref())
                    .or_else(|| cfg.speed_check_mode()),
                no_speed_check: ctx.server_opts.no_speed_check(),
                force_no_cname: cfg
                    .force_no_cname(ctx.server_opts.rule_group.as_deref().unwrap_or_default()),
                ignore_ip: cfg.ignore_ip(),
                blacklist_ip: cfg.blacklist_ip(),
                whitelist_ip: cfg.whitelist_ip(),
                prefer_ip: cfg.prefer_ip(),
                refresh: false,
                ip_alias: cfg.ip_alias(),
                lookup_options,
            };

            if ctx.server_opts.is_background {
                opts.response_strategy = ResponseMode::FastestIp;
                // With prefer-ip a refresh (prefetch, serve-expired) waits as
                // long as the first lookup's deferred selection, so a
                // preferred address that comes late is not refreshed away.
                opts.refresh = true;
            }

            let res = lookup_ip(name_server.deref(), name.clone(), &opts).await;

            match recheck {
                Some(recheck) => {
                    // The rule's speed check suits its own group: Passwall turns
                    // it off for answers that go through the proxy. Addresses
                    // the recheck group gives are in the ip-set and reached
                    // directly, so they are checked as for a name without rules.
                    let recheck_opts = LookupIpOptions {
                        response_strategy: if ctx.server_opts.is_background {
                            ResponseMode::FastestIp
                        } else {
                            cfg.response_mode()
                        },
                        speed_check_mode: cfg.speed_check_mode(),
                        lookup_options: opts.lookup_options.clone(),
                        ..opts
                    };
                    recheck.lookup(client, cfg, name, &recheck_opts, res).await
                }
                None => (res, None),
            }
        };

        // The cache keeps a rechecked answer under the group the rules chose,
        // so the next query finds it; the audit log names the group that
        // answered.
        if let Some(group) = rechecked_by {
            ctx.source = LookupFrom::Server(group.to_string());
        }

        res.map(|res| res.with_name_server_group(group_name))
    }
}

/// A `-recheck-nameserver` domain rule that applies to a lookup.
struct Recheck<'a> {
    group: &'a str,
    ip_set: &'a str,
}

impl<'a> Recheck<'a> {
    /// The rule that chose `group_name` decides. A name whose own rule sets
    /// `-nameserver` does not inherit a parent zone's recheck, and a lookup
    /// that asks another group than the rule's (mDNS) skips the recheck.
    fn find(domain_rule: Option<&'a DomainRuleTreeNode>, group_name: &str) -> Option<Self> {
        let mut node = domain_rule;
        while let Some(rule) = node {
            if let Some(nameserver) = rule.nameserver.as_deref() {
                let group = rule.recheck_nameserver.as_deref()?;
                if nameserver != group_name || group == group_name {
                    return None;
                }
                return Some(Self {
                    group,
                    ip_set: rule.recheck_ip_set.as_deref()?,
                });
            }
            node = rule.zone().map(|zone| &**zone);
        }
        None
    }

    /// Asks the recheck group when `res` has an address in the ip-set, and
    /// takes its answer only if that has one too. Otherwise, or if the
    /// group fails, `res` stands. Also returns the group whose answer is
    /// used, if it is the recheck group.
    async fn lookup(
        &self,
        client: &DnsClient,
        cfg: &RuntimeConfig,
        name: &Name,
        options: &LookupIpOptions<'_>,
        res: Result<DnsResponse, LookupError>,
    ) -> (Result<DnsResponse, LookupError>, Option<&'a str>) {
        let Some(ips) = cfg.recheck_ip_set(self.ip_set) else {
            return (res, None);
        };
        if !matches!(&res, Ok(answer) if has_ip_in(answer, ips)) {
            return (res, None);
        }
        let Some(server) = client.get_server_group(self.group).await else {
            warn!("recheck nameserver group {} not found", self.group);
            return (res, None);
        };
        match lookup_ip(server.deref(), name.clone(), options).await {
            Ok(answer) if has_ip_in(&answer, ips) => {
                debug!(
                    "recheck {} via [Group: {}] ip {:?}",
                    name,
                    self.group,
                    answer.ip_addrs()
                );
                (Ok(answer), Some(self.group))
            }
            other => {
                debug!(
                    "recheck {} via [Group: {}] keeps the first answer: {:?}",
                    name,
                    self.group,
                    other.map(|answer| answer.ip_addrs())
                );
                (res, None)
            }
        }
    }
}

/// Whether an answer has an address in `ips`.
fn has_ip_in(res: &DnsResponse, ips: &IpSet) -> bool {
    res.answers()
        .iter()
        .filter_map(|record| record.data().ip_addr())
        .any(|ip| ips.contains(&ip))
}

/// The probe modes of a `fastest-response` lookup that should keep its speed
/// check running after the first answer, as C SmartDNS does: the client gets
/// the first upstream answer, and the cache keeps the fastest address once the
/// probes finish (see `PendingSpeedCheck`). Only lookups whose answer the cache
/// stores qualify. `speed-check-mode none` keeps plain `fastest-response`.
fn deferred_speed_check_mode<'a>(
    ctx: &'a DnsContext,
    req: &DnsRequest,
) -> Option<&'a SpeedCheckModeList> {
    let cfg = ctx.cfg();
    let response_mode = ctx
        .domain_rule
        .get(|rule| rule.response_mode)
        .unwrap_or_else(|| cfg.response_mode());
    if response_mode != ResponseMode::FastestResponse
        || ctx.server_opts.no_speed_check()
        || ctx.server_opts.is_background
        // Dual-stack selection only compares the other family's answer.
        || ctx.is_dualstack
        || cfg.cache_size() == 0
        || ctx.no_cache
        || ctx.server_opts.no_cache()
        || req.is_dnssec()
    {
        return None;
    }

    ctx.domain_rule
        .as_ref()
        .and_then(|rule| rule.speed_check_mode.as_ref())
        .or_else(|| cfg.speed_check_mode())
        .filter(|modes| !modes.is_empty() && !modes.iter().any(|m| m.is_none()))
}

/// Returns the first valid upstream answer, as `fastest-response` does, and
/// the rest of the same lookup, which goes on as `fastest-ip`: it waits for the
/// other upstreams, probes the addresses (`PROBES_PER_PREFIX`) and resolves to
/// the answer for the fastest one. No upstream is queried twice.
async fn lookup_ip_answering_first(
    server: Arc<NameServerGroup>,
    name: Name,
    cfg: Arc<RuntimeConfig>,
    speed_check_mode: SpeedCheckModeList,
    lookup_options: LookupOptions,
    force_no_cname: bool,
) -> (
    Result<DnsResponse, LookupError>,
    Option<BoxFuture<'static, Result<DnsResponse, LookupError>>>,
) {
    if server.servers.is_empty() {
        return (Err(ProtoErrorKind::NoConnections.into()), None);
    }

    let (first_tx, mut first_rx) = oneshot::channel();
    let mut lookup = async move {
        let options = LookupIpOptions {
            response_strategy: ResponseMode::FastestIp,
            speed_check_mode: Some(&speed_check_mode),
            no_speed_check: false,
            force_no_cname,
            ignore_ip: cfg.ignore_ip(),
            whitelist_ip: cfg.whitelist_ip(),
            blacklist_ip: cfg.blacklist_ip(),
            prefer_ip: cfg.prefer_ip(),
            refresh: false,
            ip_alias: cfg.ip_alias(),
            lookup_options,
        };
        let query_tasks = server
            .iter()
            .map(|ns| per_nameserver_lookup_ip(ns, name.clone(), &options).boxed())
            .collect();
        select_ip_response_reporting_first(
            name,
            ResponseMode::FastestIp,
            &speed_check_mode,
            query_tasks,
            Some(first_tx),
            options.prefer_ip,
            false,
        )
        .await
    }
    .boxed();

    // The lookup pauses after reporting its first answer, so no probe starts
    // unless the rest is polled again.
    match select(&mut first_rx, &mut lookup).await {
        Either::Left((Ok(first), _)) => (first, Some(lookup)),
        // Not reached: the lookup reports its first answer before finishing.
        Either::Left((Err(_), _)) => (Err(ProtoErrorKind::NoConnections.into()), None),
        Either::Right((result, _)) => (result, None),
    }
}

struct LookupIpOptions<'a> {
    response_strategy: ResponseMode,
    speed_check_mode: Option<&'a SpeedCheckModeList>,
    no_speed_check: bool,
    /// Drop CNAME records and answer addresses under the queried name.
    force_no_cname: bool,
    ignore_ip: &'a IpSet,
    whitelist_ip: &'a IpSet,
    blacklist_ip: &'a IpSet,
    /// `prefer-ip`: when any answer has one of these addresses, only they
    /// are probed and answered.
    prefer_ip: &'a IpSet,
    /// A background refresh (prefetch, serve-expired): with prefer-ip it
    /// waits for slower upstreams up to `PREFERRED_ANSWER_WAIT`.
    refresh: bool,
    ip_alias: &'a IpMap<Arc<[IpAddr]>>,
    lookup_options: LookupOptions,
}

impl Deref for LookupIpOptions<'_> {
    type Target = LookupOptions;

    fn deref(&self) -> &Self::Target {
        &self.lookup_options
    }
}

impl From<LookupIpOptions<'_>> for LookupOptions {
    fn from(value: LookupIpOptions<'_>) -> Self {
        value.lookup_options
    }
}

impl From<&LookupIpOptions<'_>> for LookupOptions {
    fn from(value: &LookupIpOptions<'_>) -> Self {
        value.lookup_options.clone()
    }
}

async fn lookup_ip(
    server: &NameServerGroup,
    name: Name,
    options: &LookupIpOptions<'_>,
) -> Result<DnsResponse, LookupError> {
    use ResponseMode::*;

    assert!(options.record_type.is_ip_addr());

    // ignore speed check
    let mut response_strategy = if options.no_speed_check || options.speed_check_mode.is_none() {
        FastestResponse
    } else {
        options.response_strategy
    };

    let mut speed_check_mode = options
        .speed_check_mode
        .as_ref()
        .map(|m| m.as_slice())
        .unwrap_or_default();

    if speed_check_mode.iter().any(|m| m.is_none()) {
        response_strategy = FastestResponse; // ignore speed check
        speed_check_mode = &[];
    }

    if response_strategy == FastestResponse
        && let [server] = server.servers.as_slice()
    {
        return per_nameserver_lookup_ip(server, name, options).await;
    }
    let query_tasks = server
        .iter()
        .map(|ns| per_nameserver_lookup_ip(ns, name.clone(), options).boxed())
        .collect::<Vec<_>>();
    if query_tasks.is_empty() {
        return Err(ProtoErrorKind::NoConnections.into());
    }
    // A signed answer keeps its addresses: prefer-ip does not apply.
    let prefer_ip = if options.is_dnssec {
        &*NO_PREFERRED_IPS
    } else {
        options.prefer_ip
    };

    select_ip_response_reporting_first(
        name,
        response_strategy,
        speed_check_mode,
        query_tasks,
        None,
        prefer_ip,
        options.refresh,
    )
    .await
}

/// How long a selection that no client waits on (the deferred speed check of
/// `fastest-response`, a background refresh) gives slower upstreams after the
/// first answer when prefer-ip is set: about a UDP upstream's own timeout, so
/// a late preferred answer still counts and a stalled upstream (a DoH stream
/// without a response timeout) cannot hold the selection forever.
const PREFERRED_ANSWER_WAIT: Duration = Duration::from_secs(5);

static NO_PREFERRED_IPS: std::sync::LazyLock<IpSet> = std::sync::LazyLock::new(IpSet::default);

// Once an upstream has answered, a slow peer must not hold the response until its
// full network timeout. Keep a short window for competing answers, including a
// positive answer following NODATA. Probe timeouts remain independent.
fn limit_remaining_queries<'a>(
    tasks: &mut Vec<BoxFuture<'a, Result<DnsResponse, LookupError>>>,
    received_response: &mut bool,
    response: &Result<DnsResponse, LookupError>,
) {
    limit_remaining_queries_to(
        tasks,
        received_response,
        response,
        Duration::from_millis(200),
    );
}

fn limit_remaining_queries_to<'a>(
    tasks: &mut Vec<BoxFuture<'a, Result<DnsResponse, LookupError>>>,
    received_response: &mut bool,
    response: &Result<DnsResponse, LookupError>,
    window: Duration,
) {
    if *received_response || !is_valid_response(response) {
        return;
    }
    *received_response = true;
    let deadline = tokio::time::Instant::now() + window;
    *tasks = std::mem::take(tasks)
        .into_iter()
        .map(|task| {
            async move {
                tokio::time::timeout_at(deadline, task)
                    .await
                    .unwrap_or_else(|_| Err(ProtoErrorKind::Timeout.into()))
            }
            .boxed()
        })
        .collect();
}

/// An answer or a NODATA/NXDOMAIN reply, rather than an upstream failure.
fn is_valid_response(response: &Result<DnsResponse, LookupError>) -> bool {
    match response {
        Ok(response) => matches!(
            response.response_code(),
            ResponseCode::NoError | ResponseCode::NXDomain
        ),
        Err(error) => error.is_negative_response(),
    }
}

async fn select_ip_response(
    name: Name,
    response_strategy: ResponseMode,
    speed_check_mode: &[SpeedCheckMode],
    query_tasks: Vec<BoxFuture<'_, Result<DnsResponse, LookupError>>>,
) -> Result<DnsResponse, LookupError> {
    select_ip_response_reporting_first(
        name,
        response_strategy,
        speed_check_mode,
        query_tasks,
        None,
        &IpSet::default(),
        false,
    )
    .await
}

/// With `FastestIp`, `first_response` receives the answer `fastest-response`
/// would return, the first valid answer or the last one when none is valid,
/// while the selection goes on and waits for every upstream.
///
/// With a non-empty `prefer_ip`, the speed check picks among the preferred
/// addresses whenever any upstream gave one, and falls back to the others only
/// when none did. The first answer is not held for a preferred one: it goes out
/// as before, and the selection that follows decides what the cache keeps.
/// `first-ping` runs as `fastest-ip`, since the first address to answer a probe
/// may not be a preferred one.
async fn select_ip_response_reporting_first(
    name: Name,
    response_strategy: ResponseMode,
    speed_check_mode: &[SpeedCheckMode],
    mut query_tasks: Vec<BoxFuture<'_, Result<DnsResponse, LookupError>>>,
    mut first_response: Option<oneshot::Sender<Result<DnsResponse, LookupError>>>,
    prefer_ip: &IpSet,
    refresh: bool,
) -> Result<DnsResponse, LookupError> {
    use ResponseMode::*;
    use futures_util::future::select_all;

    let prefers = !prefer_ip.is_empty();
    let response_strategy = if prefers && response_strategy == FirstPing {
        FastestIp
    } else {
        response_strategy
    };

    let reports_first = first_response.is_some();
    debug_assert!(!reports_first || response_strategy == FastestIp);
    let mut received_response = false;
    let mut ok_tasks = vec![];
    let mut err_tasks = vec![];
    let mut probe_result = None;
    let mut probes = ProbeSampler::default();

    let selected_ip = match response_strategy {
        FirstPing => {
            let mut ping_tasks = vec![];
            let mut fastest_ip = None;
            loop {
                let (ping_res, query_res) = match (query_tasks.len(), ping_tasks.len()) {
                    (0, 0) => break,
                    (0, _) => {
                        let (fastest_ip, _, rest) = select_all(ping_tasks).await;
                        ping_tasks = rest;
                        (fastest_ip, None)
                    }
                    (_, 0) => {
                        let (res, _idx, rest) = select_all(query_tasks).await;
                        query_tasks = rest;
                        (None, Some(res))
                    }
                    _ => {
                        let a = select_all(ping_tasks);
                        let b = select_all(query_tasks);
                        let c = select(a, b).await;
                        match c {
                            Either::Left(((fastest_ip, _, rest), other)) => {
                                ping_tasks = rest;
                                query_tasks = other.into_inner();
                                (fastest_ip, None)
                            }
                            Either::Right(((res, _, rest), other)) => {
                                query_tasks = rest;
                                ping_tasks = other.into_inner();
                                (None, Some(res))
                            }
                        }
                    }
                };

                if let Some(ip) = ping_res {
                    fastest_ip = Some(ip);
                    break;
                }

                if let Some(res) = &query_res {
                    limit_remaining_queries(&mut query_tasks, &mut received_response, res);
                }
                match query_res {
                    Some(v) => match v {
                        Ok(lookup) => {
                            let mut ip_addrs = lookup.ip_addrs();
                            ok_tasks.push(lookup);
                            ip_addrs.retain(|ip| probes.admit(ip, false));
                            if !ip_addrs.is_empty() {
                                ping_tasks.push(
                                    multi_mode_ping_fastest(
                                        name.clone(),
                                        ip_addrs,
                                        speed_check_mode.to_vec(),
                                    )
                                    .boxed(),
                                );
                            }
                        }
                        Err(err) => {
                            err_tasks.push(err);
                        }
                    },
                    None => continue,
                }
            }

            match fastest_ip {
                Some(out) => {
                    probe_result = Some(out.elapsed());
                    Some(out.dest().ip_addr())
                }
                None => {
                    let ip_addr_stats = ok_tasks.iter().flat_map(|r| r.ip_addrs()).fold(
                        HashMap::<IpAddr, usize>::new(),
                        |mut map, ip| {
                            map.entry(ip).and_modify(|n| *n += 1).or_insert(1);
                            map
                        },
                    );
                    ip_addr_stats
                        .into_iter()
                        .max_by_key(|(_, n)| *n)
                        .map(|(ip, _)| ip)
                }
            }
        }
        FastestIp => {
            let mut ping_tasks = vec![];

            let mut ip_addr_stats = HashMap::new();

            let mut fastest_ip: Option<PingOutput> = None;
            let mut fastest_preferred: Option<PingOutput> = None;

            loop {
                #[allow(clippy::type_complexity)]
                let (ping_res, query_res): (
                    Option<Result<PingOutput, PingError>>,
                    Option<Result<DnsResponse, DnsError>>,
                ) = match (query_tasks.len(), ping_tasks.len()) {
                    (0, 0) => break,
                    (0, _) => {
                        let (res, _idx, rest) = select_all(ping_tasks).await;
                        ping_tasks = rest;
                        (Some(res), None)
                    }
                    (_, 0) => {
                        let (res, _idx, rest) = select_all(query_tasks).await;
                        query_tasks = rest;
                        (None, Some(res))
                    }
                    _ => {
                        let a = select_all(ping_tasks);
                        let b = select_all(query_tasks);
                        let c = select(a, b).await;
                        match c {
                            Either::Left(((res, _, rest), other)) => {
                                ping_tasks = rest;
                                query_tasks = other.into_inner();
                                (Some(res), None)
                            }
                            Either::Right(((res, _, rest), other)) => {
                                query_tasks = rest;
                                ping_tasks = other.into_inner();
                                (None, Some(res))
                            }
                        }
                    }
                };
                if let Some(Ok(out)) = ping_res {
                    let slot = if prefers && prefer_ip.contains(&out.dest().ip_addr()) {
                        &mut fastest_preferred
                    } else {
                        &mut fastest_ip
                    };
                    if slot.as_ref().is_none_or(|t| out.elapsed() < t.elapsed()) {
                        *slot = Some(out);
                    }
                }

                if let Some(res) = query_res {
                    if prefers && (reports_first || refresh) {
                        // No client waits on this selection: give a late
                        // preferred answer time, but not forever.
                        limit_remaining_queries_to(
                            &mut query_tasks,
                            &mut received_response,
                            &res,
                            PREFERRED_ANSWER_WAIT,
                        );
                    } else if reports_first {
                        // The caller gets the first valid answer at once, so
                        // a slower upstream only delays the speed check.
                        received_response |= is_valid_response(&res);
                    } else {
                        limit_remaining_queries(&mut query_tasks, &mut received_response, &res);
                    }
                    if let Some(first) =
                        first_response.take_if(|_| received_response || query_tasks.is_empty())
                    {
                        let _ = first.send(res.clone());
                        // Let the caller take the answer before any probe
                        // starts: it may drop the rest of the selection.
                        tokio::task::yield_now().await;
                    }
                    match res {
                        Ok(lookup) => {
                            let ip_addrs = lookup.ip_addrs();

                            for ip_addr in &ip_addrs {
                                *ip_addr_stats.entry(*ip_addr).or_insert_with(|| {
                                    let preferred = prefers && prefer_ip.contains(ip_addr);
                                    if probes.admit(ip_addr, preferred) {
                                        ping_tasks.push(
                                            multi_mode_ping(
                                                name.clone(),
                                                *ip_addr,
                                                speed_check_mode.to_vec(),
                                            )
                                            .boxed(),
                                        );
                                    }
                                    0u8
                                }) += 1;
                            }
                            ok_tasks.push(lookup);
                        }
                        Err(err) => {
                            err_tasks.push(err);
                        }
                    }
                }
            }

            if prefers && ip_addr_stats.keys().any(|ip| prefer_ip.contains(ip)) {
                // A preferred address that failed its probe still beats one
                // that is not preferred.
                ip_addr_stats.retain(|ip, _| prefer_ip.contains(ip));
                fastest_ip = fastest_preferred;
            }

            match fastest_ip {
                Some(fastest_ip) => {
                    probe_result = Some(fastest_ip.elapsed());
                    Some(fastest_ip.dest().ip_addr())
                }
                None => ip_addr_stats
                    .into_iter()
                    .max_by_key(|(_, n)| *n)
                    .map(|(ip, _)| ip),
            }
        }
        FastestResponse => loop {
            let (res, _idx, rest) = select_all(query_tasks).await;
            if is_valid_response(&res) || rest.is_empty() {
                return res;
            }
            query_tasks = rest;
        },
    };

    if let Some(selected_ip) = selected_ip {
        for mut res in ok_tasks {
            let record = res
                .take_answers()
                .into_iter()
                .find(|r| matches!(r.data().ip_addr(), Some(ip) if ip == selected_ip));
            if let Some(mut record) = record {
                // Selection removes the CNAME chain, so the IP must answer the
                // original name on cold lookups as it already does from cache.
                record.set_name(name.clone());
                res.add_answer(record);
                // A fallback the sampler skipped was never probed: say so,
                // so dual-stack selection and the no-speed sets do not take
                // it for one that failed.
                let probe = match probe_result {
                    Some(elapsed) => ProbeResult::Measured(elapsed),
                    None if probes.probed.contains(&selected_ip) => ProbeResult::Failed,
                    None => ProbeResult::Unchecked,
                };
                return Ok(res.with_probe_result(probe));
            }
        }
        unreachable!()
    }

    match ok_tasks.into_iter().next() {
        Some(lookup) => Ok(lookup),
        None => match err_tasks.into_iter().next() {
            Some(err) => Err(err),
            None => unreachable!(),
        },
    }
}

/// Addresses in one /24 (IPv4) or /64 (IPv6) are one site: their delays
/// differ by little. Probing dozens of them at once, as the answers of
/// several ECS upstreams (prefer-ip) give, trips the ICMP rate limits of CDN
/// networks: most pings go unanswered and each falls back to a TCP
/// connection. A selection probes this many addresses per prefix.
const PROBES_PER_PREFIX: u8 = 2;

/// Picks the addresses a selection probes; see `PROBES_PER_PREFIX`.
#[derive(Default)]
struct ProbeSampler {
    probed: std::collections::HashSet<IpAddr>,
    /// Probes per prefix, preferred (prefer-ip) addresses apart, so others
    /// in the same prefix cannot use up their share.
    per_prefix: HashMap<(u128, bool), u8>,
}

impl ProbeSampler {
    fn admit(&mut self, ip: &IpAddr, preferred: bool) -> bool {
        if self.probed.contains(ip) {
            return false;
        }
        let prefix = match ip {
            IpAddr::V4(v4) => (u32::from(*v4) & 0xffff_ff00) as u128,
            // Odd, unlike every IPv4 key, whose low 8 bits are clear.
            IpAddr::V6(v6) => (u128::from(*v6) & !((1u128 << 64) - 1)) | 1,
        };
        let count = self.per_prefix.entry((prefix, preferred)).or_default();
        if *count >= PROBES_PER_PREFIX {
            return false;
        }
        *count += 1;
        self.probed.insert(*ip);
        true
    }
}

async fn multi_mode_ping_fastest(
    name: Name,
    ip_addrs: Vec<IpAddr>,
    modes: Vec<SpeedCheckMode>,
) -> Option<PingOutput> {
    use crate::infra::ping::{PingOptions, ping_fastest};
    let duration = Duration::from_millis(200);
    let ping_ops = PingOptions::default().with_timeout_secs(2);

    let mut fastest_ip = None;

    for mode in &modes {
        debug!("Speed test {} {:?} ping {:?}", name, mode, ip_addrs);
        let dests = mode.to_ping_addrs(&ip_addrs);

        let ping_task = ping_fastest(dests, ping_ops).boxed();
        let timeout_task = sleep(duration).boxed();
        match futures_util::future::select(ping_task, timeout_task).await {
            futures::future::Either::Left((ping_res, _)) => {
                match ping_res {
                    Ok(ping_out) => {
                        // ping success
                        let ip = ping_out.dest().ip_addr();
                        debug!(
                            "The fastest ip of {} is {}, delay: {:?}",
                            name,
                            ip,
                            ping_out.elapsed()
                        );
                        fastest_ip = Some(ping_out);
                        break;
                    }
                    Err(_) => continue,
                }
            }
            futures::future::Either::Right((_, _)) => {
                // timeout
                continue;
            }
        }
    }

    fastest_ip
}

async fn multi_mode_ping(
    name: Name,
    ip_addr: IpAddr,
    modes: Vec<SpeedCheckMode>,
) -> Result<PingOutput, PingError> {
    use crate::infra::ping::{PingOptions, ping};
    let duration = Duration::from_millis(200);
    let ping_ops = PingOptions::default().with_timeout_secs(2);

    for mode in &modes {
        let dest = match mode.to_ping_addr(ip_addr) {
            Some(addr) => addr,
            None => return Err(PingError::NoAddress),
        };

        let ping_task = ping(dest, ping_ops).boxed();
        let timeout_task = sleep(duration).boxed();
        match futures_util::future::select(ping_task, timeout_task).await {
            futures::future::Either::Left((ping_res, _)) => match ping_res {
                Ok(ping_out) => {
                    debug!(
                        "Speed test {} {:?} ping {:?} elapsed {:?}",
                        name,
                        mode,
                        ip_addr,
                        ping_out.elapsed()
                    );
                    return Ok(ping_out);
                }
                Err(_) => continue,
            },
            futures::future::Either::Right((_, _)) => {
                // timeout
                continue;
            }
        }
    }

    Err(PingError::Timeout)
}

/// Applies prefer-ip to one upstream's answer. Dropping addresses from a
/// signed answer would break the RRSIG over the address RRset.
#[inline]
fn with_preferred_ips(
    mut res: Result<DnsResponse, LookupError>,
    options: &LookupIpOptions<'_>,
) -> Result<DnsResponse, LookupError> {
    if !options.prefer_ip.is_empty()
        && !options.is_dnssec
        && let Ok(answer) = &mut res
    {
        keep_preferred_ips(answer, options.prefer_ip);
    }
    res
}

/// Drops the addresses not in `prefer_ip` from an answer that has one in it.
/// An answer with nothing to drop is left as it is, not rewritten.
fn keep_preferred_ips(answer: &mut DnsResponse, prefer_ip: &IpSet) {
    if prefer_ip.is_empty() {
        return;
    }
    let (mut preferred, mut other) = (false, false);
    for ip in answer
        .answers()
        .iter()
        .filter_map(|record| record.data().ip_addr())
    {
        if prefer_ip.contains(&ip) {
            preferred = true;
        } else {
            other = true;
        }
    }
    if !(preferred && other) {
        return;
    }
    answer.answers_mut().retain(|record| {
        record
            .data()
            .ip_addr()
            .is_none_or(|ip| prefer_ip.contains(&ip))
    });
}

async fn per_nameserver_lookup_ip(
    server: &NameServer,
    name: Name,
    options: &LookupIpOptions<'_>,
) -> Result<DnsResponse, LookupError> {
    assert!(options.lookup_options.record_type.is_ip_addr());

    let res = server.lookup(name.clone(), options).await;

    let ns_opts = server.options();
    let whitelist_on = ns_opts.whitelist_ip;
    let blacklist_on = ns_opts.blacklist_ip;

    let LookupIpOptions {
        whitelist_ip,
        blacklist_ip,
        ip_alias,
        ignore_ip,
        ..
    } = options;

    // The filtering below also drops CNAME records and names the addresses
    // after the query, which is what force-no-CNAME asks for.
    if !whitelist_on
        && !blacklist_on
        && ignore_ip.is_empty()
        && ip_alias.is_empty()
        && !options.force_no_cname
    {
        return with_preferred_ips(res, options);
    }

    // Set when an address is dropped by the blacklist: the answer is then
    // untrusted, not just short of usable addresses.
    let blacklisted = std::cell::Cell::new(false);
    let ip_filter = |ip: &IpAddr| {
        // whitelist
        if whitelist_on && whitelist_ip.contains(ip) {
            return true;
        }

        if blacklist_on && blacklist_ip.contains(ip) {
            blacklisted.set(true);
            return false;
        }

        !ignore_ip.contains(ip)
    };

    match res {
        Ok(mut lookup) => {
            let query = lookup.query().clone();

            let answers = lookup.take_answers();
            let had_ip = answers
                .iter()
                .any(|record| record.data().ip_addr().is_some());
            let ip_ttl = answers
                .iter()
                .filter(|record| record.data().ip_addr().is_some())
                .map(|record| record.ttl())
                .min();
            let answers = {
                let mut new_ans = Vec::new();
                let mut alias_set = Vec::new(); // dedup
                for mut record in answers {
                    let Some(ip) = record.data().ip_addr().filter(ip_filter) else {
                        continue;
                    };
                    // IP filtering also removes any CNAME records.
                    record.set_name(query.name().clone());
                    match ip_alias.get(&ip) {
                        None => new_ans.push(record),
                        Some(ip) if !alias_set.contains(&ip.as_ptr()) => {
                            alias_set.push(ip.as_ptr());
                            new_ans.extend(ip.iter().filter_map(|&ip| {
                                let mut record = record.clone();
                                record.set_data(ip.into());
                                match (options.record_type, ip) {
                                    (RecordType::A, IpAddr::V4(_))
                                    | (RecordType::AAAA, IpAddr::V6(_)) => Some(record),
                                    _ => {
                                        lookup.add_additional(record);
                                        None
                                    }
                                }
                            }));
                        }
                        Some(_) => continue,
                    }
                }
                new_ans
            };

            if answers.is_empty() {
                // Every address was dropped by `ignore-ip` alone: the name has no
                // address the user wants, which every upstream will confirm. Answer
                // NODATA with an SOA so the reply is valid at once (no wait for the
                // slowest upstream, then SERVFAIL) and the cache keeps it.
                if had_ip && !blacklisted.get() {
                    let soa = Record::from_rdata(
                        query.name().clone(),
                        ip_ttl.unwrap_or(0),
                        <crate::libdns::proto::rr::rdata::SOA as crate::dns::DefaultSOA>::default_soa(),
                    );
                    let mut no_records: crate::libdns::proto::NoRecords =
                        AuthorityData::new(Box::new(query), Some(Box::new(soa)), true, false, None)
                            .into();
                    no_records.response_code = ResponseCode::NoError;
                    return Err(ProtoErrorKind::NoRecordsFound(no_records).into());
                }
                // An answer with no address of the queried type (only CNAMEs) is
                // NODATA, not NXDOMAIN: the name exists, maybe for the other family.
                // When the blacklist dropped an address, this upstream's answer is
                // untrusted; report a failure so other upstreams can still answer.
                let no_records = AuthorityData::new(Box::new(query), None, true, false, None);
                let mut no_records: crate::libdns::proto::NoRecords = no_records.into();
                if had_ip {
                    no_records.response_code = ResponseCode::ServFail;
                }
                return Err(ProtoErrorKind::NoRecordsFound(no_records).into());
            }

            *lookup.answers_mut() = answers;
            lookup.set_valid_until_max();

            with_preferred_ips(Ok(lookup), options)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    static NO_PREFER: std::sync::LazyLock<IpSet> = std::sync::LazyLock::new(IpSet::default);

    use crate::libdns::proto::op::Query;
    use crate::libdns::proto::rr::rdata::opt::ClientSubnet;

    use super::*;
    use crate::{dns_conf::RuntimeConfig, third_ext::FutureJoinAllExt};

    fn speed_test_response(ips: &[&str], record_type: RecordType) -> DnsResponse {
        let name: Name = "speed-test.example.".parse().unwrap();
        let records: Vec<_> = ips
            .iter()
            .map(|ip| {
                Record::from_rdata(name.clone(), 60, RData::from(ip.parse::<IpAddr>().unwrap()))
            })
            .collect();
        DnsResponse::new_with_max_ttl(Query::query(name, record_type), records)
    }

    #[tokio::test]
    async fn test_speed_response_cname_answers_use_query_name() {
        let name: Name = "alias.example.".parse().unwrap();
        let canonical: Name = "cdn.example.".parse().unwrap();
        for (record_type, ips) in [
            (RecordType::A, ["192.0.2.1", "192.0.2.2"]),
            (RecordType::AAAA, ["2001:db8::1", "2001:db8::2"]),
        ] {
            let ips = ips.map(|ip| ip.parse::<IpAddr>().unwrap());
            for mode in [ResponseMode::FirstPing, ResponseMode::FastestIp] {
                let response = DnsResponse::new_with_max_ttl(
                    Query::query(name.clone(), record_type),
                    vec![
                        Record::from_rdata(
                            name.clone(),
                            60,
                            RData::CNAME(crate::libdns::proto::rr::rdata::CNAME(canonical.clone())),
                        ),
                        Record::from_rdata(canonical.clone(), 60, RData::from(ips[0])),
                        Record::from_rdata(canonical.clone(), 60, RData::from(ips[1])),
                    ],
                );
                let response = select_ip_response(
                    name.clone(),
                    mode,
                    &[],
                    vec![async { Ok(response) }.boxed()],
                )
                .await
                .unwrap();

                assert_eq!(response.query().name(), &name);
                assert_eq!(response.answers().len(), 1);
                assert_eq!(response.answers()[0].name(), &name);
                assert_eq!(response.answers()[0].record_type(), record_type);
                assert!(ips.contains(&response.ip_addrs()[0]));
            }
        }
    }

    /// Runs `per_nameserver_lookup_ip` against a one-shot UDP upstream that answers
    /// `alias.example.` with a CNAME and, optionally, one address of `ip`.
    async fn filtered_lookup(
        record_type: RecordType,
        ip: Option<IpAddr>,
        blacklist: &IpSet,
    ) -> Result<DnsResponse, LookupError> {
        filtered_lookup_with(record_type, ip, blacklist, &IpSet::default()).await
    }

    async fn filtered_lookup_with(
        record_type: RecordType,
        ip: Option<IpAddr>,
        blacklist: &IpSet,
        ignore: &IpSet,
    ) -> Result<DnsResponse, LookupError> {
        filtered_lookup_opts(record_type, ip, blacklist, ignore, false).await
    }

    async fn filtered_lookup_opts(
        record_type: RecordType,
        ip: Option<IpAddr>,
        blacklist: &IpSet,
        ignore: &IpSet,
        force_no_cname: bool,
    ) -> Result<DnsResponse, LookupError> {
        use crate::config::NameServerInfo;
        use crate::dns_url::DnsUrl;
        use crate::libdns::proto::op::Message;
        use crate::libdns::proto::rr::rdata::CNAME;

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let url: DnsUrl = format!("udp://{}", socket.local_addr().unwrap())
            .parse()
            .unwrap();
        let mut config = NameServerInfo::from(url);
        config.blacklist_ip = true;
        let server = NameServer::new(config, None, None, None, None).unwrap();
        let upstream = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let request = Message::from_vec(&buffer[..len]).unwrap();
            let name = request.queries()[0].name().clone();
            let canonical: Name = "cdn.example.".parse().unwrap();
            let mut response = request.to_response();
            response.set_recursion_available(true);
            response.add_answer(Record::from_rdata(
                name,
                60,
                RData::CNAME(CNAME(canonical.clone())),
            ));
            if let Some(ip) = ip {
                response.add_answer(Record::from_rdata(canonical, 60, RData::from(ip)));
            }
            socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let empty_ips = IpSet::default();
        let empty_aliases = IpMap::default();
        let options = LookupIpOptions {
            response_strategy: ResponseMode::FastestResponse,
            speed_check_mode: None,
            no_speed_check: true,
            force_no_cname,
            ignore_ip: ignore,
            whitelist_ip: &empty_ips,
            blacklist_ip: blacklist,
            prefer_ip: &empty_ips,
            refresh: false,
            ip_alias: &empty_aliases,
            lookup_options: LookupOptions {
                record_type,
                ..Default::default()
            },
        };
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            per_nameserver_lookup_ip(&server, "alias.example.".parse().unwrap(), &options),
        )
        .await
        .unwrap();
        upstream.await.unwrap();
        result
    }

    #[tokio::test]
    async fn test_ip_filter_cname_only_answer_is_nodata() {
        for record_type in [RecordType::A, RecordType::AAAA] {
            let err = filtered_lookup(record_type, None, &IpSet::default())
                .await
                .expect_err("a CNAME-only answer has no address");

            assert!(err.is_negative_response());
            assert!(
                !err.is_nx_domain(),
                "CNAME-only {record_type} must not be NXDOMAIN"
            );
        }
    }

    #[tokio::test]
    async fn test_ip_filter_all_blacklisted_is_not_a_negative_answer() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let blacklist = IpSet::new(["192.0.2.1/32".parse().unwrap()]);
        let err = filtered_lookup(RecordType::A, Some(ip), &blacklist)
            .await
            .expect_err("the only address is blacklisted");

        assert!(!err.is_negative_response());
        assert!(!err.is_nx_domain());
    }

    /// force-no-CNAME: the upstream's CNAME chain is dropped and the address
    /// answers for the queried name.
    #[tokio::test]
    async fn test_force_no_cname_drops_the_chain() {
        let response = filtered_lookup_opts(
            RecordType::A,
            Some("192.0.2.1".parse().unwrap()),
            &IpSet::default(),
            &IpSet::default(),
            true,
        )
        .await
        .unwrap();
        let answers = response.answers();
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].record_type(), RecordType::A);
        assert_eq!(answers[0].name().to_string(), "alias.example.");
    }

    #[tokio::test]
    async fn test_ip_filter_all_ignored_is_cacheable_nodata() {
        for (record_type, ip, net) in [
            (RecordType::A, "192.0.2.1", "192.0.2.0/24"),
            (RecordType::AAAA, "240e::1", "240e::/16"),
        ] {
            let ignore = IpSet::new([net.parse().unwrap()]);
            let err = filtered_lookup_with(
                record_type,
                Some(ip.parse().unwrap()),
                &IpSet::default(),
                &ignore,
            )
            .await
            .expect_err("the only address is ignored");

            // A valid NODATA: other upstreams need not be waited for.
            assert!(err.is_negative_response());
            assert!(!err.is_nx_domain());
            let query = Query::query("alias.example.".parse().unwrap(), record_type);
            let response = err.as_no_records_response(&query).unwrap();
            assert_eq!(response.response_code(), ResponseCode::NoError);
            // The SOA carries the answer's TTL, so the cache keeps the reply.
            let soa_ttl = response
                .authorities()
                .iter()
                .find(|r| r.record_type() == RecordType::SOA)
                .map(|r| r.ttl());
            assert_eq!(soa_ttl, Some(60));
        }
    }

    #[tokio::test]
    async fn test_ip_filter_cname_answers_use_query_name() {
        use crate::config::NameServerInfo;
        use crate::dns_url::DnsUrl;
        use crate::libdns::proto::op::Message;
        use crate::libdns::proto::rr::rdata::CNAME;

        for (record_type, ip) in [
            (RecordType::A, "192.0.2.1".parse::<IpAddr>().unwrap()),
            (RecordType::AAAA, "2001:db8::1".parse().unwrap()),
        ] {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let url: DnsUrl = format!("udp://{}", socket.local_addr().unwrap())
                .parse()
                .unwrap();
            let mut config = NameServerInfo::from(url);
            config.blacklist_ip = true;
            let server = NameServer::new(config, None, None, None, None).unwrap();
            let upstream = tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[..len]).unwrap();
                let name = request.queries()[0].name().clone();
                let canonical: Name = "cdn.example.".parse().unwrap();
                let mut response = request.to_response();
                response.set_recursion_available(true);
                response.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::CNAME(CNAME(canonical.clone())),
                ));
                response.add_answer(Record::from_rdata(canonical, 60, RData::from(ip)));
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            });
            let name: Name = "alias.example.".parse().unwrap();
            let empty_ips = IpSet::default();
            let empty_aliases = IpMap::default();
            let options = LookupIpOptions {
                response_strategy: ResponseMode::FastestResponse,
                speed_check_mode: None,
                no_speed_check: true,
                force_no_cname: false,
                ignore_ip: &empty_ips,
                whitelist_ip: &empty_ips,
                blacklist_ip: &empty_ips,
                prefer_ip: &empty_ips,
                refresh: false,
                ip_alias: &empty_aliases,
                lookup_options: LookupOptions {
                    record_type,
                    ..Default::default()
                },
            };
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                per_nameserver_lookup_ip(&server, name.clone(), &options),
            )
            .await
            .unwrap()
            .unwrap();
            upstream.await.unwrap();

            assert_eq!(response.answers().len(), 1);
            assert_eq!(response.answers()[0].name(), &name);
            assert_eq!(response.answers()[0].record_type(), record_type);
            assert_eq!(response.ip_addrs(), vec![ip]);
        }
    }

    #[tokio::test]
    async fn test_query_upstream_failures_do_not_cancel_late_success() {
        for mode in [
            ResponseMode::FastestResponse,
            ResponseMode::FirstPing,
            ResponseMode::FastestIp,
        ] {
            for code in [ResponseCode::ServFail, ResponseCode::Refused] {
                let answer = speed_test_response(&["192.0.2.1"], RecordType::A);
                let query = answer.query().clone();
                let authority =
                    AuthorityData::new(Box::new(query.clone()), None, true, false, None);
                let mut no_records: crate::libdns::proto::NoRecords = authority.into();
                no_records.response_code = code;
                let error: LookupError = ProtoErrorKind::NoRecordsFound(no_records).into();
                let other_error = error.clone();
                let tasks = vec![
                    async { Err(error) }.boxed(),
                    async {
                        sleep(Duration::from_millis(20)).await;
                        Err(other_error)
                    }
                    .boxed(),
                    async {
                        sleep(Duration::from_millis(350)).await;
                        Ok(answer)
                    }
                    .boxed(),
                ];
                let response = tokio::time::timeout(
                    Duration::from_secs(2),
                    select_ip_response(query.name().clone(), mode, &[], tasks),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(response.response_code(), ResponseCode::NoError);
                assert_eq!(response.query(), &query);
                assert_eq!(
                    response.ip_addrs(),
                    vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
                );
            }
        }
    }

    #[tokio::test]
    async fn test_speed_response_nodata_does_not_wait_for_silent_upstream() {
        for mode in [ResponseMode::FirstPing, ResponseMode::FastestIp] {
            let response = speed_test_response(&[], RecordType::AAAA);
            let name = response.query().name().clone();
            let tasks = vec![
                async { Ok(response) }.boxed(),
                futures::future::pending().boxed(),
            ];
            let response = tokio::time::timeout(
                Duration::from_secs(1),
                select_ip_response(name, mode, &[SpeedCheckMode::Ping], tasks),
            )
            .await
            .expect("NODATA must not wait for a silent upstream")
            .unwrap();
            assert_eq!(response.response_code(), ResponseCode::NoError);
            assert!(response.records().is_empty());
            assert_eq!(response.query().query_type(), RecordType::AAAA);
        }
    }

    #[tokio::test]
    async fn test_speed_response_negative_error_is_preserved() {
        for mode in [ResponseMode::FirstPing, ResponseMode::FastestIp] {
            let query = Query::query("missing.example.".parse().unwrap(), RecordType::AAAA);
            let name = query.name().clone();
            let authority = AuthorityData::new(Box::new(query), None, true, true, None);
            let tasks = vec![
                async { Err(ProtoErrorKind::NoRecordsFound(authority.into()).into()) }.boxed(),
                futures::future::pending().boxed(),
            ];
            let error = tokio::time::timeout(
                Duration::from_secs(1),
                select_ip_response(name, mode, &[SpeedCheckMode::Ping], tasks),
            )
            .await
            .expect("a negative DNS answer must bound the remaining wait")
            .unwrap_err();
            assert!(error.is_nx_domain());
        }
    }

    #[tokio::test]
    async fn test_speed_response_accepts_positive_after_nodata() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let modes = [SpeedCheckMode::Tcp(listener.local_addr().unwrap().port())];
        for mode in [ResponseMode::FirstPing, ResponseMode::FastestIp] {
            let empty = speed_test_response(&[], RecordType::A);
            let name = empty.query().name().clone();
            let tasks = vec![
                async { Ok(empty) }.boxed(),
                async {
                    sleep(Duration::from_millis(30)).await;
                    Ok(speed_test_response(&["127.0.0.1"], RecordType::A))
                }
                .boxed(),
                futures::future::pending().boxed(),
            ];
            let response = tokio::time::timeout(
                Duration::from_secs(1),
                select_ip_response(name, mode, &modes, tasks),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                response.ip_addrs(),
                vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
            );
        }
    }

    #[tokio::test]
    async fn test_speed_response_failed_probes_keep_answer_without_waiting_for_upstream() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let modes = [SpeedCheckMode::Tcp(listener.local_addr().unwrap().port())];
        for mode in [ResponseMode::FirstPing, ResponseMode::FastestIp] {
            let answer = speed_test_response(&["127.0.0.2", "127.0.0.3"], RecordType::A);
            let name = answer.query().name().clone();
            let tasks = vec![
                async { Ok(answer) }.boxed(),
                futures::future::pending().boxed(),
            ];
            let response = tokio::time::timeout(
                Duration::from_secs(1),
                select_ip_response(name, mode, &modes, tasks),
            )
            .await
            .expect("failed probes must not expose the full upstream timeout")
            .unwrap();
            let ips = response.ip_addrs();
            assert_eq!(ips.len(), 1);
            assert!(
                [
                    "127.0.0.2".parse::<IpAddr>().unwrap(),
                    "127.0.0.3".parse().unwrap()
                ]
                .contains(&ips[0])
            );
        }
    }

    #[tokio::test]
    async fn test_speed_response_first_ping_continues_after_failed_probe_group() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let modes = [SpeedCheckMode::Tcp(listener.local_addr().unwrap().port())];
        // Other /24s than the answer that follows, which a selection would
        // otherwise not probe after two in its prefix (`PROBES_PER_PREFIX`).
        let answer = speed_test_response(&["127.0.1.2", "127.0.2.3"], RecordType::A);
        let name = answer.query().name().clone();
        let tasks = vec![
            async { Ok(answer) }.boxed(),
            async {
                sleep(Duration::from_millis(30)).await;
                Ok(speed_test_response(&["127.0.0.1"], RecordType::A))
            }
            .boxed(),
        ];
        let response = select_ip_response(name, ResponseMode::FirstPing, &modes, tasks)
            .await
            .unwrap();
        assert_eq!(
            response.ip_addrs(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn test_probe_sampler_takes_two_per_prefix() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut probes = ProbeSampler::default();
        assert!(probes.admit(&ip("192.0.2.1"), false));
        assert!(!probes.admit(&ip("192.0.2.1"), false));
        assert!(probes.admit(&ip("192.0.2.2"), false));
        assert!(!probes.admit(&ip("192.0.2.3"), false));
        // A preferred address has its own share of the prefix.
        assert!(probes.admit(&ip("192.0.2.4"), true));
        assert!(probes.admit(&ip("198.51.100.1"), false));
        assert!(probes.admit(&ip("2001:db8::1"), false));
        assert!(probes.admit(&ip("2001:db8::2:1"), false));
        assert!(!probes.admit(&ip("2001:db8::ffff:1"), false));
        assert!(probes.admit(&ip("2001:db8:0:1::1"), false));
        // IPv6 keys never meet IPv4 ones: ::1 and 0.0.0.1 both admitted.
        assert!(probes.admit(&ip("0.0.0.1"), false));
        assert!(probes.admit(&ip("::1"), false));
    }

    #[tokio::test]
    async fn test_sampled_out_fallback_is_unchecked_not_failed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while let Ok((_stream, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        let modes = [SpeedCheckMode::Tcp(port)];
        // The listener takes only 127.0.0.1, which comes after two other
        // addresses of its /24: it is not probed, and its connection never
        // comes. Every upstream gives it, so it wins the fallback.
        let first = speed_test_response(&["127.0.0.2", "127.0.0.3", "127.0.0.1"], RecordType::A);
        let name = first.query().name().clone();
        for mode in [ResponseMode::FastestIp, ResponseMode::FirstPing] {
            let tasks = vec![
                {
                    let first = first.clone();
                    async move { Ok(first) }.boxed()
                },
                async { Ok(speed_test_response(&["127.0.0.1"], RecordType::A)) }.boxed(),
            ];
            let response = select_ip_response(name.clone(), mode, &modes, tasks)
                .await
                .unwrap();
            assert_eq!(
                response.ip_addrs(),
                vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
            );
            assert_eq!(response.probe_result(), ProbeResult::Unchecked, "{mode:?}");
        }
        sleep(Duration::from_millis(20)).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn test_speed_check_is_deferred_only_for_cached_fastest_response() {
        use crate::config::ServerOpts;

        let name: Name = "speed.example.".parse().unwrap();
        let req: DnsRequest = Query::query(name.clone(), RecordType::A).into();
        let deferred = |directives: &[&str], server_opts: ServerOpts, is_dualstack: bool| {
            let cfg = directives
                .iter()
                .fold(RuntimeConfig::builder(), |builder, directive| {
                    builder.with(directive)
                })
                .build()
                .unwrap();
            let mut ctx = DnsContext::new(&name, Arc::new(cfg), server_opts);
            ctx.is_dualstack = is_dualstack;
            deferred_speed_check_mode(&ctx, &req).cloned()
        };
        let fastest_response = [
            "response-mode fastest-response",
            "speed-check-mode ping,tcp:443",
        ];

        assert_eq!(
            deferred(&fastest_response, Default::default(), false)
                .unwrap()
                .as_slice(),
            &[SpeedCheckMode::Ping, SpeedCheckMode::Tcp(443)]
        );
        for directives in [
            &["response-mode fastest-ip", "speed-check-mode ping"][..],
            &["response-mode first-ping", "speed-check-mode ping"],
            &["response-mode fastest-response", "speed-check-mode none"],
            &[
                "response-mode fastest-response",
                "speed-check-mode ping",
                "cache-size 0",
            ],
            &[
                "response-mode fastest-response",
                "speed-check-mode ping",
                "domain-rules /speed.example/ -no-cache",
            ],
        ] {
            assert!(
                deferred(directives, Default::default(), false).is_none(),
                "{directives:?}"
            );
        }
        for server_opts in [
            ServerOpts {
                is_background: true,
                ..Default::default()
            },
            ServerOpts {
                no_speed_check: Some(true),
                ..Default::default()
            },
            ServerOpts {
                no_cache: Some(true),
                ..Default::default()
            },
        ] {
            assert!(deferred(&fastest_response, server_opts, false).is_none());
        }
        assert!(
            deferred(&fastest_response, Default::default(), true).is_none(),
            "dual-stack selection does not cache the other family"
        );
    }

    fn prefer(net: &str) -> IpSet {
        IpSet::new([net.parse().unwrap()])
    }

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    fn speed_test_name() -> Name {
        "speed-test.example.".parse().unwrap()
    }

    #[test]
    fn test_prefer_ip_trims_a_mixed_answer() {
        let cu = prefer("198.51.100.0/24");
        let mut answer = speed_test_response(&["192.0.2.1", "198.51.100.1"], RecordType::A);
        keep_preferred_ips(&mut answer, &cu);
        assert_eq!(answer.ip_addrs(), ips(&["198.51.100.1"]));

        let mut answer = speed_test_response(&["192.0.2.1", "192.0.2.2"], RecordType::A);
        keep_preferred_ips(&mut answer, &cu);
        assert_eq!(answer.ip_addrs(), ips(&["192.0.2.1", "192.0.2.2"]));
    }

    #[tokio::test]
    async fn test_prefer_ip_fastest_response_does_not_wait_for_a_preferred_answer() {
        let tasks = vec![
            async { Ok(speed_test_response(&["192.0.2.1"], RecordType::A)) }.boxed(),
            async {
                sleep(Duration::from_secs(5)).await;
                Ok(speed_test_response(&["198.51.100.1"], RecordType::A))
            }
            .boxed(),
        ];
        let started = tokio::time::Instant::now();
        let res = select_ip_response_reporting_first(
            speed_test_name(),
            ResponseMode::FastestResponse,
            &[],
            tasks,
            None,
            &prefer("198.51.100.0/24"),
            false,
        )
        .await;
        assert_eq!(res.unwrap().ip_addrs(), ips(&["192.0.2.1"]));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn test_prefer_ip_first_answer_goes_out_and_the_selection_prefers() {
        let tasks = vec![
            async { Ok(speed_test_response(&["192.0.2.1"], RecordType::A)) }.boxed(),
            async {
                sleep(Duration::from_millis(500)).await;
                Ok(speed_test_response(&["198.51.100.1"], RecordType::A))
            }
            .boxed(),
        ];
        let cu = prefer("198.51.100.0/24");
        let started = tokio::time::Instant::now();
        let (first_tx, first_rx) = oneshot::channel();
        let (reported, selected) = tokio::join!(
            async {
                let reported = first_rx.await.unwrap();
                (reported, started.elapsed())
            },
            select_ip_response_reporting_first(
                speed_test_name(),
                ResponseMode::FastestIp,
                &[],
                tasks,
                Some(first_tx),
                &cu,
                false,
            )
        );
        let (reported, reported_after) = reported;
        assert_eq!(reported.unwrap().ip_addrs(), ips(&["192.0.2.1"]));
        assert!(reported_after < Duration::from_millis(200));
        assert_eq!(
            selected.unwrap().ip_addrs(),
            ips(&["198.51.100.1"]),
            "the selection waits for every upstream and keeps the preferred address"
        );
    }

    #[tokio::test]
    async fn test_prefer_ip_speed_check_picks_a_preferred_address() {
        // 127.0.0.1 answers the probe; 127.0.0.2 does not (nothing listens
        // there), yet it is the preferred one.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let modes = [SpeedCheckMode::Tcp(listener.local_addr().unwrap().port())];
        for mode in [ResponseMode::FastestIp, ResponseMode::FirstPing] {
            let tasks = vec![
                async { Ok(speed_test_response(&["127.0.0.1"], RecordType::A)) }.boxed(),
                async { Ok(speed_test_response(&["127.0.0.2"], RecordType::A)) }.boxed(),
            ];
            let res = select_ip_response_reporting_first(
                speed_test_name(),
                mode,
                &modes,
                tasks,
                None,
                &prefer("127.0.0.2/32"),
                false,
            )
            .await;
            assert_eq!(res.unwrap().ip_addrs(), ips(&["127.0.0.2"]), "{mode:?}");
        }
    }

    #[tokio::test]
    async fn test_prefer_ip_speed_check_without_one_is_unchanged() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let modes = [SpeedCheckMode::Tcp(listener.local_addr().unwrap().port())];
        let tasks = vec![
            async { Ok(speed_test_response(&["127.0.0.2"], RecordType::A)) }.boxed(),
            async { Ok(speed_test_response(&["127.0.0.1"], RecordType::A)) }.boxed(),
        ];
        let res = select_ip_response_reporting_first(
            speed_test_name(),
            ResponseMode::FastestIp,
            &modes,
            tasks,
            None,
            &prefer("198.51.100.0/24"),
            false,
        )
        .await;
        assert_eq!(res.unwrap().ip_addrs(), ips(&["127.0.0.1"]));
    }

    #[tokio::test]
    async fn test_fastest_ip_reports_the_first_answer_while_probing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let modes = [SpeedCheckMode::Tcp(listener.local_addr().unwrap().port())];
        let first = speed_test_response(&["127.0.0.2"], RecordType::A);
        let name = first.query().name().clone();
        let (release, released) = oneshot::channel::<()>();
        let tasks = vec![
            async { Ok(first) }.boxed(),
            async {
                let _ = released.await;
                Ok(speed_test_response(&["127.0.0.1"], RecordType::A))
            }
            .boxed(),
        ];
        let (first_tx, first_rx) = oneshot::channel();
        let (reported, fastest) = tokio::join!(
            async {
                let reported = tokio::time::timeout(Duration::from_secs(1), first_rx)
                    .await
                    .expect("the first answer must not wait for the other upstreams")
                    .unwrap();
                // Later than the window a waiting client allows other upstreams.
                sleep(Duration::from_millis(300)).await;
                release.send(()).unwrap();
                reported
            },
            select_ip_response_reporting_first(
                name,
                ResponseMode::FastestIp,
                &modes,
                tasks,
                Some(first_tx),
                &NO_PREFER,
                false,
            )
        );
        assert_eq!(
            reported.unwrap().ip_addrs(),
            vec!["127.0.0.2".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            fastest.unwrap().ip_addrs(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
            "the selection must wait for the slower upstream"
        );
    }

    #[tokio::test]
    async fn test_dropping_the_rest_after_the_first_answer_sends_no_probe() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let modes = [SpeedCheckMode::Tcp(listener.local_addr().unwrap().port())];
        let answer = speed_test_response(&["127.0.0.1"], RecordType::A);
        let name = answer.query().name().clone();
        let (first_tx, mut first_rx) = oneshot::channel();
        let mut selection = select_ip_response_reporting_first(
            name,
            ResponseMode::FastestIp,
            &modes,
            vec![async { Ok(answer) }.boxed()],
            Some(first_tx),
            &NO_PREFER,
            false,
        )
        .boxed();

        let reported = match select(&mut first_rx, &mut selection).await {
            Either::Left((reported, _)) => reported.unwrap().unwrap(),
            Either::Right(_) => panic!("the selection must pause after the first answer"),
        };
        assert_eq!(
            reported.ip_addrs(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        drop(selection);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "a dropped selection must not have probed"
        );
    }

    #[tokio::test]
    async fn test_fastest_ip_reports_the_last_answer_when_none_is_valid() {
        let query = Query::query("failed.example.".parse().unwrap(), RecordType::A);
        let error = |code| {
            let authority = AuthorityData::new(Box::new(query.clone()), None, true, false, None);
            let mut no_records: crate::libdns::proto::NoRecords = authority.into();
            no_records.response_code = code;
            LookupError::from(ProtoErrorKind::NoRecordsFound(no_records))
        };
        let (servfail, refused) = (error(ResponseCode::ServFail), error(ResponseCode::Refused));
        let tasks = vec![
            async { Err(servfail) }.boxed(),
            async {
                sleep(Duration::from_millis(20)).await;
                Err(refused)
            }
            .boxed(),
        ];
        let (first_tx, first_rx) = oneshot::channel();
        let result = select_ip_response_reporting_first(
            query.name().clone(),
            ResponseMode::FastestIp,
            &[SpeedCheckMode::Ping],
            tasks,
            Some(first_tx),
            &IpSet::default(),
            false,
        )
        .await;
        assert!(result.is_err());
        let reported = first_rx.await.unwrap().unwrap_err();
        assert_eq!(
            reported
                .as_no_records_response(&query)
                .unwrap()
                .response_code(),
            ResponseCode::Refused
        );
    }

    /// Cache and name server middlewares over two UDP upstreams: the first
    /// answers at once with an address that fails the probe, the second 30 ms
    /// later with one that passes it.
    struct UpstreamHarness {
        handler: crate::dns_mw::DnsMiddlewareHandler,
        deferred_speed_checks: Arc<Semaphore>,
        queries: Vec<Arc<std::sync::atomic::AtomicUsize>>,
        background: tokio::sync::mpsc::UnboundedReceiver<crate::server::IncomingDnsMessage>,
        probe_target: tokio::net::TcpListener,
    }

    async fn upstream_harness() -> UpstreamHarness {
        use crate::dns_mw::DnsMiddlewareBuilder;
        use crate::dns_mw_cache::DnsCacheMiddleware;
        use crate::libdns::proto::op::Message;
        use crate::server::DnsHandle;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let probe_target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut directives = vec![
            "response-mode fastest-response".to_string(),
            format!(
                "speed-check-mode tcp:{}",
                probe_target.local_addr().unwrap().port()
            ),
            "prefetch-domain no".to_string(),
            "cache-persist no".to_string(),
        ];
        let mut queries = vec![];
        for (ip, delay_ms) in [("127.0.0.2", 0), ("127.0.0.1", 30)] {
            let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            directives.push(format!("server {}", socket.local_addr().unwrap()));
            let count = Arc::new(AtomicUsize::new(0));
            queries.push(count.clone());
            let ip: IpAddr = ip.parse().unwrap();
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    // Windows reports a reply to an already closed client port
                    // as an error on the next receive.
                    let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                        continue;
                    };
                    let Ok(request) = Message::from_vec(&buffer[..len]) else {
                        continue;
                    };
                    let mut response = request.to_response();
                    response.set_recursion_available(true);
                    if let Some(query) = request.queries().first()
                        && query.query_type() == RecordType::A
                    {
                        count.fetch_add(1, Ordering::SeqCst);
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            600,
                            RData::from(ip),
                        ));
                    }
                    let socket = socket.clone();
                    tokio::spawn(async move {
                        sleep(Duration::from_millis(delay_ms)).await;
                        let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
                    });
                }
            });
        }
        let cfg = directives
            .iter()
            .fold(RuntimeConfig::builder(), |builder, directive| {
                builder.with(directive)
            })
            .build()
            .unwrap();
        let cfg = Arc::new(cfg);
        let (background, background_handle) = DnsHandle::mock();
        let name_server = NameServerMiddleware::new(cfg.create_dns_client().await);
        let deferred_speed_checks = name_server.deferred_speed_checks.clone();
        let handler = DnsMiddlewareBuilder::new()
            .with(DnsCacheMiddleware::new(&cfg, background_handle))
            .with(name_server)
            .build(cfg);
        UpstreamHarness {
            handler,
            deferred_speed_checks,
            queries,
            background,
            probe_target,
        }
    }

    async fn wait_for_cached_ip(
        handler: &crate::dns_mw::DnsMiddlewareHandler,
        name: &Name,
        ip: &str,
    ) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while handler
                .lookup(name.clone(), RecordType::A)
                .await
                .unwrap()
                .ip_addrs()
                != [ip]
            {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn test_fastest_response_speed_check_reuses_the_upstream_queries() {
        use std::sync::atomic::Ordering;

        let UpstreamHarness {
            handler,
            queries,
            mut background,
            probe_target: _probe_target,
            ..
        } = upstream_harness().await;
        let name: Name = "speed.example.".parse().unwrap();

        let response = handler.lookup(name.clone(), RecordType::A).await.unwrap();
        assert_eq!(
            response.ip_addrs(),
            vec!["127.0.0.2".parse::<IpAddr>().unwrap()],
            "the client must get the first upstream answer"
        );
        assert!(
            wait_for_cached_ip(&handler, &name, "127.0.0.1").await,
            "the cache must keep the probed fastest address"
        );
        for count in &queries {
            assert_eq!(
                count.load(Ordering::SeqCst),
                1,
                "each upstream must be queried once"
            );
        }
        assert!(background.try_recv().is_err(), "no second lookup may run");
    }

    #[tokio::test]
    async fn test_speed_checks_beyond_the_limit_keep_the_first_answer() {
        let UpstreamHarness {
            handler,
            deferred_speed_checks,
            probe_target,
            ..
        } = upstream_harness().await;
        let all = deferred_speed_checks
            .try_acquire_many_owned(MAX_DEFERRED_SPEED_CHECKS as u32)
            .unwrap();

        let name: Name = "full.speed.example.".parse().unwrap();
        let first: IpAddr = "127.0.0.2".parse().unwrap();
        let response = handler.lookup(name.clone(), RecordType::A).await.unwrap();
        assert_eq!(response.ip_addrs(), [first]);
        assert!(
            tokio::time::timeout(Duration::from_millis(300), probe_target.accept())
                .await
                .is_err(),
            "a lookup beyond the limit must not probe"
        );
        let response = handler.lookup(name, RecordType::A).await.unwrap();
        assert_eq!(response.ip_addrs(), [first]);

        drop(all);
        let name: Name = "free.speed.example.".parse().unwrap();
        handler.lookup(name.clone(), RecordType::A).await.unwrap();
        assert!(
            wait_for_cached_ip(&handler, &name, "127.0.0.1").await,
            "a released slot must allow the next speed check"
        );
    }

    #[test]
    fn test_edns_client_subnet() {
        async fn inner_test(i: usize) -> bool {
            // https://lite.ip2location.com/ip-address-ranges-by-country

            let servers = [
                "server https://120.53.53.53/dns-query",
                "server https://223.5.5.5/dns-query",
            ];

            let server = servers[i % servers.len()];

            let cfg = RuntimeConfig::builder().with(server).build().unwrap();

            let domain = "www.bing.com";

            let client = cfg.create_dns_client().await;

            let subnets = ["113.65.29.0/24", "103.225.87.0/24", "113.65.29.0/24"];

            let results = subnets
                .into_iter()
                .map(|subnet| {
                    client.lookup(
                        domain,
                        LookupOptions {
                            is_dnssec: false,
                            record_type: RecordType::A,
                            client_subnet: Some(ClientSubnet::from_str(subnet).unwrap()),
                        },
                    )
                })
                .join_all()
                .await
                .into_iter()
                .flatten()
                .map(|lookup| {
                    let mut ips = lookup.ip_addrs();
                    ips.sort();
                    ips
                })
                .collect::<Vec<_>>();

            let t1 = results[0].clone();
            let t2 = results[1].clone();
            let t3 = results[2].clone();
            let success = t1 == t3 && t1 != t2;
            if !success {
                println!("{t1:?}");
                println!("{t2:?}");
                println!("{t3:?}");
            }
            success
        }

        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                use futures_util::future::select_all;
                let mut success = false;
                let mut tasks = (0..10).map(|i| inner_test(i).boxed()).collect::<Vec<_>>();

                loop {
                    let (res, _idx, rest) = select_all(tasks).await;

                    if res {
                        success = res;
                        break;
                    }

                    if rest.is_empty() {
                        break;
                    }

                    tasks = rest;
                }
                assert!(success);
            });
    }

    /// A UDP upstream that answers A queries from a fixed table, one record
    /// per row of the name, and counts them.
    async fn table_upstream(
        table: &[(&str, &str)],
    ) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use crate::libdns::proto::op::Message;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let queries = count.clone();
        let table: Vec<(String, IpAddr)> = table
            .iter()
            .map(|(name, ip)| (name.to_string(), ip.parse().unwrap()))
            .collect();
        tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                    continue;
                };
                let Ok(request) = Message::from_vec(&buffer[..len]) else {
                    continue;
                };
                let mut response = request.to_response();
                response.set_recursion_available(true);
                if let Some(query) = request.queries().first()
                    && query.query_type() == RecordType::A
                {
                    let asked = query.name().to_string();
                    let mut rows = table
                        .iter()
                        .filter(|(name, _)| name.eq_ignore_ascii_case(&asked))
                        .peekable();
                    // Only names in the table count: the client also warms
                    // up its connections with a query of its own.
                    if rows.peek().is_some() {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    for (_, ip) in rows {
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            600,
                            RData::from(*ip),
                        ));
                    }
                }
                let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });
        (addr, queries)
    }

    #[tokio::test]
    async fn test_prefer_ip_background_refresh_waits_for_every_upstream() {
        // A preferred address that comes later than the short window after
        // the first answer: a refresh with prefer-ip waits for it, a plain
        // fastest-ip selection does not.
        for (refresh, expected) in [(true, "198.51.100.1"), (false, "192.0.2.1")] {
            let tasks = vec![
                async { Ok(speed_test_response(&["192.0.2.1"], RecordType::A)) }.boxed(),
                async {
                    sleep(Duration::from_millis(350)).await;
                    Ok(speed_test_response(&["198.51.100.1"], RecordType::A))
                }
                .boxed(),
            ];
            let res = select_ip_response_reporting_first(
                speed_test_name(),
                ResponseMode::FastestIp,
                &[],
                tasks,
                None,
                &prefer("198.51.100.0/24"),
                refresh,
            )
            .await;
            assert_eq!(
                res.unwrap().ip_addrs(),
                ips(&[expected]),
                "refresh: {refresh}"
            );
        }
    }

    #[tokio::test]
    async fn test_prefer_ip_refresh_gives_up_on_a_stalled_upstream() {
        let tasks = vec![
            async { Ok(speed_test_response(&["192.0.2.1"], RecordType::A)) }.boxed(),
            futures::future::pending().boxed(),
        ];
        let started = tokio::time::Instant::now();
        let res = tokio::time::timeout(
            PREFERRED_ANSWER_WAIT + Duration::from_secs(2),
            select_ip_response_reporting_first(
                speed_test_name(),
                ResponseMode::FastestIp,
                &[],
                tasks,
                None,
                &prefer("198.51.100.0/24"),
                true,
            ),
        )
        .await
        .expect("the wait for a preferred answer is bounded");
        assert_eq!(res.unwrap().ip_addrs(), ips(&["192.0.2.1"]));
        assert!(started.elapsed() >= PREFERRED_ANSWER_WAIT - Duration::from_millis(100));
    }

    #[tokio::test]
    async fn test_prefer_ip_leaves_dnssec_answers_whole() {
        use crate::config::NameServerInfo;
        use crate::dns_url::DnsUrl;

        let (addr, _) = table_upstream(&[
            ("signed.example.", "192.0.2.1"),
            ("signed.example.", "198.51.100.1"),
        ])
        .await;
        let url: DnsUrl = format!("udp://{addr}").parse().unwrap();
        let server = NameServer::new(NameServerInfo::from(url), None, None, None, None).unwrap();
        let cu = prefer("198.51.100.0/24");
        let empty_ips = IpSet::default();
        let empty_aliases = IpMap::default();
        for (is_dnssec, expected) in [
            (true, &["192.0.2.1", "198.51.100.1"][..]),
            (false, &["198.51.100.1"][..]),
        ] {
            let options = LookupIpOptions {
                response_strategy: ResponseMode::FastestResponse,
                speed_check_mode: None,
                no_speed_check: true,
                force_no_cname: false,
                ignore_ip: &empty_ips,
                whitelist_ip: &empty_ips,
                blacklist_ip: &empty_ips,
                prefer_ip: &cu,
                refresh: false,
                ip_alias: &empty_aliases,
                lookup_options: LookupOptions {
                    record_type: RecordType::A,
                    is_dnssec,
                    ..Default::default()
                },
            };
            let name: Name = "signed.example.".parse().unwrap();
            let mut got = per_nameserver_lookup_ip(&server, name, &options)
                .await
                .unwrap()
                .ip_addrs();
            got.sort();
            assert_eq!(got, ips(expected), "is_dnssec: {is_dnssec}");
        }
    }

    /// A UDP upstream that answers every A query after `delay_ms`, with `ip`,
    /// or with NODATA (and an SOA when `soa`) when `ip` is `None`.
    async fn scripted_upstream(ip: Option<&str>, soa: bool, delay_ms: u64) -> std::net::SocketAddr {
        use crate::libdns::proto::op::Message;

        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let ip: Option<IpAddr> = ip.map(|ip| ip.parse().unwrap());
        tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                    continue;
                };
                let Ok(request) = Message::from_vec(&buffer[..len]) else {
                    continue;
                };
                let mut response = request.to_response();
                response.set_recursion_available(true);
                if let Some(query) = request.queries().first()
                    && query.query_type() == RecordType::A
                {
                    match ip {
                        Some(ip) => {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                600,
                                RData::from(ip),
                            ));
                        }
                        None if soa => {
                            response.add_authority(Record::from_rdata(
                                query.name().clone(),
                                600,
                                RData::SOA(
                                    <crate::libdns::proto::rr::rdata::SOA as crate::dns::DefaultSOA>::default_soa(),
                                ),
                            ));
                        }
                        None => (),
                    }
                }
                let socket = socket.clone();
                tokio::spawn(async move {
                    sleep(Duration::from_millis(delay_ms)).await;
                    let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_prefer_ip_negative_first_answer_keeps_the_selection() {
        use crate::dns_mw::DnsMiddlewareBuilder;
        use crate::dns_mw_cache::DnsCacheMiddleware;
        use crate::server::DnsHandle;

        // With prefer-ip, the preferred address that comes after a cached
        // NODATA (one with an SOA) replaces it in the cache. Without prefer-ip,
        // or when the NODATA has no SOA and so no cache entry, it stands.
        for soa in [true, false] {
            for preferred in [true, false] {
                let probe_target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let nodata = scripted_upstream(None, soa, 0).await;
                let late = scripted_upstream(Some("127.0.0.1"), false, 50).await;
                let mut directives = vec![
                    "response-mode fastest-response".to_string(),
                    format!(
                        "speed-check-mode tcp:{}",
                        probe_target.local_addr().unwrap().port()
                    ),
                    "dualstack-ip-selection no".to_string(),
                    "prefetch-domain no".to_string(),
                    "cache-persist no".to_string(),
                    format!("server {nodata}"),
                    format!("server {late}"),
                ];
                if preferred {
                    directives.push("prefer-ip 127.0.0.1/32".to_string());
                }
                let cfg = directives
                    .iter()
                    .fold(RuntimeConfig::builder(), |builder, directive| {
                        builder.with(directive)
                    })
                    .build()
                    .unwrap();
                let cfg = Arc::new(cfg);
                let (_background, background_handle) = DnsHandle::mock();
                let handler = DnsMiddlewareBuilder::new()
                    .with(DnsCacheMiddleware::new(&cfg, background_handle))
                    .with(NameServerMiddleware::new(cfg.create_dns_client().await))
                    .build(cfg);
                let name: Name = "late.example.".parse().unwrap();
                let first = handler.lookup(name.clone(), RecordType::A).await.unwrap();
                assert_eq!(first.response_code(), ResponseCode::NoError);
                assert!(first.ip_addrs().is_empty(), "the first answer is NODATA");
                let late_ip: IpAddr = "127.0.0.1".parse().unwrap();
                let cached = tokio::time::timeout(Duration::from_secs(1), async {
                    loop {
                        if let Ok(res) = handler.lookup(name.clone(), RecordType::A).await
                            && res.ip_addrs() == [late_ip]
                        {
                            break;
                        }
                        sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .is_ok();
                assert_eq!(
                    cached,
                    preferred && soa,
                    "soa: {soa}, prefer-ip: {preferred}"
                );
            }
        }
    }

    /// Cache and name server middlewares over a `remote` and a `china`
    /// upstream. Every name goes to `remote`, and answers in the Cloudflare
    /// test ranges are rechecked on `china`, except for `listed.example`,
    /// whose own rule sets the nameserver.
    struct RecheckHarness {
        handler: crate::dns_mw::DnsMiddlewareHandler,
        remote: Arc<std::sync::atomic::AtomicUsize>,
        china: Arc<std::sync::atomic::AtomicUsize>,
        _background: tokio::sync::mpsc::UnboundedReceiver<crate::server::IncomingDnsMessage>,
    }

    async fn recheck_harness() -> RecheckHarness {
        use crate::dns_mw::DnsMiddlewareBuilder;
        use crate::dns_mw_cache::DnsCacheMiddleware;
        use crate::server::DnsHandle;

        let (remote_addr, remote) = table_upstream(&[
            ("cn.example.", "104.16.0.1"),
            ("foreign.example.", "192.0.2.1"),
            ("listed.example.", "104.16.0.1"),
            ("poisoned.example.", "104.16.0.1"),
        ])
        .await;
        let (china_addr, china) = table_upstream(&[
            ("cn.example.", "104.16.0.2"),
            ("foreign.example.", "104.16.0.2"),
            ("listed.example.", "104.16.0.2"),
            ("poisoned.example.", "192.0.2.9"),
        ])
        .await;
        let directives = [
            "prefetch-domain no".to_string(),
            "cache-persist no".to_string(),
            "speed-check-mode none".to_string(),
            format!("server {remote_addr} -group remote -exclude-default-group"),
            format!("server {china_addr} -group china -exclude-default-group"),
            format!(
                "ip-set -name cn -file {}/tests/test_data/cf-ipv4.txt",
                env!("CARGO_MANIFEST_DIR")
            ),
            "domain-rules /./ -nameserver remote".to_string(),
            "domain-rules /./ -recheck-nameserver china -recheck-ip-set cn".to_string(),
            "domain-rules /listed.example/ -nameserver remote".to_string(),
        ];
        let cfg = directives
            .iter()
            .fold(RuntimeConfig::builder(), |builder, directive| {
                builder.with(directive)
            })
            .build()
            .unwrap();
        let cfg = Arc::new(cfg);
        let (background, background_handle) = DnsHandle::mock();
        let handler = DnsMiddlewareBuilder::new()
            .with(DnsCacheMiddleware::new(&cfg, background_handle))
            .with(NameServerMiddleware::new(cfg.create_dns_client().await))
            .build(cfg);
        RecheckHarness {
            handler,
            remote,
            china,
            _background: background,
        }
    }

    async fn lookup_a(handler: &crate::dns_mw::DnsMiddlewareHandler, name: &str) -> Vec<IpAddr> {
        handler
            .lookup(name, RecordType::A)
            .await
            .unwrap()
            .ip_addrs()
    }

    #[tokio::test]
    async fn test_recheck_answers_from_the_recheck_group_and_caches_it() {
        use std::sync::atomic::Ordering;

        let harness = recheck_harness().await;
        for _ in 0..2 {
            assert_eq!(
                lookup_a(&harness.handler, "cn.example.").await,
                vec!["104.16.0.2".parse::<IpAddr>().unwrap()]
            );
        }
        // The second lookup is a cache hit.
        assert_eq!(harness.remote.load(Ordering::SeqCst), 1);
        assert_eq!(harness.china.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_recheck_never_sends_an_answer_outside_the_set() {
        use std::sync::atomic::Ordering;

        let harness = recheck_harness().await;
        assert_eq!(
            lookup_a(&harness.handler, "foreign.example.").await,
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(harness.china.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_recheck_is_not_inherited_by_a_rule_with_its_own_nameserver() {
        use std::sync::atomic::Ordering;

        let harness = recheck_harness().await;
        assert_eq!(
            lookup_a(&harness.handler, "listed.example.").await,
            vec!["104.16.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(harness.china.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_recheck_keeps_the_first_answer_if_the_recheck_answer_is_outside_the_set() {
        use std::sync::atomic::Ordering;

        let harness = recheck_harness().await;
        assert_eq!(
            lookup_a(&harness.handler, "poisoned.example.").await,
            vec!["104.16.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(harness.china.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_recheck_answer_is_speed_checked_as_without_rules() {
        use crate::dns_mw::DnsMiddlewareBuilder;
        use crate::dns_mw_cache::DnsCacheMiddleware;
        use crate::server::DnsHandle;
        use std::sync::atomic::Ordering;

        // Only 127.0.0.1 accepts the probe; 127.0.0.2 refuses it.
        let probe_target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe_target.local_addr().unwrap().port();
        let (remote_addr, _) = table_upstream(&[("cn.example.", "127.0.0.9")]).await;
        let (china_addr, china) =
            table_upstream(&[("cn.example.", "127.0.0.2"), ("cn.example.", "127.0.0.1")]).await;
        let directives = [
            "prefetch-domain no".to_string(),
            "cache-persist no".to_string(),
            "response-mode fastest-ip".to_string(),
            format!("speed-check-mode tcp:{port}"),
            format!("server {remote_addr} -group remote -exclude-default-group"),
            format!("server {china_addr} -group china -exclude-default-group"),
            format!(
                "ip-set -name loopback -file {}/tests/test_data/loopback-ipv4.txt",
                env!("CARGO_MANIFEST_DIR")
            ),
            // As Passwall writes it for answers that go through the proxy.
            "domain-rules /./ -nameserver remote -speed-check-mode none".to_string(),
            "domain-rules /./ -recheck-nameserver china -recheck-ip-set loopback".to_string(),
        ];
        let cfg = directives
            .iter()
            .fold(RuntimeConfig::builder(), |builder, directive| {
                builder.with(directive)
            })
            .build()
            .unwrap();
        let cfg = Arc::new(cfg);
        let (_background, background_handle) = DnsHandle::mock();
        let handler = DnsMiddlewareBuilder::new()
            .with(DnsCacheMiddleware::new(&cfg, background_handle))
            .with(NameServerMiddleware::new(cfg.create_dns_client().await))
            .build(cfg);

        assert_eq!(
            lookup_a(&handler, "cn.example.").await,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(china.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_recheck_follows_the_rule_that_chose_the_group() {
        let cfg = [
            "domain-rules /./ -nameserver remote",
            "domain-rules /./ -recheck-nameserver china -recheck-ip-set cn",
            "domain-rules /listed.example/ -nameserver remote",
            "domain-rules /cn.example/ -nameserver china",
            "domain-rules /addr.example/ -address #6",
            "domain-rules /zone.example/ -nameserver remote -recheck-nameserver china -recheck-ip-set cn",
            "domain-rules /addr.zone.example/ -address #6",
        ]
        .iter()
        .fold(RuntimeConfig::builder(), |builder, directive| {
            builder.with(directive)
        })
        .build()
        .unwrap();
        let find = |name: &str, group_name: &str| {
            let rule = cfg.find_domain_rule(&name.parse().unwrap(), "");
            Recheck::find(rule.as_deref(), group_name)
                .map(|recheck| (recheck.group.to_string(), recheck.ip_set.to_string()))
        };
        let recheck = Some(("china".to_string(), "cn".to_string()));

        assert_eq!(find("unlisted.example.", "remote"), recheck);
        // A rule without -nameserver inherits the group and the recheck from
        // the rule that sets them, the root included.
        assert_eq!(find("www.addr.example.", "remote"), recheck);
        assert_eq!(find("www.addr.zone.example.", "remote"), recheck);
        assert_eq!(find("www.listed.example.", "remote"), None);
        assert_eq!(find("cn.example.", "china"), None);
        // Asking another group than the rule's skips the recheck.
        assert_eq!(find("unlisted.example.", "china"), None);
    }
}
