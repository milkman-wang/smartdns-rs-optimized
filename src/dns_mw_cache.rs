use chrono::DateTime;
use chrono::Local;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::num::NonZeroUsize;
use std::ops::Deref;
use std::ops::DerefMut;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;

use crate::config::ServerOpts;
use crate::dns_conf::RuntimeConfig;
use crate::libdns::proto::ProtoError;
use crate::log;
use crate::server::DnsHandle;
use crate::{
    dns::*,
    libdns::proto::{
        op::{Message, Query},
        rr::DNSClass,
    },
    log::{debug, error, info},
    middleware::*,
};
use lru::LruCache;
use tokio::sync::Notify;
use tokio::sync::RwLock;
use tokio::time::sleep;

/// The longest a serve-expired refresh that other expired hits wait on (with
/// prefer-ip) may take: an upstream timeout, the wait for a late preferred
/// answer, and the probes.
const COALESCED_REFRESH_TIMEOUT: Duration = Duration::from_secs(15);

pub struct DnsCacheMiddleware {
    cfg: Arc<RuntimeConfig>,
    cache: Arc<DnsCache>,
    prefetch_notify: Arc<DomainPrefetchingNotify>,
    client: DnsHandle,
}

impl DnsCacheMiddleware {
    pub fn new(cfg: &Arc<RuntimeConfig>, dns_handle: DnsHandle) -> Self {
        let mut cache = DnsCache::new(
            cfg.cache_size(),
            cfg.serve_expired(),
            cfg.serve_expired_ttl(),
            cfg.serve_expired_reply_ttl(),
        );
        cache.memory_limit = cfg
            .cache
            .memory_size
            .map(|size| usize::try_from(size.as_u64()).unwrap_or(usize::MAX))
            .unwrap_or(0);
        cache.prefetch_time = match cfg.cache.expired_prefetch_time.unwrap_or(0) {
            0 => match cfg.serve_expired_ttl() / 2 {
                0 => 8 * 3600,
                interval => interval.min(8 * 3600),
            },
            interval => interval,
        };
        // After C SmartDNS, an expired entry is prefetched only while a client
        // has used it within serve-expired-ttl: 7 days when unset (C's default
        // with prefetch on), a year when set to 0; otherwise it is dropped.
        // C counts from the last insertion a client caused, this from the
        // last client lookup.
        cache.idle_lifetime = Some(Duration::from_secs(match cfg.cache.serve_expired_ttl {
            None => DEFAULT_PREFETCH_IDLE_LIFETIME,
            Some(0) => UNLIMITED_PREFETCH_IDLE_LIFETIME,
            Some(ttl) => ttl,
        }));
        cache.prefetch_spread = Duration::from_secs(cache.prefetch_time / 4);
        let prefetch_notify = Arc::new(DomainPrefetchingNotify::new());

        if cfg.cache_persist() {
            let cache_file = cfg.cache_file();
            let memory_usage = cache.memory_usage.clone();
            let loaded_notify = cfg.prefetch_domain().then(|| prefetch_notify.clone());
            let memory_limit = cache.memory_limit;
            let cache = cache.cache();
            let cache_checkpoint_time = cfg.cache_checkpoint_time();
            tokio::spawn(async move {
                if cache_file.exists() {
                    let loaded = {
                        let mut entries = cache.lock().unwrap();
                        entries.load(cache_file.as_path());
                        let mut usage = entries
                            .iter()
                            .map(|(_, entry)| entry.memory_usage())
                            .sum::<usize>();
                        while memory_limit > 0 && usage > memory_limit {
                            if let Some((_, entry)) = entries.pop_lru() {
                                usage = usage.saturating_sub(entry.memory_usage());
                            } else {
                                break;
                            }
                        }
                        memory_usage.store(usage, Ordering::Relaxed);
                        !entries.is_empty()
                    };
                    // Nothing else schedules the first check: restored
                    // entries would wait for the next upstream answer.
                    if loaded && let Some(notify) = loaded_notify {
                        notify.notify_after(Duration::ZERO).await;
                    }
                }
                let interval = Duration::from_secs(cache_checkpoint_time);
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(interval) => {
                            let entries: Vec<DnsCacheEntry> = {
                                let cache = cache.lock().unwrap();
                                cache.iter().map(|(_, e)| e.clone()).collect()
                            };
                            let cache_file = cache_file.clone();
                            tokio::task::spawn_blocking(move || {
                                let cache_to_file = || {
                                    let mut file = File::options()
                                        .create(true)
                                        .truncate(true)
                                        .write(true)
                                        .open(&cache_file)?;
                                    DnsCacheEntry::serialize_many(entries.iter(), &mut file)
                                };

                                match cache_to_file() {
                                    Ok(_) => log::info!("save DNS cache to file {:?} successfully.", cache_file),
                                    Err(err) => log::error!("failed to save DNS cache to file {}: {}", cache_file.display(), err),
                                }
                            });
                        }
                        _ = crate::signal::terminate() => {
                            let cache = cache.lock().unwrap();
                            cache.persist(cache_file.as_path());
                            log::debug!("save DNS cache to file {}", cache_file.display());
                            break;
                        }
                    };
                }
            });
        }

        let mw = Self {
            cfg: cfg.clone(),
            cache: Arc::new(cache),
            prefetch_notify,
            client: dns_handle.with_new_opt(ServerOpts {
                is_background: true,
                ..Default::default()
            }),
        };

        if cfg.prefetch_domain() {
            mw.start_prefetching();
        };

        mw
    }

    pub fn cache(&self) -> &Arc<DnsCache> {
        &self.cache
    }

    fn start_prefetching(&self) {
        let prefetch_notify = self.prefetch_notify.clone();

        let client = self.client.clone();
        let cache = self.cache.clone();
        tokio::spawn(async move {
            let min_interval = Duration::from_secs(
                std::env::var("PREFETCH_MIN_INTERVAL")
                    .as_deref()
                    .unwrap_or("1")
                    .parse()
                    .unwrap_or(1),
            );
            let mut last_check = Instant::now();

            loop {
                prefetch_notify.notified().await;

                let now = Instant::now();
                let mut most_recent;
                if now - last_check > min_interval {
                    last_check = now;

                    let expired = {
                        let (expired, most_recent0) = cache.get_expired(now, Some(5));

                        debug!(
                            "Domain prefetch check(total: {}), elapsed {:?}",
                            cache.cache().lock().unwrap().len(),
                            now.elapsed()
                        );

                        most_recent = most_recent0;

                        expired
                    };

                    // A batch can take minutes (16 a second): count the next
                    // check from when it was found due, not from the end.
                    let mut next_at = now + most_recent;
                    if let Some(retry_at) = prefetch_domains(&client, &cache, expired).await {
                        next_at = next_at.min(retry_at);
                    }
                    most_recent = next_at.saturating_duration_since(Instant::now());
                } else {
                    most_recent = Duration::ZERO;
                }

                // sleep and wait for next check.
                let dura = most_recent.max(min_interval);
                prefetch_notify.notify_after(dura).await;
            }
        });
    }

    /// Lets a `fastest-response` lookup finish its speed check in the
    /// background, then replaces the entry the client was served from with
    /// the answer for the fastest address. The name server middleware limits
    /// how many run at once.
    ///
    /// With prefer-ip the selection may wait seconds for a slow upstream, so
    /// it only replaces, and only unmarks, the entry it started from: a newer
    /// answer cached meanwhile stays.
    fn finish_speed_check(
        &self,
        ctx: &DnsContext,
        query: &Query,
        lookup: BoxFuture<'static, Result<DnsResponse, DnsError>>,
    ) {
        let Some(started_from) = self.cache.begin_refresh_entry(query) else {
            return;
        };
        let guarded = !ctx.cfg().prefer_ip().is_empty();
        let cfg = ctx.cfg().clone();
        let ttl_limits = ctx.rr_ttl_limits();
        let cache = self.cache.clone();
        let prefetch_notify = self.prefetch_notify.clone();
        let server_group_name = ctx.server_group_name().to_owned();
        let query = query.clone();
        tokio::spawn(async move {
            // The bogus-nxdomain check between this middleware and the
            // upstreams only saw the first answer.
            if let Ok(lookup) = lookup.await
                && lookup
                    .records()
                    .iter()
                    .any(|record| record.record_type() == query.query_type())
                && !crate::dns_mw_bogus::has_bogus_address(&cfg, &lookup)
            {
                let ttl = ttl_limits.apply(lookup.min_ttl().unwrap_or(0));
                if guarded {
                    cache.insert_response_if_current(
                        lookup,
                        Instant::now(),
                        ttl,
                        &server_group_name,
                        started_from,
                    );
                } else {
                    // The client was counted when the first answer was cached.
                    cache.insert_background_response(
                        lookup,
                        Instant::now(),
                        ttl,
                        &server_group_name,
                    );
                }
                if cfg.prefetch_domain() {
                    prefetch_notify
                        .notify_after(Duration::from_secs(ttl as u64))
                        .await;
                }
            }
            if guarded {
                cache.end_refresh_if_current(&query, started_from);
            } else {
                cache.end_refresh(&query);
            }
        });
    }
}

#[async_trait::async_trait]
impl Middleware<DnsContext, DnsRequest, DnsResponse, DnsError> for DnsCacheMiddleware {
    async fn handle(
        &self,
        ctx: &mut DnsContext,
        req: &DnsRequest,
        next: Next<'_, DnsContext, DnsRequest, DnsResponse, DnsError>,
    ) -> Result<DnsResponse, DnsError> {
        // skip cache
        if ctx.server_opts.no_cache() || ctx.no_cache || req.is_dnssec() {
            return next.run(ctx, req).await;
        }

        let query = req.query().original();

        if !ctx.server_opts.is_background {
            crate::stats::CACHE_CHECKS.fetch_add(1, Ordering::Relaxed);
            let no_serve_expired = ctx.server_opts.no_serve_expired()
                || ctx
                    .domain_rule
                    .get(|r| r.no_serve_expired)
                    .unwrap_or_default();

            // Only an answer this lookup can use counts as a client hit.
            let cached_res = self.cache.get_usable(
                query,
                Instant::now(),
                Some(ctx.server_group_name()),
                ctx.cfg().serve_expired() && !no_serve_expired,
            );

            match cached_res {
                // check if it's the same nameserver group.
                Some((res, status)) if res.name_server_group() == Some(ctx.server_group_name()) => {
                    match status {
                        CacheStatus::Valid => {
                            debug!(
                                "name: {} {} using caching",
                                query.name(),
                                query.query_type()
                            );

                            ctx.source = LookupFrom::Cache;
                            crate::stats::CACHE_HITS.fetch_add(1, Ordering::Relaxed);
                            return Ok(res);
                        }
                        CacheStatus::Expired if ctx.cfg().serve_expired() && !no_serve_expired => {
                            // start backgroud query
                            //
                            // With prefer-ip a refresh may wait seconds for a
                            // slow upstream, so expired hits share one refresh
                            // through the entry's refresh mark instead of
                            // queueing one each.
                            let coalesce = !ctx.cfg().prefer_ip().is_empty();
                            let refreshing = if coalesce {
                                self.cache.begin_expired_refresh(query)
                            } else {
                                None
                            };
                            if !coalesce || refreshing.is_some() {
                                let mut opts = ctx.server_opts.clone();
                                opts.is_background = true;
                                let client = self.client.with_new_opt(opts);
                                let query = query.clone();
                                let cache = refreshing.map(|entry| (self.cache.clone(), entry));
                                tokio::spawn(async move {
                                    match cache {
                                        // Bounded, so a stalled upstream cannot
                                        // keep the mark, and with it every
                                        // later refresh, forever. A refresh
                                        // that stored its answer has already
                                        // replaced the marked entry.
                                        Some((cache, entry)) => {
                                            let _ = tokio::time::timeout(
                                                COALESCED_REFRESH_TIMEOUT,
                                                client.send(query.clone()),
                                            )
                                            .await;
                                            cache.end_expired_refresh(&query, entry);
                                        }
                                        None => {
                                            client.send(query).await;
                                        }
                                    }
                                });
                            }

                            debug!(
                                "name: {} {} using caching",
                                query.name(),
                                query.query_type()
                            );
                            ctx.source = LookupFrom::Cache;
                            crate::stats::CACHE_HITS.fetch_add(1, Ordering::Relaxed);
                            return Ok(res);
                        }
                        _ => (),
                    }
                }
                _ => (),
            }
        }

        let res = next.run(ctx, req).await;
        // Dropped, and so cancelled, unless the answer below is cached.
        let speed_check = ctx.pending_speed_check.take();
        let res = match res {
            Err(error) if error.is_negative_response() => {
                match error.as_no_records_response(query) {
                    Some(response) => Ok(response),
                    None => Err(error),
                }
            }
            other => other,
        };

        match res {
            Ok(lookup) if lookup.truncated() => Ok(lookup),
            Ok(lookup) => {
                if let Some(ttl) = negative_response_ttl(&lookup) {
                    // As in C SmartDNS, the rr-ttl limits bound negative
                    // entries too.
                    let ttl = ctx.rr_ttl_limits().apply(ttl);
                    if ttl > 0 && !ctx.no_cache {
                        self.cache.insert_response_from(
                            lookup.clone(),
                            Instant::now(),
                            ttl,
                            ctx.server_group_name(),
                            !ctx.server_opts.is_background,
                        );
                        // With prefer-ip, a cached negative first answer does
                        // not cancel the selection: a slower upstream may
                        // still give a preferred address, which then replaces
                        // the entry. The entry's refresh mark keeps it to one
                        // selection. A negative answer that is not cached has
                        // no entry to mark, so its selection is dropped, as
                        // without prefer-ip.
                        if let Some(speed_check) = speed_check
                            && !ctx.cfg().prefer_ip().is_empty()
                        {
                            self.finish_speed_check(ctx, query, speed_check);
                        }
                    }
                    return Ok(lookup);
                }
                if lookup
                    .records()
                    .iter()
                    .all(|record| record.record_type() != query.query_type())
                {
                    // A negative reply without an SOA has no cacheable lifetime.
                    return Ok(lookup);
                }

                if !ctx.no_cache {
                    let server_group_name = ctx.server_group_name();
                    // Keep the answer as long as the rr-ttl limits allow, as C
                    // SmartDNS does; replies get the same limits.
                    let ttl = lookup.min_ttl().map(|ttl| ctx.rr_ttl_limits().apply(ttl));

                    // A background refresh (prefetch, serve-expired) is not
                    // a client's use: it must not keep an idle entry alive.
                    self.cache.insert_response_from(
                        lookup.clone(),
                        Instant::now(),
                        ttl.unwrap_or(0),
                        server_group_name,
                        !ctx.server_opts.is_background,
                    );

                    // The client got the first upstream answer without probing.
                    // A single address still qualifies: other upstreams may
                    // return different, closer addresses.
                    if let Some(speed_check) = speed_check {
                        self.finish_speed_check(ctx, query, speed_check);
                    }

                    if ctx.cfg().prefetch_domain()
                        && let Some(ttl) = ttl
                    {
                        self.prefetch_notify
                            .notify_after(Duration::from_secs(ttl as u64))
                            .await;
                    }
                }
                Ok(lookup)
            }
            Err(err) => Err(err),
        }
    }
}

fn negative_response_ttl(response: &DnsResponse) -> Option<u32> {
    use crate::libdns::proto::op::ResponseCode;
    if !matches!(
        response.response_code(),
        ResponseCode::NoError | ResponseCode::NXDomain
    ) || (response.response_code() == ResponseCode::NoError
        && response
            .answers()
            .iter()
            .any(|r| r.record_type() == response.query().query_type()))
    {
        return None;
    }
    let soa_ttl = response
        .authorities()
        .iter()
        .filter_map(|record| match record.data() {
            RData::SOA(soa) => Some(record.ttl().min(soa.minimum())),
            _ => None,
        })
        .min()?;
    Some(
        response
            .answers()
            .iter()
            .filter(|r| r.record_type() == RecordType::CNAME)
            .fold(soa_ttl, |ttl, record| ttl.min(record.ttl())),
    )
}

// A persisted cache can expire thousands of entries together. Limit both
// concurrency and admission rate so fast refreshes cannot starve live queries
// or fill the router's connection tracking table by cycling UDP source ports.
const MAX_PREFETCH_CONCURRENCY: usize = 16;

/// Returns the earliest retry of a prefetch that failed.
async fn prefetch_domains(
    client: &DnsHandle,
    cache: &DnsCache,
    domains: Vec<(Query, Option<String>)>,
) -> Option<Instant> {
    use futures_util::{StreamExt, stream};

    let earliest_retry = Mutex::new(None::<Instant>);

    let mut batches = stream::iter(domains).chunks(MAX_PREFETCH_CONCURRENCY);
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    while let Some(batch) = batches.next().await {
        interval.tick().await;
        stream::iter(batch)
            .for_each_concurrent(MAX_PREFETCH_CONCURRENCY, |(query, group)| {
                // The entry's upstream group, as C SmartDNS's dns_group_name:
                // not a rule group, whose rules the client's lookup may not
                // have had. Without it a `bind -group` with no domain rule
                // would refresh from the default group.
                let opts = ServerOpts {
                    is_background: true,
                    group,
                    ..Default::default()
                };
                let client = client.with_new_opt(opts);
                let earliest_retry = &earliest_retry;
                async move {
                    let now = Instant::now();
                    client.send(query.clone()).await;
                    if let Some(retry_at) = cache.finish_prefetch(&query, Instant::now()) {
                        let mut earliest = earliest_retry.lock().unwrap();
                        *earliest = Some(earliest.map_or(retry_at, |at| at.min(retry_at)));
                    }
                    debug!(
                        "Prefetch domain {} {}, elapsed {:?}",
                        query.name(),
                        query.query_type(),
                        now.elapsed()
                    );
                }
            })
            .await;
    }
    earliest_retry.into_inner().unwrap()
}

struct DomainPrefetchingNotify {
    notity: Arc<Notify>,
    tick: RwLock<Instant>,
}

impl DomainPrefetchingNotify {
    pub fn new() -> Self {
        Self {
            notity: Default::default(),
            tick: RwLock::new(Instant::now()),
        }
    }

    async fn notify_after(&self, duration: Duration) {
        if duration.is_zero() {
            self.notity.notify_one()
        } else {
            let tick = *self.tick.read().await;
            let now = Instant::now();
            let next_tick = now + duration;
            if tick > now && next_tick > tick {
                debug!(
                    "Domain prefetch check will be performed in {:?}.",
                    tick - now
                );
                return;
            }

            *self.tick.write().await.deref_mut() = next_tick;
            debug!("Domain prefetch check will be performed in {:?}.", duration);
            let notify = self.notity.clone();
            tokio::spawn(async move {
                sleep(duration).await;
                notify.notify_one();
            });
        }
    }
}

impl Deref for DomainPrefetchingNotify {
    type Target = Notify;

    fn deref(&self) -> &Self::Target {
        self.notity.as_ref()
    }
}

/// How long an expired entry no client uses is still prefetched when
/// serve-expired-ttl is unset: C SmartDNS's default with prefetch on.
const DEFAULT_PREFETCH_IDLE_LIFETIME: u64 = 7 * 24 * 3600;
/// serve-expired-ttl 0: C SmartDNS reads it as a year.
const UNLIMITED_PREFETCH_IDLE_LIFETIME: u64 = 365 * 24 * 3600;

/// Prefetch credit of an entry without serve-expired, as C SmartDNS's hitnum:
/// a new entry may be prefetched until its credit runs out, each prefetch
/// spends one, and each client hit adds a step that grows with use.
const PREFETCH_CREDIT_INITIAL: u32 = 3;
const PREFETCH_CREDIT_MAX: u32 = 6000;
const PREFETCH_CREDIT_STEP_MIN: u32 = 3;
const PREFETCH_CREDIT_STEP_MAX: u32 = 6;

/// Maximum TTL as defined in https://tools.ietf.org/html/rfc2181, 2147483647
/// Setting this to a value of 1 day, in seconds
const MAX_TTL: u32 = 86400_u32;

/// An LRU eviction cache specifically for storing DNS records
pub struct DnsCache {
    cache: Arc<Mutex<LruCache<Query, DnsCacheEntry>>>,
    serve_expired: bool,
    expired_ttl: u64,
    expired_reply_ttl: u64,
    memory_limit: usize,
    memory_usage: Arc<AtomicUsize>,
    prefetch_time: u64,
    /// With serve-expired: how long after its last client use an expired
    /// entry is still prefetched; past it the entry is dropped instead.
    /// `None` keeps every entry (tests).
    idle_lifetime: Option<Duration>,
    /// With serve-expired: each entry's prefetch waits an extra share of
    /// this, fixed per name (across restarts too), so a batch refreshed
    /// together does not stay a batch. Zero in tests.
    prefetch_spread: Duration,
}

impl DnsCache {
    fn prefetch_spread_of(&self, query: &Query) -> Duration {
        use std::hash::{Hash, Hasher};
        let spread = self.prefetch_spread.as_secs();
        if !self.serve_expired || spread == 0 {
            return Duration::ZERO;
        }
        // A fixed hasher, not a per-process seed: a restart (and the
        // persisted cache) must not draw new shares and bunch entries again.
        let mut hasher = std::hash::DefaultHasher::new();
        query.hash(&mut hasher);
        Duration::from_secs(hasher.finish() % spread)
    }

    pub fn memory_bytes(&self) -> usize {
        self.memory_usage.load(Ordering::Relaxed)
    }

    pub fn len(&self) -> usize {
        self.cache.lock().unwrap().len()
    }

    pub fn summary_entries(&self) -> Vec<CacheEntrySummary> {
        let now = Instant::now();
        self.cache
            .lock()
            .unwrap()
            .iter()
            .take(1000)
            .map(|(query, entry)| CacheEntrySummary {
                name: query.name().to_ascii(),
                record_type: query.query_type().to_string(),
                ttl: entry.valid_until.saturating_duration_since(now).as_secs(),
                inserted_at: DateTime::<Local>::from(entry.stats.inserted_at).timestamp(),
                rcode: entry.data.response_code().to_string(),
                answers: entry
                    .data
                    .answers()
                    .iter()
                    .chain(entry.data.authorities())
                    .map(|record| record.data().to_string())
                    .collect(),
            })
            .collect()
    }
    fn new(
        cache_size: usize,
        serve_expired: bool,
        expired_ttl: u64,
        expired_reply_ttl: u64,
    ) -> Self {
        let cache = Arc::new(Mutex::new(LruCache::new(
            NonZeroUsize::new(cache_size).unwrap(),
        )));

        Self {
            cache,
            serve_expired,
            expired_ttl,
            expired_reply_ttl,
            memory_limit: 0,
            memory_usage: Arc::new(AtomicUsize::new(0)),
            prefetch_time: 0,
            idle_lifetime: None,
            prefetch_spread: Duration::ZERO,
        }
    }

    fn cache(&self) -> Arc<Mutex<LruCache<Query, DnsCacheEntry>>> {
        self.cache.clone()
    }

    pub fn clear(&self) {
        self.flush(None);
    }

    /// Drops every entry. With `persisted`, the saved copy is emptied too, so
    /// a restart does not bring old answers back.
    pub fn flush(&self, persisted: Option<&Path>) {
        let mut cache = self.cache.lock().unwrap();
        cache.clear();
        self.memory_usage.store(0, Ordering::Relaxed);
        if let Some(path) = persisted {
            cache.persist(path);
        }
    }

    pub fn cached_records(&self) -> Vec<CachedQueryRecord> {
        self.cache
            .lock()
            .unwrap()
            .iter()
            .map(|(query, entry)| CachedQueryRecord {
                name: query.name().clone(),
                query_type: query.query_type(),
                query_class: query.query_class(),
                records: entry.data.records().to_vec().into_boxed_slice(),
                hits: entry.stats.hits,
                last_access: entry.stats.last_access.into(),
            })
            .collect()
    }

    fn insert_response(
        &self,
        response: DnsResponse,
        now: Instant,
        ttl: u32,
        name_server_group: &str,
    ) {
        self.insert_response_from(response, now, ttl, name_server_group, true);
    }

    /// Inserts an answer no client asked for just now (a prefetch, a
    /// serve-expired refresh, a deferred speed check): the entry keeps the
    /// hits and the last use of the one it replaces.
    fn insert_background_response(
        &self,
        response: DnsResponse,
        now: Instant,
        ttl: u32,
        name_server_group: &str,
    ) {
        self.insert_response_from(response, now, ttl, name_server_group, false);
    }

    fn insert_response_from(
        &self,
        response: DnsResponse,
        now: Instant,
        ttl: u32,
        name_server_group: &str,
        by_client: bool,
    ) {
        self.insert_response_when(response, now, ttl, name_server_group, None, by_client);
    }

    /// Inserts only if the entry for the query is still the one
    /// `begin_refresh_entry` marked (`started_from`).
    fn insert_response_if_current(
        &self,
        response: DnsResponse,
        now: Instant,
        ttl: u32,
        name_server_group: &str,
        started_from: Instant,
    ) -> bool {
        self.insert_response_when(
            response,
            now,
            ttl,
            name_server_group,
            Some(started_from),
            false,
        )
    }

    fn insert_response_when(
        &self,
        response: DnsResponse,
        now: Instant,
        ttl: u32,
        name_server_group: &str,
        only_replacing: Option<Instant>,
        by_client: bool,
    ) -> bool {
        // A client that asks again over TCP must not get the same part of the
        // answer from the cache.
        if response.truncated() {
            return false;
        }
        let valid_until = now + Duration::from_secs(ttl as u64);
        let mut lookup = response.with_valid_until(valid_until);
        if lookup.name_server_group() != Some(name_server_group) {
            lookup = lookup.with_name_server_group(name_server_group.to_owned());
        }
        let query = lookup.query().clone();
        let entry = DnsCacheEntry::new(lookup, valid_until);
        {
            // Publish the entry before returning, so the next query can use it.
            let mut cache = self.cache.lock().unwrap();
            // Identity alone: a failed older prefetch may have cleared the
            // mark of this very entry.
            if let Some(started_from) = only_replacing
                && cache
                    .peek(&query)
                    .is_none_or(|entry| entry.valid_until != started_from)
            {
                return false;
            }
            let mut usage = self.memory_usage.load(Ordering::Relaxed);
            // Only a client's lookup makes an entry recently used.
            let previous = if by_client {
                cache.get_mut(&query)
            } else {
                cache.peek_mut(&query)
            };
            if let Some(previous) = previous {
                usage = usage.saturating_sub(previous.memory_usage());
                let mut stats = previous.stats.clone();
                let credit = previous.prefetch_credit;
                *previous = entry;
                stats.inserted_at = previous.stats.inserted_at;
                previous.stats = stats;
                previous.prefetch_credit = credit;
                if by_client {
                    previous.stats.hit();
                    previous.prefetch_credit.hit();
                }
                usage += previous.memory_usage();
            } else {
                // A new entry no client asked for must not evict one a
                // client did: with the cache full, it is not kept.
                if !by_client
                    && (cache.len() >= cache.cap().get()
                        || (self.memory_limit > 0
                            && usage + entry.memory_usage() > self.memory_limit))
                {
                    return false;
                }
                let mut entry = entry;
                if !by_client {
                    // A refresh whose entry was evicted while it ran, or a
                    // lookup of the other family for dual-stack selection:
                    // no client has used it, so it is evicted first and,
                    // unless one does, neither kept nor prefetched.
                    entry.stats.last_access = std::time::UNIX_EPOCH;
                    entry.prefetch_credit = PrefetchCredit::spent();
                }
                usage += entry.memory_usage();
                if let Some((_, evicted)) = cache.push(query.clone(), entry) {
                    usage = usage.saturating_sub(evicted.memory_usage());
                }
                if !by_client {
                    cache.demote(&query);
                }
            }
            while self.memory_limit > 0 && usage > self.memory_limit {
                if let Some((_, entry)) = cache.pop_lru() {
                    usage = usage.saturating_sub(entry.memory_usage());
                } else {
                    break;
                }
            }
            self.memory_usage.store(usage, Ordering::Relaxed);
        }
        true
    }

    /// Based on the query, see if there are any records available
    fn get(&self, query: &Query, now: Instant) -> Option<(DnsResponse, CacheStatus)> {
        self.get_usable(query, now, None, true)
    }

    /// As `get`, for an answer of `group` (any when `None`), and an expired
    /// one only with `allow_expired`. Any other is not returned, so the
    /// lookup that goes upstream instead does not count as a hit.
    fn get_usable(
        &self,
        query: &Query,
        now: Instant,
        group: Option<&str>,
        allow_expired: bool,
    ) -> Option<(DnsResponse, CacheStatus)> {
        let mut cache = self.cache.lock().unwrap();

        // Look before promoting: an answer not returned is not a use.
        let value = cache.peek(query)?;
        if !value.is_current(now)
            && (negative_response_ttl(&value.data).is_some()
                || !self.serve_expired
                || (self.expired_ttl > 0
                    && now.duration_since(value.valid_until)
                        > Duration::from_secs(self.expired_ttl)))
        {
            let removed = cache.pop(query).unwrap();
            self.memory_usage
                .fetch_sub(removed.memory_usage(), Ordering::Relaxed);
            return None;
        }
        if group.is_some_and(|group| value.data.name_server_group() != Some(group))
            || (!allow_expired && !value.is_current(now))
        {
            return None;
        }
        let value = cache.get_mut(query)?;

        value.stats.hit();
        value.prefetch_credit.hit();
        let (ttl, status) = if value.is_current(now) {
            (value.ttl(now).as_secs() as u32, CacheStatus::Valid)
        } else {
            (self.expired_reply_ttl as u32, CacheStatus::Expired)
        };
        let repeated_ttl = value.reply_ttl.replace(ttl) == Some(ttl);
        if repeated_ttl && let Some(reply) = &value.ttl_reply {
            return Some((reply.response.clone(), status));
        }

        let mut res = {
            let mut res = value.data.clone();

            // For CNAME query, the cached response might only contain A/AAAA records
            // with the final name of the CNAME chain. If so, we should rewrite
            // the record names to match the original query name.
            // We detect this by checking if there are no CNAME records in the
            // response, all records are IP records, and there are records with a
            // name different from the query name.
            let has_cname = res
                .answers()
                .iter()
                .any(|r| r.record_type() == RecordType::CNAME);

            let all_ip_records = !res.answers().is_empty()
                && res.answers().iter().all(|r| r.record_type().is_ip_addr());

            if !has_cname
                && all_ip_records
                && res.answers().iter().any(|r| r.name() != query.name())
            {
                let query_name = query.name().clone();
                for record in res.answers_mut() {
                    record.set_name(query_name.clone());
                }
            }

            res.set_max_ttl(ttl);
            res
        };

        // Keep an adjusted response only after repeated hits at the same TTL.
        // Sparse traffic retains no extra message; the original remains intact
        // for persistence and stale replies.
        let previous = value
            .ttl_reply
            .as_ref()
            .map_or(0, |reply| reply.memory_usage);
        let mut total = self.memory_usage.load(Ordering::Relaxed) - previous;
        value.memory_usage -= previous;
        value.ttl_reply = None;
        if repeated_ttl {
            res.prepare_wire();
            let memory_usage =
                DnsCacheEntry::response_memory(&res) + std::mem::size_of::<TtlReply>();
            if self.memory_limit == 0 || total + memory_usage <= self.memory_limit {
                value.memory_usage += memory_usage;
                total += memory_usage;
                value.ttl_reply = Some(Box::new(TtlReply {
                    response: res.clone(),
                    memory_usage,
                }));
            }
        }
        self.memory_usage.store(total, Ordering::Relaxed);
        Some((res, status))
    }

    /// Returns when a failed prefetch is due again, so the scheduler wakes
    /// for it.
    fn finish_prefetch(&self, query: &Query, now: Instant) -> Option<Instant> {
        let mut cache = self.cache.lock().unwrap();
        if let Some(entry) = cache.peek_mut(query)
            && entry.is_in_prefetching
        {
            // Successful insertion already resets the flag. Failed refreshes
            // must become eligible again without continuously retrying.
            entry.is_in_prefetching = false;
            if !self.serve_expired && !entry.prefetch_credit.allows_prefetch() {
                // That was its last prefetch: no retry, it goes once expired.
                entry.retry_prefetch_at = None;
                return Some(entry.valid_until.max(now));
            }
            let retry_at = now + Duration::from_secs(self.prefetch_time.max(1));
            entry.retry_prefetch_at = Some(retry_at);
            return Some(retry_at);
        }
        None
    }

    /// Marks an entry as being refreshed. Returns false when the entry is
    /// missing or a refresh or prefetch is already running for it.
    fn begin_refresh(&self, query: &Query) -> bool {
        self.begin_refresh_entry(query).is_some()
    }

    /// As `begin_refresh`, and identifies the marked entry (by its expiry,
    /// which each insertion sets) for `insert_response_if_current` and
    /// `end_refresh_if_current`.
    fn begin_refresh_entry(&self, query: &Query) -> Option<Instant> {
        let mut cache = self.cache.lock().unwrap();
        match cache.peek_mut(query) {
            Some(entry) if !entry.is_in_prefetching => {
                entry.is_in_prefetching = true;
                Some(entry.valid_until)
            }
            _ => None,
        }
    }

    /// Marks an expired entry as being refreshed for expired hits (prefer-ip).
    /// The mark is its own, apart from prefetch and deferred selections, so
    /// their refreshes neither block nor end it. Returns the entry's identity,
    /// or `None` when one is already running for this entry.
    fn begin_expired_refresh(&self, query: &Query) -> Option<Instant> {
        let mut cache = self.cache.lock().unwrap();
        match cache.peek_mut(query) {
            Some(entry) if !entry.is_expired_refreshing => {
                entry.is_expired_refreshing = true;
                Some(entry.valid_until)
            }
            _ => None,
        }
    }

    /// Releases the mark of `begin_expired_refresh`, if the entry is still
    /// the one marked: a newer entry starts without it.
    fn end_expired_refresh(&self, query: &Query, started_from: Instant) {
        let mut cache = self.cache.lock().unwrap();
        if let Some(entry) = cache.peek_mut(query)
            && entry.valid_until == started_from
        {
            entry.is_expired_refreshing = false;
        }
    }

    /// Releases the mark only if the entry is still the one marked.
    fn end_refresh_if_current(&self, query: &Query, started_from: Instant) {
        let mut cache = self.cache.lock().unwrap();
        if let Some(entry) = cache.peek_mut(query)
            && entry.valid_until == started_from
        {
            entry.is_in_prefetching = false;
        }
    }

    /// Releases the mark set by `begin_refresh`. A successful refresh has
    /// already replaced the entry, so this only matters after a failure, and
    /// unlike `finish_prefetch` it does not delay the next prefetch.
    fn end_refresh(&self, query: &Query) {
        let mut cache = self.cache.lock().unwrap();
        if let Some(entry) = cache.peek_mut(query) {
            entry.is_in_prefetching = false;
        }
    }

    fn get_expired(
        &self,
        now: Instant,
        seconds_ahead: Option<u64>,
    ) -> (Vec<(Query, Option<String>)>, Duration) {
        let mut cache = self.cache.lock().unwrap();
        let mut most_recent = Duration::from_secs(MAX_TTL as u64);

        if !cache.is_empty() {
            let mut expired = vec![];
            let mut idle = vec![];
            let delay = if self.serve_expired {
                Duration::from_secs(self.prefetch_time)
            } else {
                Duration::ZERO
            };
            let check_time = now + Duration::from_secs(seconds_ahead.unwrap_or(5)); // 5 seconds ahead
            let wall_now = std::time::SystemTime::now();

            for (query, entry) in cache.iter_mut() {
                if negative_response_ttl(&entry.data).is_some() {
                    continue;
                }
                if entry.is_in_prefetching {
                    continue;
                }
                if let Some(retry_at) = entry.retry_prefetch_at
                    && retry_at > now
                {
                    most_recent = most_recent.min(retry_at.duration_since(now));
                    continue;
                }
                // only prefetch query type ip addr
                if !query.query_type().is_ip_addr() {
                    continue;
                }

                // Entries refreshed in one batch would come due together
                // again, every time: each waits its own share of the spread.
                let due = entry.valid_until + delay + self.prefetch_spread_of(query);
                if check_time <= due {
                    most_recent = most_recent.min(due - check_time);
                    continue;
                }

                // A prefetch is no client's use. Without one for long, the
                // entry goes instead of being refreshed forever (after C
                // SmartDNS: serve-expired-ttl, and hitnum without
                // serve-expired).
                let keep = if self.serve_expired {
                    self.idle_lifetime.is_none_or(|lifetime| {
                        wall_now
                            .duration_since(entry.stats.last_access)
                            .unwrap_or_default()
                            < lifetime
                    })
                } else {
                    entry.prefetch_credit.allows_prefetch()
                };
                if !keep {
                    // A prefetch starts a little early; dropping waits for
                    // the entry to expire, so it still answers until then.
                    if entry.is_current(now) {
                        most_recent = most_recent.min(entry.ttl(now));
                    } else {
                        idle.push(query.to_owned());
                    }
                    continue;
                }
                if !self.serve_expired {
                    entry.prefetch_credit.spend();
                }

                entry.is_in_prefetching = true;

                expired.push((
                    query.to_owned(),
                    entry.stats.hits,
                    entry.data.name_server_group().map(String::from),
                ));
            }
            for query in idle {
                if let Some(removed) = cache.pop(&query) {
                    self.memory_usage
                        .fetch_sub(removed.memory_usage(), Ordering::Relaxed);
                }
            }
            drop(cache);

            expired.sort_by_key(|(_, hits, _)| std::cmp::Reverse(*hits));

            (
                expired.into_iter().map(|(q, _, g)| (q, g)).collect(),
                most_recent,
            )
        } else {
            (Vec::with_capacity(0), most_recent)
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum CacheStatus {
    Valid,
    Expired,
}

#[derive(Deserialize, Serialize)]
pub struct CachedQueryRecord {
    name: Name,
    hits: usize,
    last_access: DateTime<Local>,
    query_type: RecordType,
    query_class: DNSClass,
    records: Box<[Record]>,
}

#[derive(Serialize)]
pub struct CacheEntrySummary {
    pub name: String,
    pub record_type: String,
    pub ttl: u64,
    pub inserted_at: i64,
    pub rcode: String,
    pub answers: Vec<String>,
}

#[derive(Clone)]
struct DnsCacheEntry {
    data: DnsResponse,
    memory_usage: usize,
    valid_until: Instant,
    is_in_prefetching: bool,
    /// A serve-expired refresh that expired hits share (prefer-ip).
    is_expired_refreshing: bool,
    retry_prefetch_at: Option<Instant>,
    stats: DnsCacheStats,
    prefetch_credit: PrefetchCredit,
    reply_ttl: Option<u32>,
    ttl_reply: Option<Box<TtlReply>>,
}

/// See `PREFETCH_CREDIT_INITIAL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PrefetchCredit {
    credit: u32,
    step: u32,
}

impl Default for PrefetchCredit {
    fn default() -> Self {
        Self {
            credit: PREFETCH_CREDIT_INITIAL,
            step: PREFETCH_CREDIT_STEP_MIN,
        }
    }
}

impl PrefetchCredit {
    fn hit(&mut self) {
        self.credit = (self.credit + self.step).min(PREFETCH_CREDIT_MAX);
        self.step = (self.step + 1).min(PREFETCH_CREDIT_STEP_MAX);
    }

    /// No prefetch left: the entry goes when it expires.
    fn spent() -> Self {
        Self {
            credit: 1,
            ..Self::default()
        }
    }

    /// Whether a prefetch may spend a credit and leave one: C SmartDNS drops
    /// the entry when the decrement reaches zero.
    fn allows_prefetch(&self) -> bool {
        self.credit > 1
    }

    fn spend(&mut self) {
        self.credit = self.credit.saturating_sub(1);
        self.step = self.step.saturating_sub(1).max(PREFETCH_CREDIT_STEP_MIN);
    }
}

#[derive(Clone)]
struct TtlReply {
    response: DnsResponse,
    memory_usage: usize,
}

impl DnsCacheEntry {
    fn memory_usage(&self) -> usize {
        self.memory_usage
    }

    fn measure_memory(data: &DnsResponse) -> usize {
        Self::response_memory(data)
            + std::mem::size_of::<Self>()
            + std::mem::size_of::<Query>()
            + data.query().name().len()
    }

    fn response_memory(data: &DnsResponse) -> usize {
        // Charge the DNS payload plus decoded records, questions, and message storage.
        let records = data.answers().len() + data.authorities().len() + data.additionals().len();
        data.wire_len()
            .unwrap_or_else(|| data.to_vec().map(|wire| wire.len()).unwrap_or(0))
            + records * std::mem::size_of::<Record>()
            + std::mem::size_of::<Message>()
            + 2 * std::mem::size_of::<usize>()
            + std::mem::size_of_val(data.queries())
            + data.name_server_group().map(str::len).unwrap_or(0)
            + data.prepared_wire_memory()
    }
}

impl DnsCacheEntry {
    fn new(data: DnsResponse, valid_until: Instant) -> Self {
        Self {
            memory_usage: Self::measure_memory(&data),
            data,
            valid_until,
            is_in_prefetching: false,
            is_expired_refreshing: false,
            retry_prefetch_at: None,
            stats: DnsCacheStats::new(),
            prefetch_credit: PrefetchCredit::default(),
            reply_ttl: None,
            ttl_reply: None,
        }
    }

    fn set_valid_until(&mut self, valid_until: Instant) {
        self.valid_until = valid_until;
    }

    /// Returns true if this set of ips is still valid
    fn is_current(&self, now: Instant) -> bool {
        now <= self.valid_until
    }

    /// Returns the ttl as a Duration of time remaining.
    fn ttl(&self, now: Instant) -> Duration {
        self.valid_until.saturating_duration_since(now)
    }
}

#[derive(Clone)]
struct DnsCacheStats {
    inserted_at: std::time::SystemTime,
    /// The number of lookups that have been performed
    hits: usize,
    last_access: std::time::SystemTime,
}

impl DnsCacheStats {
    fn new() -> Self {
        let now = std::time::SystemTime::now();
        Self {
            inserted_at: now,
            hits: 0,
            last_access: now,
        }
    }

    fn hit(&mut self) {
        self.hits += 1;
        self.last_access = std::time::SystemTime::now();
    }
}

use crate::libdns::proto::serialize::binary::{
    BinDecodable, BinDecoder, BinEncodable, BinEncoder, DecodeError,
};

impl BinEncodable for DnsCacheEntry {
    fn emit(&self, encoder: &mut BinEncoder<'_>) -> Result<(), ProtoError> {
        let res = &self.data;

        // message
        encoder.emit_u8(1)?;
        res.deref().emit(encoder)?;

        // valid_until
        encoder.emit_u8(5)?;
        let now = Instant::now();
        let wall_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let expires = if self.valid_until > now {
            wall_now.saturating_add((self.valid_until - now).as_secs())
        } else {
            wall_now.saturating_sub((now - self.valid_until).as_secs())
        };
        encoder.emit_u32((expires >> 32) as u32)?;
        encoder.emit_u32(expires as u32)?;

        // group_name
        encoder.emit_u8(3)?;
        if let Some(group_name) = res.name_server_group().map(|n| n.as_bytes()) {
            encoder.emit_u16(group_name.len() as u16)?;
            encoder.emit_vec(group_name)?;
        } else {
            encoder.emit_u16(0)?;
        }

        // hits
        encoder.emit_u8(6)?;
        let (kind, micros) = match res.probe_result() {
            ProbeResult::Unchecked => (0, 0),
            ProbeResult::Failed => (1, 0),
            ProbeResult::Measured(duration) => {
                (2, duration.as_micros().min(u32::MAX as u128) as u32)
            }
        };
        encoder.emit_u8(kind)?;
        encoder.emit_u32(micros)?;
        // last client use, so a restart does not make idle entries look used
        encoder.emit_u8(7)?;
        let last_access = self
            .stats
            .last_access
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        encoder.emit_u32((last_access >> 32) as u32)?;
        encoder.emit_u32(last_access as u32)?;
        // prefetch credit (without serve-expired), so a restart does not
        // grant an unused entry new prefetches
        encoder.emit_u8(8)?;
        encoder.emit_u32(self.prefetch_credit.credit)?;
        encoder.emit_u8(self.prefetch_credit.step as u8)?;
        encoder.emit_u8(4)?;
        encoder.emit_u32(self.stats.hits as u32)?;
        Ok(())
    }
}

impl<'r> BinDecodable<'r> for DnsCacheEntry {
    fn read(decoder: &mut BinDecoder<'r>) -> Result<Self, ProtoError> {
        // message
        if !decoder.read_u8()?.verify(|v| *v == 1).is_valid() {
            return Err(DecodeError::InsufficientBytes.into());
        }
        let message = Message::read(decoder)?;

        // valid_until
        let valid_until = match decoder.read_u8()?.unverified() {
            // Existing cache files store a relative remaining TTL.
            2 => Instant::now() + Duration::from_secs(decoder.read_u32()?.unverified() as u64),
            5 => {
                let expires = ((decoder.read_u32()?.unverified() as u64) << 32)
                    | decoder.read_u32()?.unverified() as u64;
                let wall_now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let now = Instant::now();
                if expires > wall_now {
                    now + Duration::from_secs(expires - wall_now)
                } else {
                    now.checked_sub(Duration::from_secs(wall_now - expires))
                        .unwrap_or(now)
                }
            }
            _ => return Err(DecodeError::InsufficientBytes.into()),
        };

        // group_name
        if !decoder.read_u8()?.verify(|v| *v == 3).is_valid() {
            return Err(DecodeError::InsufficientBytes.into());
        }
        let group_name = {
            let name_len = decoder.read_u16()?.unverified();
            if name_len > 0 {
                let name_bytes = decoder.read_slice(name_len as usize)?.unverified();
                String::from_utf8(name_bytes.to_vec()).ok()
            } else {
                None
            }
        };

        // hits
        let mut field = decoder.read_u8()?.unverified();
        let mut probe = ProbeResult::Unchecked;
        if field == 6 {
            let kind = decoder.read_u8()?.unverified();
            let micros = decoder.read_u32()?.unverified();
            probe = match kind {
                0 => ProbeResult::Unchecked,
                1 => ProbeResult::Failed,
                2 => ProbeResult::Measured(Duration::from_micros(micros as u64)),
                _ => return Err(DecodeError::InsufficientBytes.into()),
            };
            field = decoder.read_u8()?.unverified();
        }
        let mut last_access = None;
        if field == 7 {
            let secs = ((decoder.read_u32()?.unverified() as u64) << 32)
                | decoder.read_u32()?.unverified() as u64;
            // A clock that went back leaves the entry as used now.
            last_access = Some(
                (std::time::UNIX_EPOCH + Duration::from_secs(secs))
                    .min(std::time::SystemTime::now()),
            );
            field = decoder.read_u8()?.unverified();
        }
        let mut prefetch_credit = None;
        if field == 8 {
            let credit = decoder.read_u32()?.unverified().min(PREFETCH_CREDIT_MAX);
            let step = (decoder.read_u8()?.unverified() as u32)
                .clamp(PREFETCH_CREDIT_STEP_MIN, PREFETCH_CREDIT_STEP_MAX);
            prefetch_credit = Some(PrefetchCredit { credit, step });
            field = decoder.read_u8()?.unverified();
        }
        if field != 4 {
            return Err(DecodeError::InsufficientBytes.into());
        }
        let hits = decoder.read_u32()?.unverified();

        // construct the response
        let mut res: DnsResponse = message.into();
        res = res.with_valid_until(valid_until).with_probe_result(probe);
        if let Some(g) = group_name {
            res = res.with_name_server_group(g);
        }
        let mut entry = DnsCacheEntry::new(res, valid_until);
        entry.stats.hits = hits as usize;
        if let Some(last_access) = last_access {
            entry.stats.last_access = last_access;
        }
        if let Some(prefetch_credit) = prefetch_credit {
            entry.prefetch_credit = prefetch_credit;
        }

        Ok(entry)
    }
}

impl DnsCacheEntry {
    fn serialize_many<'a>(
        entries: impl Iterator<Item = &'a DnsCacheEntry>,
        writer: &mut impl std::io::Write,
    ) -> Result<(), ProtoError> {
        let mut buf = vec![];

        for entry in entries {
            buf.truncate(0);
            let mut encoder = BinEncoder::new(&mut buf);
            if (*entry).emit(&mut encoder).is_ok() {
                let _ = writer.write_all(&buf);
            }
        }
        Ok(())
    }

    fn deserialize_many(data: &[u8]) -> Result<Vec<DnsCacheEntry>, ProtoError> {
        let mut entries = vec![];
        let mut offset = 0;

        while offset < data.len() {
            let mut decoder = BinDecoder::new(&data[offset..]);
            entries.push(DnsCacheEntry::read(&mut decoder)?);
            offset += decoder.index();
        }

        Ok(entries)
    }
}

trait PersistCache {
    fn persist<P: AsRef<Path>>(&self, path: P);

    fn load<P: AsRef<Path>>(&mut self, path: P);
}

impl PersistCache for LruCache<Query, DnsCacheEntry> {
    fn persist<P: AsRef<Path>>(&self, path: P) {
        let path = path.as_ref();
        let cache_to_file = || {
            let mut file = File::options()
                .create(true)
                .truncate(true)
                .write(true)
                .open(path)?;
            let entries = self.iter().map(|(_, entry)| entry);
            DnsCacheEntry::serialize_many(entries, &mut file)
        };

        match cache_to_file() {
            Ok(_) => info!("save DNS cache to file {:?} successfully.", path),
            Err(err) => error!("failed to save DNS cache to file {}", err),
        }
    }

    fn load<P: AsRef<Path>>(&mut self, path: P) {
        let path = path.as_ref();
        info!("reading DNS cache from file: {:?}", path);
        let now = Instant::now();

        let read_from_cache_file = || {
            let mut file = File::options().read(true).open(path)?;
            let mut data = vec![];
            file.read_to_end(&mut data)?;

            DnsCacheEntry::deserialize_many(&data)
        };

        match read_from_cache_file() {
            Ok(entries) => {
                let count = entries.len();
                let cache = self;
                // Saved most recently used first: put the least recent first.
                for entry in entries.into_iter().rev() {
                    let query = entry.data.query().clone();
                    cache.put(query, entry);
                }
                info!(
                    "DNS cache {} records loaded, elapsed {:?}",
                    count,
                    now.elapsed()
                );
            }
            Err(err) => error!("failed to read DNS cache file {:?} {}", path, err),
        }
    }
}

#[cfg(test)]
mod tests {

    use rr::rdata::{A, CNAME};
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn test_c_compat_negative_cache_keeps_soa_and_expires() {
        use crate::dns_mw::DnsMockMiddleware;
        use crate::libdns::proto::{op::ResponseCode, rr::rdata::SOA};
        for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
            let cfg = Arc::new(RuntimeConfig::default());
            let (_, handle) = DnsHandle::mock();
            let middleware = DnsCacheMiddleware::new(&cfg, handle);
            let cache = middleware.cache().clone();
            let query = Query::query("negative.example.".parse().unwrap(), RecordType::AAAA);
            let mut negative = DnsResponse::new_with_max_ttl(query.clone(), []);
            negative.set_response_code(code);
            negative.add_authority(Record::from_rdata(
                "example.".parse().unwrap(),
                60,
                RData::SOA(SOA::new(
                    "ns.example.".parse().unwrap(),
                    "hostmaster.example.".parse().unwrap(),
                    1,
                    60,
                    60,
                    3600,
                    30,
                )),
            ));
            let handler = DnsMockMiddleware::mock(middleware)
                .with_result(query.clone(), Ok(negative))
                .build(cfg);
            handler
                .lookup(query.name().clone(), RecordType::AAAA)
                .await
                .unwrap();
            let response = handler
                .lookup(query.name().clone(), RecordType::AAAA)
                .await
                .unwrap();
            assert_eq!(response.response_code(), code);
            assert_eq!(response.name_server_group(), Some("default"));
            assert!(response.answers().is_empty());
            assert_eq!(response.authorities()[0].record_type(), RecordType::SOA);
            assert!(response.authorities()[0].ttl() <= 30);
            let deadline = cache.cache.lock().unwrap().get(&query).unwrap().valid_until;
            let cached = cache
                .get(&query, deadline - Duration::from_secs(1))
                .unwrap()
                .0;
            assert_eq!(cached.authorities()[0].ttl(), 1);
            assert!(
                cache
                    .get(&query, deadline + Duration::from_secs(1))
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn test_c_compat_memory_budget_evicts_oldest_entries() {
        let mut cache = DnsCache::new(100, true, 0, 5);
        let now = Instant::now();
        let q1 = Query::query("one.example.".parse().unwrap(), RecordType::A);
        let q2 = Query::query("two.example.".parse().unwrap(), RecordType::A);
        cache.insert_response(
            DnsResponse::new_with_max_ttl(
                q1.clone(),
                [Record::from_rdata(
                    q1.name().clone(),
                    60,
                    RData::A("192.0.2.1".parse().unwrap()),
                )],
            ),
            now,
            60,
            "default",
        );
        cache.memory_limit = cache.memory_usage.load(Ordering::Relaxed);
        cache.insert_response(
            DnsResponse::new_with_max_ttl(
                q2.clone(),
                [Record::from_rdata(
                    q2.name().clone(),
                    60,
                    RData::A("192.0.2.2".parse().unwrap()),
                )],
            ),
            now,
            60,
            "default",
        );
        assert!(cache.get(&q1, now).is_none());
        assert_eq!(
            cache.get(&q2, now).unwrap().0.ip_addrs(),
            vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
        assert!(cache.memory_usage.load(Ordering::Relaxed) <= cache.memory_limit);
        cache.clear();
        assert_eq!(cache.memory_usage.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn ttl_replies_preserve_records_expiry_and_the_memory_budget() {
        let query = Query::query("ttl.example.".parse().unwrap(), RecordType::A);
        let response = DnsResponse::new_with_max_ttl(
            query.clone(),
            [Record::from_rdata(
                query.name().clone(),
                30,
                RData::A("192.0.2.1".parse().unwrap()),
            )],
        );
        let now = Instant::now();
        let mut cache = DnsCache::new(4, true, 30, 5);
        cache.insert_response(response.clone(), now, 30, "default");
        let original_memory = cache.memory_bytes();
        let (mut first, _) = cache.get(&query, now + Duration::from_millis(100)).unwrap();
        assert_eq!(first.answers()[0].ttl(), 29);
        first.set_new_ttl(1);
        assert_eq!(cache.memory_bytes(), original_memory);
        cache.get(&query, now + Duration::from_millis(200)).unwrap();
        let memory = cache.memory_bytes();
        let (second, _) = cache.get(&query, now + Duration::from_millis(900)).unwrap();
        assert_eq!(second.answers()[0].ttl(), 29);
        assert_eq!(
            second.ip_addrs(),
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(cache.memory_bytes(), memory);
        cache
            .get(&query, now + Duration::from_millis(1100))
            .unwrap();
        assert_eq!(cache.memory_bytes(), original_memory);
        assert_eq!(
            cache
                .get(&query, now + Duration::from_secs(30))
                .unwrap()
                .0
                .answers()[0]
                .ttl(),
            0
        );
        let (stale, status) = cache.get(&query, now + Duration::from_secs(31)).unwrap();
        assert!(matches!(status, CacheStatus::Expired));
        assert_eq!(stale.answers()[0].ttl(), 5);
        assert_eq!(cache.cached_records()[0].records[0].ttl(), 30);

        cache.clear();
        cache.insert_response(response, now, 30, "default");
        cache.memory_limit = cache.memory_bytes();
        cache.get(&query, now + Duration::from_millis(100)).unwrap();
        let (reply, _) = cache.get(&query, now + Duration::from_millis(900)).unwrap();
        assert_eq!(reply.answers()[0].ttl(), 29);
        assert_eq!(cache.memory_bytes(), cache.memory_limit);
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test]
    async fn test_memory_accounting_updates_on_replacement_and_expiry() {
        use crate::libdns::proto::rr::rdata::TXT;
        let cache = DnsCache::new(10, false, 0, 0);
        let now = Instant::now();
        let query = Query::query("memory.example.".parse().unwrap(), RecordType::TXT);
        for text in ["short".to_owned(), "longer".repeat(32)] {
            let response = DnsResponse::from_rdata(query.clone(), RData::TXT(TXT::new(vec![text])));
            let expected = response.clone().with_name_server_group("default".into());
            cache.insert_response(response, now, 1, "default");
            assert_eq!(cache.len(), 1);
            assert_eq!(
                cache.memory_bytes(),
                DnsCacheEntry::measure_memory(&expected)
            );
            assert_eq!(
                cache.get(&query, now).unwrap().0.answers(),
                expected.answers()
            );
        }
        assert!(cache.get(&query, now + Duration::from_secs(2)).is_none());
        assert_eq!(cache.memory_bytes(), 0);
    }

    #[tokio::test]
    async fn test_query_stale_cache_policy_is_kept_on_upstream_failure() {
        use crate::dns_mw::DnsMockMiddleware;
        for policy in [
            "serve-expired no",
            "domain-rule /expired.example/ -no-serve-expired",
            "serve-expired-ttl 2",
        ] {
            let cfg = Arc::new(
                RuntimeConfig::builder()
                    .with("serve-expired yes")
                    .with("prefetch-domain no")
                    .with("cache-persist no")
                    .with(policy)
                    .build()
                    .unwrap(),
            );
            let (mut background_rx, background_handle) = DnsHandle::mock();
            let cache_middleware = DnsCacheMiddleware::new(&cfg, background_handle);
            let query = Query::query("expired.example.".parse().unwrap(), RecordType::A);
            let record = Record::from_rdata(
                query.name().clone(),
                30,
                RData::A("192.0.2.1".parse().unwrap()),
            );
            cache_middleware.cache().insert_response(
                DnsResponse::new_with_max_ttl(query.clone(), [record]),
                Instant::now() - Duration::from_secs(40),
                30,
                "default",
            );
            let error = DnsError::no_records_found(query.clone(), 1);
            let handler = DnsMockMiddleware::mock(cache_middleware)
                .with_result(query.clone(), Err(error.clone()))
                .build(cfg);
            assert_eq!(
                handler
                    .lookup(query.name().clone(), RecordType::A)
                    .await
                    .unwrap_err(),
                error,
                "{policy}"
            );
            assert!(background_rx.try_recv().is_err(), "{policy}");
        }
    }

    #[tokio::test]
    async fn test_query_stale_cache_age_limit_and_unlimited_default() {
        let query = Query::query("expired.example.".parse().unwrap(), RecordType::A);
        let record = Record::from_rdata(
            query.name().clone(),
            30,
            RData::A("192.0.2.1".parse().unwrap()),
        );
        let now = Instant::now();
        for (limit, age, allowed) in [(2, 32, true), (2, 33, false), (0, 86400, true)] {
            let cache = DnsCache::new(10, true, limit, 5);
            cache.insert_response(
                DnsResponse::new_with_max_ttl(query.clone(), [record.clone()]),
                now,
                30,
                "default",
            );
            let response = cache.get(&query, now + Duration::from_secs(age));
            if allowed {
                let (response, status) = response.unwrap();
                assert!(matches!(status, CacheStatus::Expired));
                assert_eq!(
                    response.records(),
                    &[Record::from_rdata(
                        query.name().clone(),
                        5,
                        record.data().clone()
                    )]
                );
            } else {
                assert!(response.is_none());
            }
        }
    }

    struct CountingUpstream {
        queries: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Middleware<DnsContext, DnsRequest, DnsResponse, DnsError> for CountingUpstream {
        async fn handle(
            &self,
            _ctx: &mut DnsContext,
            req: &DnsRequest,
            _next: Next<'_, DnsContext, DnsRequest, DnsResponse, DnsError>,
        ) -> Result<DnsResponse, DnsError> {
            self.queries.fetch_add(1, Ordering::SeqCst);

            let query = req.query().original().clone();
            let record = Record::from_rdata(
                query.name().clone(),
                600,
                RData::A("192.0.2.1".parse().unwrap()),
            );
            Ok(DnsResponse::new_with_max_ttl(query, vec![record]))
        }
    }

    fn create_lookup(name: &str, data: RData, ttl: u64) -> DnsCacheEntry {
        let name: Name = name.parse().unwrap();
        let ttl = Duration::from_secs(ttl);
        let query = Query::query(name.clone(), data.record_type());
        let records = vec![Record::from_rdata(name, ttl.as_secs() as u32, data)];
        let valid_until = Instant::now() + ttl;
        DnsCacheEntry::new(
            DnsResponse::new_with_deadline(query, records, valid_until),
            valid_until,
        )
    }

    #[test]
    fn test_lookup_serde() {
        let lookups = [
            create_lookup(
                "abc.exmample.com.",
                RData::A("127.0.0.1".parse().unwrap()),
                30,
            ),
            create_lookup("xyz.exmample.com.", RData::AAAA("::1".parse().unwrap()), 38),
        ];

        let mut data = vec![];
        DnsCacheEntry::serialize_many(lookups.iter(), &mut data).unwrap();
        let lookup2 = DnsCacheEntry::deserialize_many(&data).unwrap();

        assert_eq!(lookup2.len(), lookups.len());

        assert_eq!(&lookups[0].data, &lookup2[0].data);
        assert_eq!(&lookups[1].data, &lookup2[1].data);
    }

    #[test]
    fn test_persist_retains_stale_age_and_probe_result() {
        let mut entry = create_lookup("stale.example.", RData::A("192.0.2.1".parse().unwrap()), 60);
        entry.valid_until = Instant::now() - Duration::from_secs(300);
        entry.data = entry
            .data
            .with_probe_result(ProbeResult::Measured(Duration::from_micros(12345)));
        let mut data = vec![];
        DnsCacheEntry::serialize_many(std::iter::once(&entry), &mut data).unwrap();
        let restored = DnsCacheEntry::deserialize_many(&data).unwrap();
        assert!(Instant::now().duration_since(restored[0].valid_until) >= Duration::from_secs(299));
        assert_eq!(restored[0].data.probe_result(), entry.data.probe_result());
    }

    #[tokio::test]
    async fn test_cache_persist() {
        let lookup1 = create_lookup(
            "abc.exmample.com.",
            RData::A("127.0.0.1".parse().unwrap()),
            3000,
        );
        let lookup2 = create_lookup(
            "xyz.exmample.com.",
            RData::AAAA("::1".parse().unwrap()),
            3000,
        );

        let cache = DnsCache::new(10, true, 30, 5);

        let now = Instant::now();

        cache.insert_response(
            lookup1.data.clone(),
            now,
            lookup1.data.min_ttl().unwrap(),
            "default",
        );

        cache.insert_response(
            lookup2.data.clone(),
            now,
            lookup2.data.min_ttl().unwrap(),
            "default",
        );

        assert!(cache.get(lookup1.data.query(), now).is_some());

        {
            let lru_cache = cache.cache();
            let mut lru_cache = lru_cache.lock().unwrap();
            assert_eq!(lru_cache.len(), 2);

            lru_cache.persist("./logs/smartdns-test.cache");

            assert!(lru_cache.get(lookup1.data.query()).is_some());

            lru_cache.clear();

            assert_eq!(lru_cache.len(), 0);

            lru_cache.load("./logs/smartdns-test.cache");

            assert_eq!(lru_cache.len(), 2);

            assert!(
                lru_cache
                    .iter()
                    .map(|(q, _)| q)
                    .any(|q| q == lookup1.data.query())
            );
            assert!(
                lru_cache
                    .iter()
                    .map(|(q, _)| q)
                    .any(|q| q == lookup2.data.query())
            );

            assert!(lru_cache.contains(lookup1.data.query()));
            assert!(lru_cache.contains(lookup2.data.query()));
        };

        let res = cache.get(lookup1.data.query(), now);

        assert!(res.is_some());

        let (lookup, _) = res.unwrap();

        assert_eq!(lookup.query(), lookup1.data.query());
        assert_eq!(lookup.records(), lookup1.data.records());
    }

    #[tokio::test]
    async fn test_cache_record_ordering() {
        let query = Query::query("www.vscode-unpkg.net.".parse().unwrap(), RecordType::A);
        let records = [
            Record::from_rdata(
                "www.vscode-unpkg.net.".parse().unwrap(),
                2028,
                RData::CNAME(CNAME(
                    "vscode-unpkg-gvgaavacadd3anb4.z01.azurefd.net."
                        .parse()
                        .unwrap(),
                )),
            ),
            Record::from_rdata(
                "vscode-unpkg-gvgaavacadd3anb4.z01.azurefd.net."
                    .parse()
                    .unwrap(),
                2,
                RData::CNAME(CNAME(
                    "star-azurefd-prod.trafficmanager.net.".parse().unwrap(),
                )),
            ),
            Record::from_rdata(
                "star-azurefd-prod.trafficmanager.net.".parse().unwrap(),
                32,
                RData::CNAME(CNAME(
                    "shed.dual-low.s-part-0031.t-0009.t-msedge.net."
                        .parse()
                        .unwrap(),
                )),
            ),
            Record::from_rdata(
                "shed.dual-low.s-part-0031.t-0009.t-msedge.net."
                    .parse()
                    .unwrap(),
                32,
                RData::CNAME(CNAME("s-part-0031.t-0009.t-msedge.net.".parse().unwrap())),
            ),
            Record::from_rdata(
                "s-part-0031.t-0009.t-msedge.net.".parse().unwrap(),
                32,
                RData::A(A("13.107.246.59".parse().unwrap())),
            ),
        ];

        let cache = DnsCache::new(10, true, 30, 5);

        let now = Instant::now();

        cache.insert_response(
            DnsResponse::new_with_max_ttl(query.clone(), records.clone()),
            now,
            2,
            "default",
        );

        assert!(cache.get(&query, now).unwrap().0.records() == records);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_concurrent_valid_cache_hits_do_not_start_background_queries() {
        use crate::dns_mw::DnsMiddlewareBuilder;
        use futures_util::future::join_all;
        use std::sync::Arc;

        let cfg = Arc::new(RuntimeConfig::default());
        assert!(!cfg.prefetch_domain());

        let (background_rx, background_handle) = DnsHandle::mock();
        let cache_middleware = DnsCacheMiddleware::new(&cfg, background_handle);
        let cache = cache_middleware.cache().clone();
        let upstream_queries = Arc::new(AtomicUsize::new(0));
        let handler = DnsMiddlewareBuilder::new()
            .with(cache_middleware)
            .with(CountingUpstream {
                queries: upstream_queries.clone(),
            })
            .build(cfg);

        let name: Name = "cache-hit.example.".parse().unwrap();
        let query = Query::query(name.clone(), RecordType::A);

        handler.lookup(name.clone(), RecordType::A).await.unwrap();
        assert_eq!(upstream_queries.load(Ordering::SeqCst), 1);

        assert!(cache.get(&query, Instant::now()).is_some());

        let receiver = tokio::spawn(count_background_queries(background_rx));
        let requests = (0..128).map(|_| handler.lookup(name.clone(), RecordType::A));
        let responses = join_all(requests).await;

        for response in responses {
            let response = response.unwrap();
            assert_eq!(response.query(), &query);
            assert_eq!(response.records().len(), 1);
            assert_eq!(
                response.records()[0].data(),
                &RData::A("192.0.2.1".parse().unwrap())
            );
        }
        assert_eq!(upstream_queries.load(Ordering::SeqCst), 1);
        assert_eq!(receiver.await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_expired_cache_hit_still_starts_background_refresh() {
        use crate::dns_mw::DnsMiddlewareBuilder;

        let cfg = Arc::new(RuntimeConfig::default());
        let (mut background_rx, background_handle) = DnsHandle::mock();
        let cache_middleware = DnsCacheMiddleware::new(&cfg, background_handle);
        let query = Query::query("expired.example.".parse().unwrap(), RecordType::A);
        let record = Record::from_rdata(
            query.name().clone(),
            30,
            RData::A("192.0.2.1".parse().unwrap()),
        );
        cache_middleware.cache().insert_response(
            DnsResponse::new_with_max_ttl(query.clone(), [record]),
            Instant::now() - Duration::from_secs(31),
            30,
            "default",
        );
        let upstream_queries = Arc::new(AtomicUsize::new(0));
        let handler = DnsMiddlewareBuilder::new()
            .with(cache_middleware)
            .with(CountingUpstream {
                queries: upstream_queries.clone(),
            })
            .build(cfg);

        let response = handler
            .lookup(query.name().clone(), RecordType::A)
            .await
            .unwrap();
        assert_eq!(response.records().len(), 1);
        assert_eq!(response.records()[0].ttl(), 5);
        assert_eq!(
            response.records()[0].data(),
            &RData::A("192.0.2.1".parse().unwrap())
        );
        assert_eq!(upstream_queries.load(Ordering::SeqCst), 0);
        let (message, opts, _) = tokio::time::timeout(Duration::from_secs(1), background_rx.recv())
            .await
            .expect("an expired answer must schedule a refresh")
            .unwrap();
        assert!(opts.is_background);
        assert_eq!(
            DnsRequest::try_from(message).unwrap().query().original(),
            &query
        );
    }

    #[tokio::test]
    async fn test_prefer_ip_coalesces_expired_hit_refreshes() {
        use crate::dns_mw::DnsMiddlewareBuilder;

        let cfg = Arc::new(
            RuntimeConfig::builder()
                .with("prefer-ip 198.51.100.0/24")
                .build()
                .unwrap(),
        );
        let (mut background_rx, background_handle) = DnsHandle::mock();
        let cache_middleware = DnsCacheMiddleware::new(&cfg, background_handle);
        let query = Query::query("coalesce.example.".parse().unwrap(), RecordType::A);
        let record = Record::from_rdata(
            query.name().clone(),
            30,
            RData::A("192.0.2.1".parse().unwrap()),
        );
        cache_middleware.cache().insert_response(
            DnsResponse::new_with_max_ttl(query.clone(), [record]),
            Instant::now() - Duration::from_secs(31),
            30,
            "default",
        );
        let handler = DnsMiddlewareBuilder::new()
            .with(cache_middleware)
            .with(CountingUpstream {
                queries: Arc::new(AtomicUsize::new(0)),
            })
            .build(cfg);

        handler
            .lookup(query.name().clone(), RecordType::A)
            .await
            .unwrap();
        let held = tokio::time::timeout(Duration::from_millis(300), background_rx.recv())
            .await
            .expect("the first expired hit refreshes")
            .unwrap();
        handler
            .lookup(query.name().clone(), RecordType::A)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), background_rx.recv())
                .await
                .is_err(),
            "a second expired hit shares the running refresh"
        );
        // The refresh ends (here without an answer): the mark is released.
        drop(held);
        sleep(Duration::from_millis(50)).await;
        handler
            .lookup(query.name().clone(), RecordType::A)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), background_rx.recv())
                .await
                .is_ok(),
            "a later expired hit refreshes again"
        );
    }

    #[test]
    fn test_expired_refresh_mark_is_its_own_and_per_entry() {
        let cache = DnsCache::new(10, true, 0, 5);
        let query = Query::query("expired-mark.example.".parse().unwrap(), RecordType::A);
        let answer = |ip: &str| {
            DnsResponse::new_with_max_ttl(
                query.clone(),
                [Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::A(ip.parse().unwrap()),
                )],
            )
        };
        let now = Instant::now();
        cache.insert_response(answer("192.0.2.1"), now, 60, "default");
        // A prefetch or deferred selection does not block it.
        assert!(cache.begin_refresh(&query));
        let started_from = cache.begin_expired_refresh(&query).unwrap();
        assert!(
            cache.begin_expired_refresh(&query).is_none(),
            "one at a time"
        );

        // A newer entry is cached and its own expired refresh starts; the
        // older refresh ending leaves that mark alone.
        cache.insert_response(
            answer("198.51.100.1"),
            now + Duration::from_secs(1),
            60,
            "default",
        );
        assert!(cache.begin_expired_refresh(&query).is_some());
        cache.end_expired_refresh(&query, started_from);
        assert!(cache.begin_expired_refresh(&query).is_none());
    }

    #[tokio::test]
    async fn test_truncated_replies_are_not_cached() {
        let query = Query::query("truncated.example.".parse().unwrap(), RecordType::A);
        let address = Record::from_rdata(
            query.name().clone(),
            60,
            RData::A("192.0.2.1".parse().unwrap()),
        );
        let complete = DnsResponse::new_with_max_ttl(query.clone(), [address]);
        let mut truncated = complete.clone();
        truncated.set_truncated(true);
        let mut negative = DnsResponse::new_with_max_ttl(query.clone(), []);
        negative.add_authority(Record::from_rdata(
            "example.".parse().unwrap(),
            60,
            RData::SOA(crate::libdns::proto::rr::rdata::SOA::new(
                "ns.example.".parse().unwrap(),
                "mail.example.".parse().unwrap(),
                1,
                60,
                60,
                3600,
                30,
            )),
        ));
        assert!(negative_response_ttl(&negative).is_some());
        negative.set_truncated(true);

        let cache = DnsCache::new(10, true, 0, 5);
        let now = Instant::now();
        for reply in [&truncated, &negative] {
            cache.insert_response(reply.clone(), now, 60, "default");
            assert!(cache.get(&query, now).is_none());
        }
        // A late selection does not replace the complete answer either.
        cache.insert_response(complete, now, 60, "default");
        cache.insert_response(truncated, now, 60, "default");
        assert!(!cache.get(&query, now).unwrap().0.truncated());
    }

    #[test]
    fn test_guarded_refresh_keeps_a_newer_entry() {
        let cache = DnsCache::new(10, true, 0, 5);
        let query = Query::query("guarded.example.".parse().unwrap(), RecordType::A);
        let answer = |ip: &str| {
            DnsResponse::new_with_max_ttl(
                query.clone(),
                [Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::A(ip.parse().unwrap()),
                )],
            )
        };
        let now = Instant::now();
        cache.insert_response(answer("192.0.2.1"), now, 60, "default");
        let started_from = cache.begin_refresh_entry(&query).unwrap();

        // A newer answer is cached, and its own refresh starts.
        cache.insert_response(
            answer("198.51.100.1"),
            now + Duration::from_secs(1),
            60,
            "default",
        );
        assert!(cache.begin_refresh(&query));

        // The older refresh neither replaces the newer entry nor unmarks it.
        assert!(!cache.insert_response_if_current(
            answer("192.0.2.9"),
            now + Duration::from_secs(2),
            60,
            "default",
            started_from,
        ));
        cache.end_refresh_if_current(&query, started_from);
        let (current, _) = cache.get(&query, now + Duration::from_secs(3)).unwrap();
        assert_eq!(
            current.ip_addrs(),
            vec!["198.51.100.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert!(
            !cache.begin_refresh(&query),
            "the newer refresh keeps its mark"
        );

        // A refresh whose own entry lost its mark (a failed older prefetch
        // cleared it) still replaces that entry.
        let started_from = now + Duration::from_secs(1) + Duration::from_secs(60);
        cache.finish_prefetch(&query, now);
        assert!(cache.insert_response_if_current(
            answer("198.51.100.2"),
            now + Duration::from_secs(4),
            60,
            "default",
            started_from,
        ));
        let (current, _) = cache.get(&query, now + Duration::from_secs(5)).unwrap();
        assert_eq!(
            current.ip_addrs(),
            vec!["198.51.100.2".parse::<std::net::IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn test_refreshed_entry_can_be_prefetched_again() {
        let cache = DnsCache::new(10, true, 0, 5);
        let query = Query::query("prefetch.example.".parse().unwrap(), RecordType::A);
        let record = Record::from_rdata(
            query.name().clone(),
            30,
            RData::A("192.0.2.1".parse().unwrap()),
        );
        let now = Instant::now();
        cache.insert_response(
            DnsResponse::new_with_max_ttl(query.clone(), [record.clone()]),
            now,
            30,
            "default",
        );

        let first_refresh = now + Duration::from_secs(31);
        let (expired, _) = cache.get_expired(first_refresh, Some(0));
        assert_eq!(expired, vec![(query.clone(), Some("default".into()))]);
        assert!(cache.get_expired(first_refresh, Some(0)).0.is_empty());

        cache.insert_response(
            DnsResponse::new_with_max_ttl(query.clone(), [record]),
            first_refresh,
            30,
            "default",
        );
        let (response, status) = cache.get(&query, first_refresh).unwrap();
        assert!(matches!(status, CacheStatus::Valid));
        assert_eq!(response.records()[0].ttl(), 30);
        assert_eq!(
            response.records()[0].data(),
            &RData::A("192.0.2.1".parse().unwrap())
        );
        let (expired, _) = cache.get_expired(first_refresh + Duration::from_secs(31), Some(0));
        assert_eq!(expired, vec![(query, Some("default".into()))]);
    }

    #[tokio::test]
    async fn test_failed_prefetch_retries_after_configured_interval() {
        let mut cache = DnsCache::new(10, true, 3600, 5);
        cache.prefetch_time = 30;
        let query = Query::query("retry.example.".parse().unwrap(), RecordType::A);
        let record = Record::from_rdata(
            query.name().clone(),
            10,
            RData::A("192.0.2.1".parse().unwrap()),
        );
        let now = Instant::now();
        cache.insert_response(
            DnsResponse::new_with_max_ttl(query.clone(), [record]),
            now,
            10,
            "default",
        );
        let first = now + Duration::from_secs(41);
        assert_eq!(cache.get_expired(first, Some(0)).0.len(), 1);
        cache.finish_prefetch(&query, first);
        assert!(
            cache
                .get_expired(first + Duration::from_secs(29), Some(0))
                .0
                .is_empty()
        );
        assert_eq!(
            cache
                .get_expired(first + Duration::from_secs(30), Some(0))
                .0,
            vec![(query, Some("default".into()))]
        );
    }

    #[tokio::test]
    async fn test_prefetch_limits_in_flight_queries_and_drains_the_queue() {
        let (mut receiver, client) = DnsHandle::mock();
        let domains = (0..40)
            .map(|i| {
                (
                    Query::query(
                        format!("prefetch{i}.example.").parse().unwrap(),
                        RecordType::A,
                    ),
                    Some("prefetch-group".to_owned()),
                )
            })
            .collect();
        let started = Instant::now();
        let worker = tokio::spawn(async move {
            let cache = DnsCache::new(40, true, 0, 5);
            prefetch_domains(&client, &cache, domains).await
        });

        let mut pending = Vec::new();
        for _ in 0..16 {
            let request = tokio::time::timeout(Duration::from_secs(1), receiver.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(request.1.is_background);
            assert_eq!(request.1.group.as_deref(), Some("prefetch-group"));
            assert_eq!(request.1.rule_group, None);
            pending.push(request);
        }
        tokio::task::yield_now().await;
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));

        for (message, _, sender) in pending {
            let request = DnsRequest::try_from(message).unwrap();
            assert!(sender.send(request.to_response().into()).is_ok());
        }
        for _ in 16..40 {
            let (message, _, sender) =
                tokio::time::timeout(Duration::from_secs(2), receiver.recv())
                    .await
                    .unwrap()
                    .unwrap();
            let request = DnsRequest::try_from(message).unwrap();
            assert!(sender.send(request.to_response().into()).is_ok());
        }
        assert!(started.elapsed() >= Duration::from_millis(1900));
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .expect("all queued domains should finish without another incoming query")
            .unwrap();
    }

    type SpeedCheckSender = tokio::sync::oneshot::Sender<Result<DnsResponse, DnsError>>;

    /// Upstream stand-in that answers with the given addresses and leaves a
    /// speed check whose result the test sends.
    struct SpeedCheckUpstream {
        first: &'static [&'static str],
        checks: tokio::sync::mpsc::UnboundedSender<SpeedCheckSender>,
    }

    #[async_trait::async_trait]
    impl Middleware<DnsContext, DnsRequest, DnsResponse, DnsError> for SpeedCheckUpstream {
        async fn handle(
            &self,
            ctx: &mut DnsContext,
            req: &DnsRequest,
            _next: Next<'_, DnsContext, DnsRequest, DnsResponse, DnsError>,
        ) -> Result<DnsResponse, DnsError> {
            use futures::FutureExt;

            ctx.source = LookupFrom::Server("default".to_string());
            let (sender, receiver) = tokio::sync::oneshot::channel();
            self.checks.send(sender).unwrap();
            ctx.pending_speed_check.set(
                async move {
                    receiver
                        .await
                        .unwrap_or_else(|_| Err(ProtoErrorKind::Timeout.into()))
                }
                .boxed(),
            );
            Ok(ip_response(req.query().original(), self.first))
        }
    }

    fn ip_response(query: &Query, ips: &[&str]) -> DnsResponse {
        let records: Vec<Record> = ips
            .iter()
            .map(|ip| Record::from_rdata(query.name().clone(), 600, RData::A(ip.parse().unwrap())))
            .collect();
        DnsResponse::new_with_max_ttl(query.clone(), records)
    }

    fn cached_ips(cache: &DnsCache, query: &Query) -> Vec<IpAddr> {
        cache.get(query, Instant::now()).unwrap().0.ip_addrs()
    }

    struct SpeedCheckHarness {
        handler: crate::dns_mw::DnsMiddlewareHandler,
        cache: Arc<DnsCache>,
        background: tokio::sync::mpsc::UnboundedReceiver<crate::server::IncomingDnsMessage>,
        checks: tokio::sync::mpsc::UnboundedReceiver<SpeedCheckSender>,
    }

    fn speed_check_harness(
        directives: &[&str],
        first: &'static [&'static str],
    ) -> SpeedCheckHarness {
        let cfg = directives
            .iter()
            .fold(RuntimeConfig::builder(), |builder, directive| {
                builder.with(directive)
            })
            .with("prefetch-domain no")
            .with("cache-persist no")
            .build()
            .unwrap();
        let cfg = Arc::new(cfg);
        let (background, background_handle) = DnsHandle::mock();
        let cache_middleware = DnsCacheMiddleware::new(&cfg, background_handle);
        let cache = cache_middleware.cache().clone();
        let (checks_tx, checks) = tokio::sync::mpsc::unbounded_channel();
        let handler = crate::dns_mw::DnsMiddlewareBuilder::new()
            .with(cache_middleware)
            .with(SpeedCheckUpstream {
                first,
                checks: checks_tx,
            })
            .build(cfg);
        SpeedCheckHarness {
            handler,
            cache,
            background,
            checks,
        }
    }

    #[tokio::test]
    async fn test_speed_check_replaces_the_first_answer_without_another_query() {
        let SpeedCheckHarness {
            handler,
            cache,
            background,
            mut checks,
            ..
        } = speed_check_harness(&[], &["192.0.2.1", "192.0.2.2"]);

        let name: Name = "speed.example.".parse().unwrap();
        let query = Query::query(name.clone(), RecordType::A);
        let response = handler.lookup(name, RecordType::A).await.unwrap();
        let first: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
        assert_eq!(
            response.ip_addrs(),
            first,
            "the client must get the first upstream answer"
        );
        assert_eq!(cached_ips(&cache, &query), first);
        assert!(
            !cache.begin_refresh(&query),
            "only one speed check may run for an entry"
        );

        let check = checks.recv().await.unwrap();
        check.send(Ok(ip_response(&query, &["192.0.2.2"]))).unwrap();
        let fastest: IpAddr = "192.0.2.2".parse().unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while cached_ips(&cache, &query) != [fastest] {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the cache must keep the fastest address");
        assert!(
            cache.begin_refresh(&query),
            "a finished check releases the entry"
        );
        assert_eq!(
            count_background_queries(background).await,
            0,
            "the speed check must not query the upstreams again"
        );

        // A failed check keeps the first answer and releases the entry.
        let query = Query::query("failed.example.".parse().unwrap(), RecordType::A);
        handler
            .lookup(query.name().clone(), RecordType::A)
            .await
            .unwrap();
        drop(checks.recv().await.unwrap());
        tokio::time::timeout(Duration::from_secs(1), async {
            while !cache.begin_refresh(&query) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a failed check must release the entry");
        assert_eq!(cached_ips(&cache, &query), first);
    }

    #[tokio::test]
    async fn test_uncached_answers_cancel_the_speed_check() {
        // A reply without addresses or SOA is not cached.
        let SpeedCheckHarness {
            handler,
            mut checks,
            ..
        } = speed_check_harness(&[], &[]);
        handler
            .lookup("nodata.example.", RecordType::A)
            .await
            .unwrap();
        assert!(checks.recv().await.unwrap().is_closed());

        let SpeedCheckHarness {
            handler,
            mut checks,
            ..
        } = speed_check_harness(
            &["domain-rules /no-cache.example/ -no-cache"],
            &["192.0.2.1"],
        );
        handler
            .lookup("no-cache.example.", RecordType::A)
            .await
            .unwrap();
        assert!(checks.recv().await.unwrap().is_closed());
    }

    #[tokio::test]
    async fn test_speed_check_answer_with_bogus_address_is_not_cached() {
        let SpeedCheckHarness {
            handler,
            cache,
            mut checks,
            ..
        } = speed_check_harness(&["bogus-nxdomain 192.0.2.66"], &["192.0.2.1"]);
        let query = Query::query("bogus.example.".parse().unwrap(), RecordType::A);
        handler
            .lookup(query.name().clone(), RecordType::A)
            .await
            .unwrap();
        let check = checks.recv().await.unwrap();
        check
            .send(Ok(ip_response(&query, &["192.0.2.66"])))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !cache.begin_refresh(&query) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the check must finish");
        assert_eq!(
            cached_ips(&cache, &query),
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
    }

    fn remaining_lifetime(cache: &DnsCache, query: &Query) -> Duration {
        cache
            .cache
            .lock()
            .unwrap()
            .peek(query)
            .unwrap()
            .valid_until
            .saturating_duration_since(Instant::now())
    }

    #[tokio::test]
    async fn test_rr_ttl_limits_set_the_cache_lifetime() {
        use crate::dns_mw::DnsMockMiddleware;
        use crate::libdns::proto::rr::rdata::SOA;

        let query = Query::query("short.example.".parse().unwrap(), RecordType::A);
        let mut answer = ip_response(&query, &["192.0.2.1"]);
        answer.set_new_ttl(20);
        let mut negative = DnsResponse::new_with_max_ttl(query.clone(), []);
        negative.add_authority(Record::from_rdata(
            "example.".parse().unwrap(),
            20,
            RData::SOA(SOA::new(
                "ns.example.".parse().unwrap(),
                "hostmaster.example.".parse().unwrap(),
                1,
                60,
                60,
                3600,
                60,
            )),
        ));
        for (directive, response, lifetime) in [
            ("rr-ttl-min 600", &answer, 600),
            ("rr-ttl-max 10", &answer, 10),
            ("rr-ttl-min 600", &negative, 600),
            ("rr-ttl-max 10", &negative, 10),
        ] {
            let cfg = Arc::new(
                RuntimeConfig::builder()
                    .with(directive)
                    .with("prefetch-domain no")
                    .with("cache-persist no")
                    .build()
                    .unwrap(),
            );
            let (_, handle) = DnsHandle::mock();
            let middleware = DnsCacheMiddleware::new(&cfg, handle);
            let cache = middleware.cache().clone();
            let handler = DnsMockMiddleware::mock(middleware)
                .with_result(query.clone(), Ok(response.clone()))
                .build(cfg);
            handler
                .lookup(query.name().clone(), RecordType::A)
                .await
                .unwrap();
            let remaining = remaining_lifetime(&cache, &query);
            assert!(
                remaining <= Duration::from_secs(lifetime)
                    && remaining > Duration::from_secs(lifetime - 2),
                "{directive}: {remaining:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_speed_check_answer_gets_the_rr_ttl_limits() {
        let SpeedCheckHarness {
            handler,
            cache,
            mut checks,
            ..
        } = speed_check_harness(&["rr-ttl-max 60"], &["192.0.2.1", "192.0.2.2"]);
        let query = Query::query("limited.example.".parse().unwrap(), RecordType::A);
        handler
            .lookup(query.name().clone(), RecordType::A)
            .await
            .unwrap();
        let check = checks.recv().await.unwrap();
        check.send(Ok(ip_response(&query, &["192.0.2.2"]))).unwrap();
        let fastest: IpAddr = "192.0.2.2".parse().unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while cached_ips(&cache, &query) != [fastest] {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the check must replace the entry");
        assert!(remaining_lifetime(&cache, &query) <= Duration::from_secs(60));
    }

    #[test]
    fn test_flush_empties_the_cache_and_its_saved_copy() {
        let path =
            std::env::temp_dir().join(format!("smartdns-flush-test-{}.cache", std::process::id()));
        let cache = DnsCache::new(10, true, 0, 5);
        let query = Query::query("flush.example.".parse().unwrap(), RecordType::A);
        cache.insert_response(
            ip_response(&query, &["192.0.2.1"]),
            Instant::now(),
            30,
            "default",
        );
        cache.cache.lock().unwrap().persist(&path);
        assert!(std::fs::metadata(&path).unwrap().len() > 0);

        cache.flush(Some(&path));
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.memory_bytes(), 0);
        let saved = std::fs::metadata(&path).unwrap().len();
        let _ = std::fs::remove_file(&path);
        assert_eq!(saved, 0, "a restart must not load the old answers");
    }

    #[test]
    fn test_refresh_mark_blocks_duplicates_until_released() {
        let cache = DnsCache::new(10, true, 0, 5);
        let query = Query::query("mark.example.".parse().unwrap(), RecordType::A);
        assert!(
            !cache.begin_refresh(&query),
            "a missing entry cannot be refreshed"
        );

        cache.insert_response(
            DnsResponse::new_with_max_ttl(
                query.clone(),
                [Record::from_rdata(
                    query.name().clone(),
                    30,
                    RData::A("192.0.2.1".parse().unwrap()),
                )],
            ),
            Instant::now(),
            30,
            "default",
        );
        assert!(cache.begin_refresh(&query));
        assert!(!cache.begin_refresh(&query));
        cache.end_refresh(&query);
        assert!(cache.begin_refresh(&query));
    }

    fn a_response(name: &str, ttl: u32) -> (Query, DnsResponse) {
        let query = Query::query(name.parse().unwrap(), RecordType::A);
        let record = Record::from_rdata(
            query.name().clone(),
            ttl,
            RData::A("192.0.2.1".parse().unwrap()),
        );
        let response = DnsResponse::new_with_max_ttl(query.clone(), [record]);
        (query, response)
    }

    fn set_last_access(cache: &DnsCache, query: &Query, at: std::time::SystemTime) {
        cache
            .cache
            .lock()
            .unwrap()
            .peek_mut(query)
            .unwrap()
            .stats
            .last_access = at;
    }

    fn last_access(cache: &DnsCache, query: &Query) -> (usize, std::time::SystemTime) {
        let cache = cache.cache.lock().unwrap();
        let stats = &cache.peek(query).unwrap().stats;
        (stats.hits, stats.last_access)
    }

    #[test]
    fn test_background_refresh_is_not_a_client_use() {
        let cache = DnsCache::new(10, true, 0, 5);
        let (query, response) = a_response("idle.example.", 30);
        let now = Instant::now();
        cache.insert_response(response.clone(), now, 30, "default");
        let long_ago = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000);
        set_last_access(&cache, &query, long_ago);

        cache.insert_background_response(response.clone(), now, 30, "default");
        assert_eq!(last_access(&cache, &query), (0, long_ago));
        assert!(cache.insert_response_if_current(
            response.clone(),
            now,
            30,
            "default",
            now + Duration::from_secs(30),
        ));
        assert_eq!(last_access(&cache, &query), (0, long_ago));

        cache.insert_response(response, now, 30, "default");
        let (hits, used) = last_access(&cache, &query);
        assert_eq!(hits, 1);
        assert!(used > long_ago);
    }

    #[test]
    fn test_idle_expired_entry_is_dropped_instead_of_prefetched() {
        let mut cache = DnsCache::new(10, true, 0, 5);
        cache.prefetch_time = 30;
        cache.idle_lifetime = Some(Duration::from_secs(3600));
        let (used, used_response) = a_response("used.example.", 10);
        let (idle, idle_response) = a_response("idle.example.", 10);
        let now = Instant::now();
        cache.insert_response(used_response, now, 10, "default");
        cache.insert_response(idle_response, now, 10, "default");
        set_last_access(
            &cache,
            &idle,
            std::time::SystemTime::now() - Duration::from_secs(7200),
        );
        let usage = cache.memory_bytes();

        let (expired, _) = cache.get_expired(now + Duration::from_secs(41), Some(0));
        assert_eq!(expired, vec![(used.clone(), Some("default".into()))]);
        assert_eq!(cache.len(), 1);
        assert!(cache.cache.lock().unwrap().peek(&idle).is_none());
        assert!(cache.memory_bytes() < usage);
    }

    #[test]
    fn test_unset_or_zero_serve_expired_ttl_gives_c_idle_lifetimes() {
        let build = |directives: &[&str]| {
            let cfg = directives
                .iter()
                .fold(RuntimeConfig::builder(), |builder, directive| {
                    builder.with(directive)
                })
                .with("cache-persist no")
                .build()
                .unwrap();
            let (_, handle) = DnsHandle::mock();
            DnsCacheMiddleware::new(&Arc::new(cfg), handle)
                .cache()
                .idle_lifetime
        };
        assert_eq!(
            build(&["serve-expired yes"]),
            Some(Duration::from_secs(7 * 24 * 3600))
        );
        assert_eq!(
            build(&["serve-expired yes", "serve-expired-ttl 0"]),
            Some(Duration::from_secs(365 * 24 * 3600))
        );
        assert_eq!(
            build(&["serve-expired yes", "serve-expired-ttl 86400"]),
            Some(Duration::from_secs(86400))
        );
    }

    #[test]
    fn test_prefetch_spread_staggers_a_batch() {
        let now = Instant::now();
        let due_at = |secs: u64| {
            let mut cache = DnsCache::new(100, true, 0, 5);
            cache.prefetch_time = 3600;
            cache.prefetch_spread = Duration::from_secs(900);
            for i in 0..60 {
                let (_, response) = a_response(&format!("batch{i}.example."), 10);
                cache.insert_response(response, now, 10, "default");
            }
            cache
                .get_expired(now + Duration::from_secs(secs), Some(0))
                .0
                .len()
        };
        assert_eq!(due_at(10 + 3600), 0);
        let midway = due_at(10 + 3600 + 450);
        assert!(midway > 0 && midway < 60, "{midway} of 60 due midway");
        assert_eq!(due_at(10 + 3600 + 900), 60);
    }

    #[test]
    fn test_prefetch_credit_without_serve_expired() {
        let cache = DnsCache::new(10, false, 0, 5);
        let (query, response) = a_response("credit.example.", 10);
        let mut now = Instant::now();
        cache.insert_response(response.clone(), now, 10, "default");

        // Two prefetches without a client hit, then the entry goes.
        for _ in 0..2 {
            now += Duration::from_secs(10);
            let (expired, _) = cache.get_expired(now, Some(5));
            assert_eq!(expired.len(), 1);
            cache.insert_background_response(response.clone(), now, 10, "default");
        }
        // Out of credit: no prefetch, and dropped once expired.
        now += Duration::from_secs(10);
        assert!(cache.get_expired(now, Some(5)).0.is_empty());
        assert_eq!(cache.len(), 1);
        now += Duration::from_secs(1);
        assert!(cache.get_expired(now, Some(5)).0.is_empty());
        assert_eq!(cache.len(), 0);

        // A client hit earns more: 3 + 3 credits, so five prefetches.
        cache.insert_response(response.clone(), now, 10, "default");
        assert!(cache.get(&query, now).is_some());
        for _ in 0..5 {
            now += Duration::from_secs(10);
            assert_eq!(cache.get_expired(now, Some(5)).0.len(), 1);
            cache.insert_background_response(response.clone(), now, 10, "default");
        }
        now += Duration::from_secs(11);
        assert!(cache.get_expired(now, Some(5)).0.is_empty());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn test_persist_keeps_the_last_client_use() {
        let mut entry = create_lookup("used.example.", RData::A("192.0.2.1".parse().unwrap()), 60);
        let used = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        entry.stats.last_access = used;
        let mut data = vec![];
        DnsCacheEntry::serialize_many(std::iter::once(&entry), &mut data).unwrap();
        let restored = DnsCacheEntry::deserialize_many(&data).unwrap();
        assert_eq!(restored[0].stats.last_access, used);

        // A file from before the fields: no tags 7 (9 bytes) and 8 (6 bytes)
        // before the hits (tag 4, 5 bytes).
        let old = [&data[..data.len() - 20], &data[data.len() - 5..]].concat();
        assert_eq!(old[old.len() - 5], 4);
        let restored = DnsCacheEntry::deserialize_many(&old).unwrap();
        assert!(restored[0].stats.last_access > used);
    }

    #[test]
    fn test_background_writes_neither_promote_nor_revive() {
        let cache = DnsCache::new(2, true, 0, 5);
        let now = Instant::now();
        let (a, a_answer) = a_response("a.example.", 30);
        let (b, b_answer) = a_response("b.example.", 30);
        let (c, c_answer) = a_response("c.example.", 30);
        cache.insert_response(a_answer.clone(), now, 30, "default");
        cache.insert_response(b_answer, now, 30, "default");
        // A refresh of the older entry leaves it the least recently used.
        cache.insert_background_response(a_answer.clone(), now, 30, "default");
        cache.insert_response(c_answer, now, 30, "default");
        let present = |q: &Query| cache.cache.lock().unwrap().peek(q).is_some();
        assert!(!present(&a) && present(&b) && present(&c));

        // A refresh whose entry was evicted meanwhile does not evict a
        // client's entry to come back.
        let usage = cache.memory_bytes();
        cache.insert_background_response(a_answer.clone(), now, 30, "default");
        assert!(!present(&a) && present(&b) && present(&c));
        assert_eq!(cache.memory_bytes(), usage);

        // With room it may stay, as no client's: evicted first, never kept.
        let roomy = DnsCache::new(3, true, 0, 5);
        let (_, b_answer) = a_response("b.example.", 30);
        roomy.insert_response(b_answer, now, 30, "default");
        roomy.insert_background_response(a_answer, now, 30, "default");
        let entries = roomy.cache.lock().unwrap();
        let revived = entries.peek(&a).unwrap();
        assert_eq!(revived.stats.last_access, std::time::UNIX_EPOCH);
        assert!(!revived.prefetch_credit.allows_prefetch());
        assert_eq!(entries.peek_lru().unwrap().0, &a);
    }

    #[test]
    fn test_persist_keeps_the_lru_order() {
        let mut lru = LruCache::new(NonZeroUsize::new(10).unwrap());
        for name in ["old.example.", "mid.example.", "new.example."] {
            let entry = create_lookup(name, RData::A("192.0.2.1".parse().unwrap()), 60);
            lru.put(entry.data.query().clone(), entry);
        }
        let path = std::env::temp_dir().join(format!(
            "smartdns-lru-order-test-{}.cache",
            std::process::id()
        ));
        lru.persist(&path);
        let mut restored = LruCache::new(NonZeroUsize::new(10).unwrap());
        restored.load(&path);
        let _ = std::fs::remove_file(&path);
        let order = |lru: &LruCache<Query, DnsCacheEntry>| {
            lru.iter()
                .map(|(q, _)| q.name().to_ascii())
                .collect::<Vec<_>>()
        };
        assert_eq!(order(&restored), order(&lru));
    }

    #[tokio::test]
    async fn test_restored_cache_starts_the_prefetch_checks() {
        let path = std::env::temp_dir().join(format!(
            "smartdns-restore-prefetch-test-{}.cache",
            std::process::id()
        ));
        let mut entry = create_lookup(
            "restored.example.",
            RData::A("192.0.2.1".parse().unwrap()),
            60,
        );
        entry.valid_until = Instant::now() + Duration::from_secs(2);
        let mut data = vec![];
        DnsCacheEntry::serialize_many(std::iter::once(&entry), &mut data).unwrap();
        std::fs::write(&path, data).unwrap();

        let cfg = RuntimeConfig::builder()
            .with("serve-expired no")
            .with("prefetch-domain yes")
            .with("cache-persist yes")
            .with(&format!("cache-file {}", path.display()))
            .build()
            .unwrap();
        let (mut receiver, handle) = DnsHandle::mock();
        let _middleware = DnsCacheMiddleware::new(&Arc::new(cfg), handle);
        // No query arrives: only the restored entry can schedule its prefetch.
        let request = tokio::time::timeout(Duration::from_secs(8), receiver.recv())
            .await
            .expect("the restored entry should be prefetched")
            .unwrap();
        assert!(request.1.is_background);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_spent_credit_drops_the_entry_only_once_expired() {
        let cache = DnsCache::new(10, false, 0, 5);
        let (query, response) = a_response("early.example.", 10);
        let now = Instant::now();
        cache.insert_response(response, now, 10, "default");
        cache
            .cache
            .lock()
            .unwrap()
            .peek_mut(&query)
            .unwrap()
            .prefetch_credit = PrefetchCredit::spent();

        // Due for a prefetch 5 s ahead, but still valid: it stays.
        let early = now + Duration::from_secs(6);
        let (expired, most_recent) = cache.get_expired(early, Some(5));
        assert!(expired.is_empty());
        assert!(most_recent <= Duration::from_secs(4));
        assert!(cache.get(&query, early).is_some());
        cache
            .cache
            .lock()
            .unwrap()
            .peek_mut(&query)
            .unwrap()
            .prefetch_credit = PrefetchCredit::spent();

        assert!(
            cache
                .get_expired(now + Duration::from_secs(11), Some(5))
                .0
                .is_empty()
        );
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn test_failed_last_prefetch_does_not_keep_the_entry() {
        let mut cache = DnsCache::new(10, false, 0, 5);
        cache.prefetch_time = 8 * 3600;
        let (query, response) = a_response("last.example.", 10);
        let now = Instant::now();
        cache.insert_response(response, now, 10, "default");
        cache
            .cache
            .lock()
            .unwrap()
            .peek_mut(&query)
            .unwrap()
            .prefetch_credit = PrefetchCredit { credit: 2, step: 3 };
        let early = now + Duration::from_secs(6);
        assert_eq!(cache.get_expired(early, Some(5)).0.len(), 1);
        // The prefetch fails: the wake-up is its expiry, not hours later.
        let wake = cache.finish_prefetch(&query, early).unwrap();
        assert_eq!(wake, now + Duration::from_secs(10));
        assert!(
            cache
                .get_expired(now + Duration::from_secs(11), Some(5))
                .0
                .is_empty()
        );
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn test_persist_keeps_the_prefetch_credit() {
        let mut entry = create_lookup(
            "credit.example.",
            RData::A("192.0.2.1".parse().unwrap()),
            60,
        );
        entry.prefetch_credit = PrefetchCredit {
            credit: 42,
            step: 5,
        };
        let mut data = vec![];
        DnsCacheEntry::serialize_many(std::iter::once(&entry), &mut data).unwrap();
        let restored = DnsCacheEntry::deserialize_many(&data).unwrap();
        assert_eq!(restored[0].prefetch_credit, entry.prefetch_credit);
    }

    #[tokio::test]
    async fn test_failed_prefetch_reports_its_retry() {
        let mut cache = DnsCache::new(10, true, 0, 5);
        cache.prefetch_time = 30;
        let (query, response) = a_response("retry-wake.example.", 10);
        let now = Instant::now();
        cache.insert_response(response, now, 10, "default");
        let (expired, _) = cache.get_expired(now + Duration::from_secs(41), Some(0));
        assert_eq!(expired.len(), 1);

        // No upstream answers: the prefetch fails.
        let (receiver, client) = DnsHandle::mock();
        drop(receiver);
        let started = Instant::now();
        let retry_at = prefetch_domains(&client, &cache, expired).await.unwrap();
        assert!(retry_at >= started + Duration::from_secs(30));
        assert!(retry_at <= Instant::now() + Duration::from_secs(30));
        assert!(cache.cache.lock().unwrap().peek(&query).is_some());
    }

    #[test]
    fn test_unusable_cached_answer_is_not_a_hit() {
        let cache = DnsCache::new(10, true, 0, 5);
        let (query, response) = a_response("group.example.", 10);
        let now = Instant::now();
        cache.insert_response(response, now, 10, "group-a");
        let credit = |cache: &DnsCache| {
            cache
                .cache
                .lock()
                .unwrap()
                .peek(&query)
                .unwrap()
                .prefetch_credit
        };
        let before = (last_access(&cache, &query).0, credit(&cache));

        let (other, other_response) = a_response("other.example.", 10);
        cache.insert_response(other_response, now, 10, "group-a");
        assert!(
            cache
                .get_usable(&query, now, Some("group-b"), true)
                .is_none()
        );
        // Not returned, so not promoted either.
        assert_eq!(cache.cache.lock().unwrap().peek_lru().unwrap().0, &query);
        assert!(cache.cache.lock().unwrap().peek(&other).is_some());
        let expired = now + Duration::from_secs(11);
        assert!(
            cache
                .get_usable(&query, expired, Some("group-a"), false)
                .is_none()
        );
        assert_eq!((last_access(&cache, &query).0, credit(&cache)), before);

        assert!(
            cache
                .get_usable(&query, expired, Some("group-a"), true)
                .is_some()
        );
        assert_eq!(last_access(&cache, &query).0, before.0 + 1);
    }

    async fn count_background_queries(
        mut receiver: tokio::sync::mpsc::UnboundedReceiver<crate::server::IncomingDnsMessage>,
    ) -> usize {
        let deadline = Instant::now() + Duration::from_millis(100);
        let mut count = 0;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return count;
            }

            match tokio::time::timeout(remaining, receiver.recv()).await {
                Ok(Some(_)) => count += 1,
                Ok(None) | Err(_) => return count,
            }
        }
    }
}
