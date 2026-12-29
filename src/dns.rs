use crate::config::UpstreamIpVersion;
use crate::ppv2_client::configure_tcp_socket;
use crate::ws::trim_ipv6_brackets;
use ahash::AHashMap;
use anyhow::{Context, Result, anyhow};
use parking_lot::{Mutex, RwLock};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tracing::debug;

const DNS_FRESH_TTL: Duration = Duration::from_secs(60);
const DNS_STALE_GRACE: Duration = Duration::from_secs(300);
const DNS_MAX_ENTRIES: usize = 512;
const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(75);
const HAPPY_EYEBALLS_MAX_CANDIDATES: usize = 4;

#[derive(Clone)]
struct CachedDnsEntry {
    ips: Arc<[IpAddr]>,
    resolved_at: Instant,
    preferred: Option<IpAddr>,
    last_failure: Option<Instant>,
}

/// Process-wide async TTL DNS cache with Stale-While-Revalidate (SWR), singleflight coalescing,
/// and Happy Eyeballs (RFC 8305) concurrent IPv4/IPv6 fast TCP connection racing.
///
/// Eliminates repeated `getaddrinfo` `spawn_blocking` syscalls and container DNS UDP RTT on
/// every cold upstream connection across `reqwest`, `Ppv2Client`, and WebSocket tunnels.
pub struct CachingDnsResolver {
    cache: RwLock<AHashMap<String, CachedDnsEntry>>,
    in_flight: Mutex<AHashMap<String, Arc<Notify>>>,
}

// The lookup owner may be dropped at any await point (connect timeout, client
// disconnect, runtime shutdown). Only that owner may remove the pending entry.
struct PendingLookup {
    resolver: Arc<CachingDnsResolver>,
    key: String,
}

impl Drop for PendingLookup {
    fn drop(&mut self) {
        if let Some(notify) = self.resolver.in_flight.lock().remove(&self.key) {
            notify.notify_waiters();
        }
    }
}

impl Default for CachingDnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl CachingDnsResolver {
    pub fn new() -> Self {
        Self {
            cache: RwLock::new(AHashMap::with_capacity(32)),
            in_flight: Mutex::new(AHashMap::with_capacity(8)),
        }
    }

    /// Resolves `host` into an interleaved IPv4/IPv6 slice with ~50ns hot-cache hits.
    pub async fn resolve_ips(self: &Arc<Self>, host: &str) -> Result<Arc<[IpAddr]>> {
        let clean = trim_ipv6_brackets(host.trim());
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok(Arc::from([ip]));
        }

        let key = clean.to_ascii_lowercase();
        let now = Instant::now();

        // 1. Hot cache read (~50ns, zero syscalls).
        let stale_fallback = {
            let guard = self.cache.read();
            if let Some(entry) = guard.get(&key) {
                let age = now.saturating_duration_since(entry.resolved_at);
                if age < DNS_FRESH_TTL {
                    return Ok(Arc::clone(&entry.ips));
                }
                if age < DNS_STALE_GRACE {
                    // Stale-While-Revalidate: return immediately and refresh asynchronously once.
                    self.spawn_background_refresh(key.clone());
                    return Ok(Arc::clone(&entry.ips));
                }
                Some(Arc::clone(&entry.ips))
            } else {
                None
            }
        };

        // 2. Cold path with singleflight coalescing.
        let waiter = {
            let mut inflight = self.in_flight.lock();
            if let Some(existing) = inflight.get(&key) {
                Some(Arc::clone(existing).notified_owned())
            } else {
                inflight.insert(key.clone(), Arc::new(Notify::new()));
                None
            }
        };

        let _owner = if let Some(wait) = waiter {
            let _ = tokio::time::timeout(Duration::from_secs(5), wait).await;
            if let Some(entry) = self.cache.read().get(&key) {
                return Ok(Arc::clone(&entry.ips));
            }
            None
        } else {
            Some(PendingLookup {
                resolver: Arc::clone(self),
                key: key.clone(),
            })
        };

        match self.lookup_and_store(&key).await {
            Ok(ips) => Ok(ips),
            Err(err) => {
                if let Some(stale) = stale_fallback {
                    debug!(host = %key, error = %err, "DNS refresh failed; falling back to last known IP");
                    Ok(stale)
                } else {
                    Err(err)
                }
            }
        }
    }

    fn spawn_background_refresh(self: &Arc<Self>, key: String) {
        {
            let mut inflight = self.in_flight.lock();
            if inflight.contains_key(&key) {
                return;
            }
            inflight.insert(key.clone(), Arc::new(Notify::new()));
        }
        let owner = PendingLookup {
            resolver: Arc::clone(self),
            key,
        };
        tokio::spawn(async move {
            let _ = owner.resolver.lookup_and_store(&owner.key).await;
        });
    }

    async fn lookup_and_store(&self, key: &str) -> Result<Arc<[IpAddr]>> {
        let raw_addrs =
            tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((key, 0u16)))
                .await
                .context("DNS resolution timed out")?
                .with_context(|| format!("DNS resolution failed for '{key}'"))?;

        let ordered = interleave_dual_stack(raw_addrs.map(|sa| sa.ip()));
        if ordered.is_empty() {
            return Err(anyhow!("DNS returned no IP addresses for '{key}'"));
        }

        let ips: Arc<[IpAddr]> = Arc::from(ordered);
        {
            let mut guard = self.cache.write();
            if guard.len() >= DNS_MAX_ENTRIES && !guard.contains_key(key) {
                let now = Instant::now();
                guard.retain(|_, v| now.saturating_duration_since(v.resolved_at) < DNS_STALE_GRACE);
                if guard.len() >= DNS_MAX_ENTRIES {
                    guard.clear();
                }
            }
            let previous = guard.get(key);
            let last_failure = previous.and_then(|e| e.last_failure);
            let preferred = previous
                .and_then(|e| e.preferred)
                .filter(|ip| ips.contains(ip));
            guard.insert(
                key.to_string(),
                CachedDnsEntry {
                    ips: Arc::clone(&ips),
                    resolved_at: Instant::now(),
                    preferred,
                    last_failure,
                },
            );
        }
        Ok(ips)
    }

    // Only prefer an IP already present in the current DNS answer. A peer
    // behind a CONNECT tunnel or a pinned SNI alias must never enter the cache.
    pub(crate) fn success(&self, host: &str, ip: IpAddr) {
        if let Some(entry) = self.cache.write().get_mut(&host.to_ascii_lowercase())
            && entry.ips.len() > 1
            && entry.ips.contains(&ip)
        {
            entry.preferred = Some(ip);
        }
    }
    pub(crate) fn failed(self: &Arc<Self>, host: &str, refresh: bool, adaptive: bool) {
        let key = host.to_ascii_lowercase();
        {
            let mut cache = self.cache.write();
            let Some(entry) = cache.get_mut(&key) else {
                return;
            };
            if entry
                .last_failure
                .is_some_and(|t| t.elapsed() < Duration::from_secs(5))
            {
                return;
            }
            entry.last_failure = Some(Instant::now());
            if adaptive && entry.ips.len() > 1 {
                let index = entry
                    .preferred
                    .and_then(|ip| entry.ips.iter().position(|x| *x == ip))
                    .unwrap_or(0);
                entry.preferred = Some(entry.ips[(index + 1) % entry.ips.len()]);
            }
        }
        if refresh {
            self.spawn_background_refresh(key);
        }
    }
    async fn candidates(
        self: &Arc<Self>,
        host: &str,
        family: UpstreamIpVersion,
        adaptive: bool,
    ) -> Result<Vec<IpAddr>> {
        let mut ips = self.resolve_ips_for_family(host, family).await?;
        if adaptive
            && ips.len() > 1
            && let Some(ip) = self
                .cache
                .read()
                .get(&host.to_ascii_lowercase())
                .and_then(|e| e.preferred)
            && let Some(index) = ips.iter().position(|x| *x == ip)
        {
            // Preserve strict family preferences and dual-stack interleaving.
            let first = if family == UpstreamIpVersion::Auto {
                0
            } else {
                ips.iter()
                    .position(|a| a.is_ipv4() == ip.is_ipv4())
                    .unwrap_or(index)
            };
            ips.swap(first, index);
        }
        Ok(ips)
    }

    /// Pre-warms DNS resolution for `host` in the background (best-effort, non-blocking).
    pub fn prewarm(self: &Arc<Self>, host: &str) {
        let clean = trim_ipv6_brackets(host.trim());
        if clean.is_empty() || clean.parse::<IpAddr>().is_ok() {
            return;
        }
        let key = clean.to_ascii_lowercase();
        let is_fresh = self
            .cache
            .read()
            .get(&key)
            .is_some_and(|e| e.resolved_at.elapsed() < DNS_FRESH_TTL);
        if !is_fresh {
            self.spawn_background_refresh(key);
        }
    }

    /// Resolves `host` and orders/filters IP addresses according to `family`.
    /// When `host` is an IP literal (IPv4 or IPv6), returns that literal directly unless
    /// `family` strictly forbids that address family.
    pub async fn resolve_ips_for_family(
        self: &Arc<Self>,
        host: &str,
        family: UpstreamIpVersion,
    ) -> Result<Vec<IpAddr>> {
        let ips = self.resolve_ips(host).await?;
        let ordered = order_ips_for_family(&ips, family);
        if ordered.is_empty() {
            return Err(anyhow!(
                "no {} address available for upstream host '{host}'",
                family.as_str()
            ));
        }
        Ok(ordered)
    }

    /// Connects a tuned TCP stream using cached DNS and Happy Eyeballs (RFC 8305) racing so
    /// dual-stack or multi-A/AAAA upstreams always complete on the lowest-latency reachable IP.
    pub async fn connect_tcp_fast(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        nodelay: bool,
        keepalive: Duration,
    ) -> Result<TcpStream> {
        self.connect_tcp_fast_with_family(host, port, nodelay, keepalive, UpstreamIpVersion::Auto)
            .await
    }

    /// Connects a tuned TCP stream honoring `family` (`auto` / `prefer_ipv6` / `prefer_ipv4` / `ipv6` / `ipv4`).
    pub async fn connect_tcp_fast_with_family(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        nodelay: bool,
        keepalive: Duration,
        family: UpstreamIpVersion,
    ) -> Result<TcpStream> {
        self.connect_with_policy(
            host,
            port,
            nodelay,
            keepalive,
            family,
            &crate::config::TransportConfig::default(),
        )
        .await
    }

    pub(crate) async fn connect_with_policy(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        nodelay: bool,
        keepalive: Duration,
        family: UpstreamIpVersion,
        cfg: &crate::config::TransportConfig,
    ) -> Result<TcpStream> {
        let ips = self
            .candidates(host, family, cfg.adaptive_ip_selection)
            .await?;
        let result = Self::race(ips, host, port, nodelay, keepalive).await;
        match &result {
            Ok(stream) if cfg.adaptive_ip_selection => {
                if let Ok(peer) = stream.peer_addr() {
                    self.success(host, peer.ip());
                }
            }
            Err(_) => self.failed(host, cfg.dns_failure_refresh, cfg.adaptive_ip_selection),
            _ => {}
        }
        result
    }

    async fn race(
        ips: Vec<IpAddr>,
        host: &str,
        port: u16,
        nodelay: bool,
        keepalive: Duration,
    ) -> Result<TcpStream> {
        if ips.len() == 1 {
            let addr = SocketAddr::new(ips[0], port);
            let stream = TcpStream::connect(addr)
                .await
                .with_context(|| format!("TCP connect to {host}:{port} ({addr}) failed"))?;
            configure_tcp_socket(&stream, nodelay, keepalive);
            return Ok(stream);
        }

        // Happy Eyeballs: launch candidates staggered by 75ms; first successful TCP handshake wins
        // and all losing attempts are immediately cancelled when JoinSet drops.
        let candidates: Vec<SocketAddr> = ips
            .iter()
            .take(HAPPY_EYEBALLS_MAX_CANDIDATES)
            .map(|ip| SocketAddr::new(*ip, port))
            .collect();

        let mut set: JoinSet<std::io::Result<TcpStream>> = JoinSet::new();
        let mut next_idx = 0usize;
        let mut last_err: Option<std::io::Error> = None;

        if let Some(&first) = candidates.first() {
            next_idx = 1;
            set.spawn(async move { TcpStream::connect(first).await });
        }

        while !set.is_empty() || next_idx < candidates.len() {
            if next_idx < candidates.len() {
                tokio::select! {
                    biased;
                    joined = set.join_next(), if !set.is_empty() => {
                        match joined {
                            Some(Ok(Ok(stream))) => {
                                configure_tcp_socket(&stream, nodelay, keepalive);
                                return Ok(stream);
                            }
                            Some(Ok(Err(err))) => {
                                last_err = Some(err);
                                // Immediately launch next candidate when current fails fast (e.g., ECONNREFUSED).
                                let addr = candidates[next_idx];
                                next_idx += 1;
                                set.spawn(async move { TcpStream::connect(addr).await });
                            }
                            Some(Err(_)) | None => {}
                        }
                    }
                    _ = tokio::time::sleep(HAPPY_EYEBALLS_STAGGER) => {
                        let addr = candidates[next_idx];
                        next_idx += 1;
                        set.spawn(async move { TcpStream::connect(addr).await });
                    }
                }
            } else {
                match set.join_next().await {
                    Some(Ok(Ok(stream))) => {
                        configure_tcp_socket(&stream, nodelay, keepalive);
                        return Ok(stream);
                    }
                    Some(Ok(Err(err))) => {
                        last_err = Some(err);
                    }
                    Some(Err(_)) | None => break,
                }
            }
        }

        Err(anyhow!(
            "TCP connect to {host}:{port} failed across {} resolved address(es): {}",
            candidates.len(),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no reachable address".to_string())
        ))
    }
}

impl Resolve for CachingDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        // Reqwest calls `Resolve::resolve(&self)` through `Arc<CachingDnsResolver>`; delegate to
        // the process-wide singleton so cached entries are shared across reqwest, PPv2, and WS.
        let host = name.as_str().to_string();
        let resolver = global_dns_resolver();
        Box::pin(async move {
            let ips = resolver.resolve_ips(&host).await.map_err(|e| {
                Box::new(std::io::Error::other(e.to_string()))
                    as Box<dyn std::error::Error + Send + Sync>
            })?;
            let addrs: Vec<SocketAddr> = ips.iter().map(|ip| SocketAddr::new(*ip, 0)).collect();
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Per-profile DNS resolver adapter for `reqwest` that shares the process-wide `CachingDnsResolver`
/// while applying per-profile IP family selection (`auto` / `prefer_ipv6` / `ipv6` / `ipv4`) and
/// optional pinned `(sni_hostname, ip)` mappings for literal IPv6/IPv4 HTTPS upstreams with SNI.
pub struct ScopedDnsResolver {
    adaptive: bool,
    inner: Arc<CachingDnsResolver>,
    ip_version: UpstreamIpVersion,
    pinned_hosts: Vec<(String, IpAddr)>,
}

impl ScopedDnsResolver {
    pub fn adaptive(mut self, enabled: bool) -> Self {
        self.adaptive = enabled;
        self
    }
    pub fn new(
        inner: Arc<CachingDnsResolver>,
        ip_version: UpstreamIpVersion,
        pinned_hosts: Vec<(String, IpAddr)>,
    ) -> Self {
        Self {
            inner,
            adaptive: true,
            ip_version,
            pinned_hosts,
        }
    }
}

impl Resolve for ScopedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        if let Some((_, pinned_ip)) = self
            .pinned_hosts
            .iter()
            .find(|(h, _)| h.eq_ignore_ascii_case(&host))
        {
            let addr = SocketAddr::new(*pinned_ip, 0);
            return Box::pin(async move {
                let iter: Addrs = Box::new(std::iter::once(addr));
                Ok(iter)
            });
        }

        let resolver = Arc::clone(&self.inner);
        let ip_version = self.ip_version;
        let adaptive = self.adaptive;
        Box::pin(async move {
            let start = Instant::now();
            let ips = resolver
                .candidates(&host, ip_version, adaptive)
                .await
                .map_err(|e| {
                    Box::new(std::io::Error::other(e.to_string()))
                        as Box<dyn std::error::Error + Send + Sync>
                })?;
            crate::transport::dns_observed(start.elapsed());
            let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Returns the shared process-wide async DNS cache singleton.
pub fn global_dns_resolver() -> Arc<CachingDnsResolver> {
    static RESOLVER: OnceLock<Arc<CachingDnsResolver>> = OnceLock::new();
    Arc::clone(RESOLVER.get_or_init(|| Arc::new(CachingDnsResolver::new())))
}

/// Orders or filters a deduplicated IP slice according to `UpstreamIpVersion`.
pub fn order_ips_for_family(ips: &[IpAddr], family: UpstreamIpVersion) -> Vec<IpAddr> {
    match family {
        UpstreamIpVersion::Auto | UpstreamIpVersion::PreferIpv4 => ips.to_vec(),
        UpstreamIpVersion::Ipv4 => ips.iter().copied().filter(|ip| ip.is_ipv4()).collect(),
        UpstreamIpVersion::Ipv6 => ips.iter().copied().filter(|ip| ip.is_ipv6()).collect(),
        UpstreamIpVersion::PreferIpv6 => {
            let v6: Vec<IpAddr> = ips.iter().copied().filter(|ip| ip.is_ipv6()).collect();
            let v4: Vec<IpAddr> = ips.iter().copied().filter(|ip| ip.is_ipv4()).collect();
            let mut out = Vec::with_capacity(v6.len() + v4.len());
            let max_len = v6.len().max(v4.len());
            for i in 0..max_len {
                if let Some(&b) = v6.get(i) {
                    out.push(b);
                }
                if let Some(&a) = v4.get(i) {
                    out.push(a);
                }
            }
            out
        }
    }
}

/// Interleaves IPv4 and IPv6 addresses (IPv4 first for predictable VPS routing, then IPv6,
/// alternating) while deduplicating so Happy Eyeballs probes both address families rapidly.
fn interleave_dual_stack(ips: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in ips {
        match ip {
            IpAddr::V4(_) if !v4.contains(&ip) => v4.push(ip),
            IpAddr::V6(_) if !v6.contains(&ip) => v6.push(ip),
            _ => {}
        }
    }
    let mut out = Vec::with_capacity(v4.len() + v6.len());
    let max_len = v4.len().max(v6.len());
    for i in 0..max_len {
        if let Some(&a) = v4.get(i) {
            out.push(a);
        }
        if let Some(&b) = v6.get(i) {
            out.push(b);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[tokio::test]
    async fn prefers_successful_addresses_and_only_rotates_once_per_failure_burst() {
        let resolver = Arc::new(CachingDnsResolver::new());
        let a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let c = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let host = "origin.test";
        resolver.cache.write().insert(
            host.into(),
            CachedDnsEntry {
                ips: Arc::from([a, c, b]),
                resolved_at: Instant::now(),
                preferred: None,
                last_failure: None,
            },
        );
        resolver.success(host, b);
        resolver.success(host, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            resolver
                .candidates(host, UpstreamIpVersion::Auto, true)
                .await
                .unwrap(),
            vec![b, c, a]
        );
        assert_eq!(
            resolver
                .candidates(host, UpstreamIpVersion::Ipv4, true)
                .await
                .unwrap(),
            vec![b, a]
        );
        assert_eq!(
            resolver
                .candidates(host, UpstreamIpVersion::PreferIpv6, true)
                .await
                .unwrap(),
            vec![c, b, a]
        );
        assert_eq!(
            resolver
                .candidates(host, UpstreamIpVersion::Auto, false)
                .await
                .unwrap(),
            vec![a, c, b]
        );
        resolver.failed(host, false, true);
        resolver.failed(host, false, true);
        assert_eq!(
            resolver
                .candidates(host, UpstreamIpVersion::Auto, true)
                .await
                .unwrap()[0],
            a
        );
    }

    #[tokio::test]
    async fn cancelled_lookup_wakes_even_unpolled_waiters() {
        let resolver = Arc::new(CachingDnsResolver::new());
        let key = "localhost".to_owned();
        let notify = Arc::new(Notify::new());
        resolver
            .in_flight
            .lock()
            .insert(key.clone(), Arc::clone(&notify));
        let owner = PendingLookup {
            resolver: resolver.clone(),
            key: key.clone(),
        };
        let waiter = notify.notified_owned();
        drop(owner);
        assert!(resolver.in_flight.lock().is_empty());
        tokio::time::timeout(Duration::from_millis(100), waiter)
            .await
            .unwrap();
    }

    #[test]
    fn interleave_dual_stack_alternates_v4_and_v6_and_deduplicates() {
        let input = vec![
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)),
        ];
        let out = interleave_dual_stack(input);
        assert_eq!(
            out,
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)),
            ]
        );
    }

    #[tokio::test]
    async fn resolver_handles_ip_literals_and_caches_localhost() {
        let resolver = Arc::new(CachingDnsResolver::new());
        let literal = resolver.resolve_ips("127.0.0.1").await.unwrap();
        assert_eq!(literal.as_ref(), &[IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let bracketed = resolver.resolve_ips("[::1]").await.unwrap();
        assert_eq!(bracketed.as_ref(), &[IpAddr::V6(Ipv6Addr::LOCALHOST)]);

        let first = resolver.resolve_ips("localhost").await.unwrap();
        assert!(!first.is_empty());
        let second = resolver.resolve_ips("LOCALHOST").await.unwrap();
        assert_eq!(first.as_ref(), second.as_ref());
    }

    #[test]
    fn order_ips_for_family_supports_v6_v4_and_prefer_v6() {
        let v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let v6a = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1));
        let v6b = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 2));
        let dual = vec![v4, v6a, v6b];

        assert_eq!(
            order_ips_for_family(&dual, UpstreamIpVersion::Auto),
            vec![v4, v6a, v6b]
        );
        assert_eq!(
            order_ips_for_family(&dual, UpstreamIpVersion::PreferIpv6),
            vec![v6a, v4, v6b]
        );
        assert_eq!(
            order_ips_for_family(&dual, UpstreamIpVersion::Ipv6),
            vec![v6a, v6b]
        );
        assert_eq!(
            order_ips_for_family(&dual, UpstreamIpVersion::Ipv4),
            vec![v4]
        );
    }
}
