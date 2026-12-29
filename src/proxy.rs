use crate::client_ip::{ClientInfo, InboundPeer, IpRateLimiter, apply_upstream_client_ip_headers};
use crate::config::{
    AuthProxyMode, ExposeInfoMode, ListenerPlan, ProxyProfile, ProxyProtocol, RuntimeConfig,
    ServerConfig, UpstreamIpVersion, normalized_base_url, redact_proxy_url,
    should_bypass_outbound_proxy, strip_host_port,
};
use crate::discovery::{DiscoveryManager, ResolvedUpstreams};
use crate::dns::{ScopedDnsResolver, global_dns_resolver};
use crate::media_cache::{
    CacheKey, CompactMeta, IMMUTABLE_MEDIA_CACHE_CONTROL, InFlightGuard, InFlightOutcome,
    MAX_PRELOAD_SCAN_RAW_BYTES, MAX_THUMBNAIL_FALLBACK_BYTES, MediaCache, MediaCacheTeeStream,
    MediaPreloader, MediaRouteInfo, NO_STORE_CACHE_CONTROL, PRIVATE_MEDIA_CACHE_CONTROL,
    PreloadScanTeeStream, allows_media_storage, build_compact_meta_from_headers,
    cache_key_for_download, extract_bearer_token, is_cacheable_media_headers,
    is_fallback_image_headers, is_preload_scan_path, parse_matrix_media_route,
};
use crate::metrics::{ActiveRequestGuard, ProxyMetrics};
use crate::ppv2_client::{MAX_METADATA_BODY_BYTES, OutboundBody, Ppv2Client, maybe_gunzip};
use crate::rewrite::{PublicContext, RewriteEngine, build_upstream_target_url};
use crate::root_page::build_matrix_root_response;
use crate::router::{RouteTarget, VhostRouter, classify_request, extract_request_host};
use crate::transport::{Lease, Scheduler, Traffic};
use crate::ws::{
    build_client_tls_config, build_client_tls_config_owned, is_websocket_upgrade, proxy_websocket,
    reqwest_url_for_sni, trim_ipv6_brackets,
};
use ahash::{AHashMap, AHashSet};
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use axum::routing::any;
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use hyper::body::Body as HttpBody;
use serde::Serialize;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::{debug, error, warn};
use url::Url;

/// Result summary returned after a successful live hot reload.
#[derive(Debug, Clone, Serialize)]
pub struct ReloadReport {
    pub generation: u64,
    pub reason: String,
    pub listeners: Vec<String>,
    pub profiles: Vec<String>,
    pub added_listeners: Vec<String>,
    pub removed_listeners: Vec<String>,
}

/// Callback invoked by `POST /_proxy/reload` to trigger an atomic live reload.
pub type ReloadFn = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = std::result::Result<ReloadReport, String>> + Send>>
        + Send
        + Sync,
>;

/// Hot-swappable handle shared across all connections on a listening socket.
/// Uses wait-free `ArcSwap` so hot-path request dispatch acquires zero locks (~2ns atomic load).
pub struct LiveListener {
    state: ArcSwap<ListenerState>,
    pub metrics: Arc<ProxyMetrics>,
    reload_fn: Option<ReloadFn>,
}

impl LiveListener {
    pub fn new(
        initial: Arc<ListenerState>,
        metrics: Arc<ProxyMetrics>,
        reload_fn: Option<ReloadFn>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: ArcSwap::new(initial),
            metrics,
            reload_fn,
        })
    }

    pub fn static_only(initial: Arc<ListenerState>) -> Arc<Self> {
        let metrics = Arc::clone(&initial.metrics);
        Self::new(initial, metrics, None)
    }

    /// Wait-free lock-free atomic snapshot of the current listener state.
    pub fn current(&self) -> Arc<ListenerState> {
        self.state.load_full()
    }

    /// Atomically replaces the active listener state (zero downtime for in-flight requests).
    pub fn swap(&self, next: Arc<ListenerState>) {
        self.state.store(next);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SharedClientKey {
    outbound_proxy: Option<String>,
    outbound_proxy_direct: bool,
    outbound_no_proxy: Vec<String>,
    ip_version: UpstreamIpVersion,
    pinned_sni_hosts: Vec<(String, IpAddr)>,
    preserve_host: bool,
    connect_timeout_secs: u64,
    request_timeout_secs: u64,
    danger_accept_invalid_certs: bool,
}

#[derive(Clone)]
struct SharedClientBundle {
    stream_client: reqwest::Client,
    rewrite_client: Option<reqwest::Client>,
    well_known_client: Option<reqwest::Client>,
    ws_tls_config: Arc<rustls::ClientConfig>,
}

/// Deduplicates `reqwest::Client` pools and TLS configs across profiles sharing identical outbound
/// transport settings. Generic `mode = "web"` profiles allocate ONLY `stream_client` (zero unused
/// rewrite/well-known pools!), drastically reducing idle memory footprint.
#[derive(Default)]
struct ClientPoolRegistry {
    bundles: AHashMap<SharedClientKey, SharedClientBundle>,
}

impl ClientPoolRegistry {
    fn get_or_build(
        &mut self,
        server: &ServerConfig,
        profile: &ProxyProfile,
    ) -> Result<SharedClientBundle> {
        let needs_matrix_clients = !profile.mode.is_web();
        let needs_well_known_client =
            needs_matrix_clients && profile.upstream.upstream_matrix_server_name.is_some();
        let pinned_sni_hosts = collect_pinned_sni_hosts(profile);
        let key = SharedClientKey {
            outbound_proxy: profile.upstream.outbound_proxy.clone(),
            outbound_proxy_direct: profile.upstream.outbound_proxy_direct,
            outbound_no_proxy: profile.upstream.outbound_no_proxy.clone(),
            ip_version: profile.upstream.upstream_ip_version,
            pinned_sni_hosts: pinned_sni_hosts.clone(),
            preserve_host: profile.web.preserve_host,
            connect_timeout_secs: profile.upstream.connect_timeout_secs,
            request_timeout_secs: profile.upstream.request_timeout_secs,
            danger_accept_invalid_certs: profile.upstream.danger_accept_invalid_certs,
        };
        if let Some(existing) = self.bundles.get_mut(&key) {
            if needs_matrix_clients && existing.rewrite_client.is_none() {
                existing.rewrite_client = Some(build_http_client(
                    server,
                    profile,
                    &pinned_sni_hosts,
                    true,
                    false,
                )?);
            }
            if needs_well_known_client && existing.well_known_client.is_none() {
                existing.well_known_client = Some(build_http_client(
                    server,
                    profile,
                    &pinned_sni_hosts,
                    true,
                    true,
                )?);
            }
            return Ok(existing.clone());
        }
        let bundle = SharedClientBundle {
            stream_client: build_http_client(server, profile, &pinned_sni_hosts, false, false)?,
            rewrite_client: if needs_matrix_clients {
                Some(build_http_client(
                    server,
                    profile,
                    &pinned_sni_hosts,
                    true,
                    false,
                )?)
            } else {
                None
            },
            well_known_client: if needs_well_known_client {
                Some(build_http_client(
                    server,
                    profile,
                    &pinned_sni_hosts,
                    true,
                    true,
                )?)
            } else {
                None
            },
            ws_tls_config: build_client_tls_config(
                profile.upstream.danger_accept_invalid_certs,
                &[b"http/1.1".as_slice()],
            )?,
        };
        self.bundles.insert(key, bundle.clone());
        Ok(bundle)
    }
}

pub struct ProxyInstance {
    scheduler: Scheduler,
    auth_lane: crate::transport::Lane,
    profile_limit: Option<Arc<Semaphore>>,
    pub profile: Arc<ProxyProfile>,
    /// Precomputed `PublicContext` when `matrix_proxy_public_url` is configured (zero allocs per request).
    pub static_public_ctx: Option<PublicContext>,
    /// Matrix discovery manager (allocated ONLY for `ProxyMode::Matrix` profiles).
    pub discovery: Option<Arc<DiscoveryManager>>,
    /// Precomputed static upstream descriptor for `ProxyMode::Web` profiles (~2ns Arc borrow, zero locks).
    pub web_upstreams: Option<Arc<ResolvedUpstreams>>,
    /// Streaming HTTP client (preserves upstream Content-Encoding byte-for-byte).
    pub stream_client: reqwest::Client,
    /// Rewriting HTTP client (auto-decompresses gzip/br/deflate for Matrix Auth JSON/HTML rewriting).
    pub rewrite_client: Option<reqwest::Client>,
    /// Native Hyper + Rustls HTTP/2+HTTP/1.1 client with outbound PROXY Protocol v2.
    pub ppv2_client: Option<Arc<Ppv2Client>>,
    /// Cached Rustls ClientConfig for WebSocket tunnels (HTTP/1.1 ALPN).
    pub ws_tls_config: Arc<rustls::ClientConfig>,
    /// Optional proactive background media preloader (active when media cache + media_preload are enabled).
    pub preloader: Option<Arc<MediaPreloader>>,
}

impl ProxyInstance {
    pub fn build(
        server: &ServerConfig,
        profile: ProxyProfile,
        metrics: Option<Arc<ProxyMetrics>>,
        media_cache: Option<Arc<MediaCache>>,
    ) -> Result<Arc<Self>> {
        let mut reg = ClientPoolRegistry::default();
        Self::build_with_registry(server, profile, metrics, media_cache, &mut reg)
    }

    fn build_with_registry(
        server: &ServerConfig,
        profile: ProxyProfile,
        metrics: Option<Arc<ProxyMetrics>>,
        media_cache: Option<Arc<MediaCache>>,
        registry: &mut ClientPoolRegistry,
    ) -> Result<Arc<Self>> {
        let profile = Arc::new(profile);
        let static_public_ctx = PublicContext::from_profile_static(&profile);
        let bundle = registry.get_or_build(server, &profile)?;

        warn_if_pp_on_standard_https_port(&profile);

        let ppv2_client = if profile.uses_outbound_proxy_protocol() {
            Some(Arc::new(Ppv2Client::new(
                server,
                profile.upstream.outbound_proxy.as_deref(),
                profile.upstream.outbound_no_proxy.clone(),
                profile.upstream.upstream_ip_version,
                profile.upstream.connect_timeout_secs,
                profile.upstream.danger_accept_invalid_certs,
                metrics.clone(),
            )?))
        } else {
            None
        };

        let (discovery, web_upstreams) = if profile.mode.is_web() {
            let upstream_raw = profile
                .upstream
                .upstream_matrix_server_url
                .as_deref()
                .ok_or_else(|| {
                    anyhow::anyhow!("web profile '{}' missing upstream_url", profile.name)
                })?;
            let upstream_url = Url::parse(upstream_raw).with_context(|| {
                format!(
                    "invalid upstream_url '{upstream_raw}' in web profile '{}'",
                    profile.name
                )
            })?;
            (
                None,
                Some(Arc::new(ResolvedUpstreams::new(
                    upstream_url,
                    None,
                    None,
                    None,
                    Vec::new(),
                ))),
            )
        } else {
            let rw_client = bundle
                .rewrite_client
                .clone()
                .unwrap_or_else(|| bundle.stream_client.clone());
            let wk_client = bundle
                .well_known_client
                .clone()
                .unwrap_or_else(|| rw_client.clone());
            (
                Some(Arc::new(DiscoveryManager::new(
                    Arc::clone(&profile),
                    rw_client,
                    wk_client,
                    ppv2_client.clone(),
                ))),
                None,
            )
        };

        let preloader = if !profile.mode.is_web()
            && profile.media.cache_enabled
            && profile.media.preload_enabled
            && let (Some(cache), Some(m)) = (media_cache, metrics)
        {
            Some(MediaPreloader::spawn(
                Arc::clone(&profile),
                cache,
                m,
                bundle.stream_client.clone(),
                ppv2_client.clone(),
            ))
        } else {
            None
        };

        Ok(Arc::new(Self {
            auth_lane: Default::default(),
            scheduler: Scheduler::new(&server.transport),
            profile_limit: capacity(profile.max_concurrent_requests),
            profile,
            static_public_ctx,
            discovery,
            web_upstreams,
            stream_client: bundle.stream_client,
            rewrite_client: bundle.rewrite_client,
            ppv2_client,
            ws_tls_config: bundle.ws_tls_config,
            preloader,
        }))
    }

    pub async fn resolve_upstreams(&self) -> Result<Arc<ResolvedUpstreams>> {
        if let Some(web) = &self.web_upstreams {
            return Ok(Arc::clone(web));
        }
        self.discovery
            .as_ref()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "missing discovery manager for profile '{}'",
                    self.profile.name
                )
            })?
            .get_upstreams()
            .await
    }

    #[inline]
    pub fn rewrite_client(&self) -> &reqwest::Client {
        self.rewrite_client.as_ref().unwrap_or(&self.stream_client)
    }

    /// Zero-allocation borrow of precomputed `PublicContext` when `matrix_proxy_public_url` is set.
    #[inline]
    pub fn resolve_public_context<'a>(
        &'a self,
        client: &ClientInfo,
        headers: &HeaderMap,
    ) -> Cow<'a, PublicContext> {
        if let Some(static_ctx) = &self.static_public_ctx {
            Cow::Borrowed(static_ctx)
        } else {
            Cow::Owned(PublicContext::from_request(&self.profile, client, headers))
        }
    }
}

fn warn_if_pp_on_standard_https_port(profile: &ProxyProfile) {
    for (label, proto, raw_url) in [
        (
            "upstream_matrix_server_url",
            profile.matrix_proxy_protocol(),
            profile.upstream.upstream_matrix_server_url.as_deref(),
        ),
        (
            "upstream_matrix_auth_url",
            profile.auth_proxy_protocol(),
            profile.upstream.upstream_matrix_auth_url.as_deref(),
        ),
    ] {
        if proto.is_enabled()
            && let Some(raw) = raw_url
            && let Ok(u) = Url::parse(raw)
            && u.scheme().eq_ignore_ascii_case("https")
            && u.port().is_none()
        {
            warn!(
                profile = %profile.name,
                field = label,
                proxy_protocol = %proto,
                upstream = %raw,
                "outbound PROXY Protocol is enabled on default HTTPS port 443; ensure the upstream proxy (Nginx `proxy_protocol` / HAProxy `accept-proxy` / Envoy) explicitly expects PROXY Protocol on 443 (public third-party Matrix servers will reject it with TLS handshake errors)"
            );
        }
    }
}

fn capacity(n: usize) -> Option<Arc<Semaphore>> {
    (n > 0).then(|| Arc::new(Semaphore::new(n)))
}
pub struct ListenerState {
    background_limit: Option<Arc<Semaphore>>,
    pub runtime: Arc<RuntimeConfig>,
    pub plan: ListenerPlan,
    pub vhost: VhostRouter<ProxyInstance>,
    pub concurrency: Option<Arc<Semaphore>>,
    pub rate_limiter: Option<Arc<IpRateLimiter>>,
    pub listener_is_tls: bool,
    pub metrics: Arc<ProxyMetrics>,
    pub media_cache: Option<Arc<MediaCache>>,
    pub health_path: String,
    pub health_path_slash: String,
    pub info_path: String,
    pub info_path_slash: String,
    pub metrics_path: String,
    pub metrics_path_slash: String,
    pub reload_path: String,
    pub reload_path_slash: String,
}

impl ListenerState {
    pub fn build(runtime: Arc<RuntimeConfig>, plan: ListenerPlan) -> Result<Arc<Self>> {
        Self::build_with_metrics(runtime, plan, Arc::new(ProxyMetrics::new()))
    }

    pub fn build_with_metrics(
        runtime: Arc<RuntimeConfig>,
        plan: ListenerPlan,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Arc<Self>> {
        let media_cache = if runtime.server.media_cache.enabled {
            Some(MediaCache::new(
                runtime.server.media_cache.clone(),
                Arc::clone(&metrics),
            ))
        } else {
            None
        };
        Self::build_with_shared(runtime, plan, metrics, media_cache)
    }

    pub fn build_with_shared(
        runtime: Arc<RuntimeConfig>,
        plan: ListenerPlan,
        metrics: Arc<ProxyMetrics>,
        media_cache: Option<Arc<MediaCache>>,
    ) -> Result<Arc<Self>> {
        let mut entries = Vec::with_capacity(plan.profiles.len());
        let mut client_registry = ClientPoolRegistry::default();
        for profile in &plan.profiles {
            let inst = ProxyInstance::build_with_registry(
                &runtime.server,
                profile.clone(),
                Some(Arc::clone(&metrics)),
                media_cache.clone(),
                &mut client_registry,
            )?;
            entries.push((
                profile.route_hosts.clone(),
                profile.is_default,
                profile.strict_host_match,
                inst,
            ));
        }
        let vhost = VhostRouter::build(entries);
        let concurrency = if runtime.server.max_concurrent_requests > 0 {
            Some(Arc::new(Semaphore::new(
                runtime.server.max_concurrent_requests,
            )))
        } else {
            None
        };
        let rate_limiter = IpRateLimiter::new(
            runtime.server.rate_limit_rps,
            runtime.server.rate_limit_burst,
        )
        .map(Arc::new);
        let listener_is_tls = plan.tls_enabled();

        let prefix = plan.proxy_prefix.trim_end_matches('/');
        let health_path = format!("{prefix}/health");
        let health_path_slash = format!("{health_path}/");
        let info_path = format!("{prefix}/info");
        let info_path_slash = format!("{info_path}/");
        let metrics_path = format!("{prefix}/metrics");
        let metrics_path_slash = format!("{metrics_path}/");
        let reload_path = format!("{prefix}/reload");
        let reload_path_slash = format!("{reload_path}/");

        let max = runtime.server.max_concurrent_requests;
        let reserve = max / 100 * runtime.server.transport.reserved_api_concurrency_percent
            + max % 100 * runtime.server.transport.reserved_api_concurrency_percent / 100;
        let background_limit = (reserve > 0).then(|| Arc::new(Semaphore::new(max - reserve)));
        Ok(Arc::new(Self {
            background_limit,
            runtime,
            plan,
            vhost,
            concurrency,
            rate_limiter,
            listener_is_tls,
            metrics,
            media_cache,
            health_path,
            health_path_slash,
            info_path,
            info_path_slash,
            metrics_path,
            metrics_path_slash,
            reload_path,
            reload_path_slash,
        }))
    }

    /// Concurrently warms up discovery (Matrix) and async DNS cache (Matrix & Web) across all profiles
    /// on this listener (bounded per-profile timeout so one unreachable upstream never stalls startup).
    pub async fn warm_up_discovery(&self) -> Result<()> {
        let futs = self.vhost.instances().iter().map(|inst| async move {
            let may_resolve = |host: &str| {
                inst.profile.upstream.outbound_proxy.is_none()
                    || should_bypass_outbound_proxy(host, &inst.profile.upstream.outbound_no_proxy)
            };
            if let Some(web) = &inst.web_upstreams {
                if let Some(host) = web.matrix_url.host_str().filter(|h| may_resolve(h)) {
                    global_dns_resolver().prewarm(host);
                }
                return Ok(());
            }
            let Some(discovery) = &inst.discovery else {
                return Ok(());
            };
            let res =
                tokio::time::timeout(Duration::from_secs(10), discovery.initial_resolve()).await;
            match res {
                Ok(Ok(resolved)) => {
                    // Pre-warm in-process DNS cache for both Matrix & Auth origins and prime an
                    // idle HTTP/2 connection for ordinary API calls. Dedicated sync and
                    // bulk clients are created only when a real request needs them.
                    let dns = global_dns_resolver();
                    if let Some(host) = resolved.matrix_url.host_str().filter(|h| may_resolve(h)) {
                        dns.prewarm(host);
                    }
                    if let Some(auth_url) = resolved.auth_url.as_ref()
                        && let Some(host) = auth_url.host_str().filter(|h| may_resolve(h))
                    {
                        dns.prewarm(host);
                    }
                    if !inst.profile.matrix_proxy_protocol().is_enabled() {
                        let warm_client = inst.stream_client.clone();
                        let warm_url = build_upstream_target_url(
                            &resolved.matrix_url,
                            "/_matrix/client/versions",
                        );
                        let host_ov = inst.profile.upstream.upstream_matrix_host_header.clone();
                        let warm_url = reqwest_url_for_sni(
                            &warm_url,
                            host_ov.as_deref(),
                            inst.profile.upstream.outbound_proxy.is_some(),
                        );
                        tokio::spawn(async move {
                            let mut req = warm_client.get(warm_url).timeout(Duration::from_secs(5));
                            if let Some(h) = host_ov {
                                req = req.header(reqwest::header::HOST, h);
                            }
                            if let Ok(mut resp) = req.send().await {
                                // Drain normal probes for reuse without buffering unbounded data.
                                let mut remaining = MAX_METADATA_BODY_BYTES;
                                while let Ok(Some(chunk)) = resp.chunk().await {
                                    let Some(next) = remaining.checked_sub(chunk.len()) else {
                                        break;
                                    };
                                    remaining = next;
                                }
                            }
                        });
                    }
                    Ok(())
                }
                Ok(Err(err)) => {
                    if inst.profile.upstream.upstream_matrix_server_url.is_none() {
                        Err(err).with_context(|| {
                            format!(
                                "startup upstream auto-discovery failed for profile '{}'",
                                inst.profile.name
                            )
                        })
                    } else {
                        warn!(
                            profile = %inst.profile.name,
                            error = %err,
                            "initial upstream discovery probe had warnings; will retry lazily"
                        );
                        Ok(())
                    }
                }
                Err(_) => {
                    if inst.profile.upstream.upstream_matrix_server_url.is_none() {
                        anyhow::bail!(
                            "startup upstream auto-discovery timed out for profile '{}'",
                            inst.profile.name
                        );
                    }
                    warn!(
                        profile = %inst.profile.name,
                        "initial upstream discovery probe timed out; will retry lazily"
                    );
                    Ok(())
                }
            }
        });

        for result in futures_util::future::join_all(futs).await {
            result?;
        }
        Ok(())
    }
}

pub fn build_listener_router(state: Arc<ListenerState>) -> Router {
    build_live_listener_router(LiveListener::static_only(state))
}

pub fn build_live_listener_router(live: Arc<LiveListener>) -> Router {
    Router::new().fallback(any(handle_request)).with_state(live)
}

fn collect_pinned_sni_hosts(profile: &ProxyProfile) -> Vec<(String, IpAddr)> {
    if profile.upstream.outbound_proxy.is_some() {
        return Vec::new();
    }
    let mut pins = Vec::new();
    let pairs = [
        (
            profile.upstream.upstream_matrix_server_url.as_deref(),
            profile.upstream.upstream_matrix_host_header.as_deref(),
        ),
        (
            profile.upstream.upstream_matrix_auth_url.as_deref(),
            profile.upstream.upstream_auth_host_header.as_deref(),
        ),
    ];
    for (url_opt, host_ov_opt) in pairs {
        let (Some(raw_url), Some(host_ov)) = (url_opt, host_ov_opt) else {
            continue;
        };
        let Ok(parsed) = Url::parse(raw_url) else {
            continue;
        };
        if !parsed.scheme().eq_ignore_ascii_case("https") {
            continue;
        }
        let Some(raw_host) = parsed.host_str() else {
            continue;
        };
        let Ok(ip) = trim_ipv6_brackets(raw_host).parse::<IpAddr>() else {
            continue;
        };
        let sni_host = trim_ipv6_brackets(strip_host_port(host_ov.trim())).to_ascii_lowercase();
        if !sni_host.is_empty()
            && sni_host.parse::<IpAddr>().is_err()
            && !pins.iter().any(|(h, _)| h == &sni_host)
        {
            pins.push((sni_host, ip));
        }
    }
    pins
}

fn build_http_client(
    server: &ServerConfig,
    profile: &ProxyProfile,
    pinned_sni_hosts: &[(String, IpAddr)],
    auto_decompress: bool,
    follow_redirects: bool,
) -> Result<reqwest::Client> {
    let redirect_policy = if follow_redirects {
        reqwest::redirect::Policy::limited(3)
    } else {
        reqwest::redirect::Policy::none()
    };
    // reqwest derives H2 :authority from its URL. Preserve dynamic Host over
    // H1 without letting it change the connection target or TLS identity.
    let alpn: &[&[u8]] = if profile.web.preserve_host {
        &[b"http/1.1"]
    } else {
        &[b"h2", b"http/1.1"]
    };
    let tls_cfg =
        build_client_tls_config_owned(profile.upstream.danger_accept_invalid_certs, alpn)?;
    let dns_resolver = Arc::new(
        ScopedDnsResolver::new(
            global_dns_resolver(),
            profile.upstream.upstream_ip_version,
            pinned_sni_hosts.to_vec(),
        )
        .adaptive(server.transport.adaptive_ip_selection),
    );
    let mut builder = reqwest::Client::builder()
        .redirect(redirect_policy)
        .dns_resolver(dns_resolver)
        .use_preconfigured_tls(tls_cfg)
        .connect_timeout(Duration::from_secs(
            profile.upstream.connect_timeout_secs.max(1),
        ))
        .pool_max_idle_per_host(server.pool_max_idle_per_host.max(1))
        .pool_idle_timeout(Duration::from_secs(server.pool_idle_timeout_secs))
        .tcp_nodelay(server.tcp_nodelay)
        .http2_adaptive_window(true)
        .http2_max_frame_size(32 * 1024)
        .connector_layer(crate::transport::DialLayer)
        .http2_keep_alive_interval(
            (server.transport.h2_keepalive_interval_secs > 0)
                .then(|| Duration::from_secs(server.transport.h2_keepalive_interval_secs)),
        )
        .http2_keep_alive_timeout(Duration::from_secs(
            server.transport.h2_keepalive_timeout_secs,
        ))
        .http2_keep_alive_while_idle(true);

    if server.tcp_keepalive_secs > 0 {
        builder = builder
            .tcp_keepalive(Duration::from_secs(server.tcp_keepalive_secs))
            .tcp_keepalive_interval(Duration::from_secs(5))
            .tcp_keepalive_retries(3);
    }
    if profile.upstream.request_timeout_secs > 0 {
        builder = builder.timeout(Duration::from_secs(profile.upstream.request_timeout_secs));
    }
    if !auto_decompress {
        builder = builder.no_gzip().no_brotli().no_deflate();
    }
    if let Some(proxy_url) = &profile.upstream.outbound_proxy {
        // Validate proxy URL eagerly and use a unified custom matcher so CIDR/IP/domain
        // `outbound_no_proxy` rules match 100% identically across HTTP, WebSocket, and PROXY Protocol.
        let parsed_proxy = Url::parse(proxy_url).with_context(|| {
            format!(
                "invalid outbound proxy '{}' in profile '{}'",
                redact_proxy_url(proxy_url),
                profile.name
            )
        })?;
        let no_proxy_rules = profile.upstream.outbound_no_proxy.clone();
        let proxy = reqwest::Proxy::custom(move |target_url| {
            if let Some(host) = target_url.host_str()
                && should_bypass_outbound_proxy(host, &no_proxy_rules)
            {
                return None;
            }
            Some(parsed_proxy.clone())
        });
        // Explicitly replace ambient env proxies with the configured proxy + no_proxy rules.
        builder = builder.no_proxy().proxy(proxy);
    } else if profile.upstream.outbound_proxy_direct {
        builder = builder.no_proxy();
    }

    builder
        .build()
        .context("failed to build reqwest HTTP client")
}

// Keep the permit and active-request gauge through the final frame, client
// cancellation, or WebSocket tunnel teardown.
pub(crate) struct RequestGuards {
    _request: ActiveRequestGuard,
    _permits: [Option<tokio::sync::OwnedSemaphorePermit>; 3],
    lease: Lease,
}

struct TrackedBody {
    body: Body,
    guards: Option<Arc<RequestGuards>>,
    metrics: Option<Arc<ProxyMetrics>>,
    idle: Option<Duration>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl HttpBody for TrackedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if frame.is_pending() {
            if let Some(idle) = self.idle {
                let timer = self
                    .timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
                if timer.as_mut().poll(cx).is_ready() {
                    if let Some(m) = &self.metrics {
                        m.upstream.idle_timeouts.fetch_add(1, Ordering::Relaxed);
                    }
                    self.guards.take();
                    return std::task::Poll::Ready(Some(Err(axum::Error::new(
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream body stalled"),
                    ))));
                }
            }
        } else {
            self.timer = None;
            if let Some(m) = &self.metrics
                && let std::task::Poll::Ready(Some(Ok(frame))) = &frame
                && let Some(data) = frame.data_ref()
            {
                let counter = if self.guards.is_some() {
                    &m.upstream.bytes_sent
                } else {
                    &m.upstream.bytes_received
                };
                counter.fetch_add(data.len() as u64, Ordering::Relaxed);
            }
        }
        if matches!(frame, std::task::Poll::Ready(None | Some(Err(_)))) || self.body.is_end_stream()
        {
            self.guards.take();
        }
        frame
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

async fn handle_request(
    State(live): State<Arc<LiveListener>>,
    mut req: Request<Body>,
) -> Response<Body> {
    let state = live.current();
    let method = req.method().clone();

    // 1. Fast-path listener liveness probe (always 200 OK regardless of Host header or upstream state).
    {
        let path = req.uri().path();
        if path == state.health_path || path == state.health_path_slash {
            return json_response(
                StatusCode::OK,
                &json!({
                    "status": "ok",
                    "service": "matrix-proxy",
                    "version": env!("CARGO_PKG_VERSION"),
                    "generation": live.metrics.generation(),
                    "listener": state.plan.listen.to_string(),
                    "profiles": state.vhost.instances().len(),
                }),
                false,
            );
        }
    }

    // Normalize HTTP/2 :authority for vhosts, public URLs and auth routing.
    if let Some(authority) = req.uri().authority() {
        let Ok(host) = HeaderValue::from_str(authority.as_str()) else {
            return plain_error(StatusCode::BAD_REQUEST, "Invalid authority");
        };
        if !crate::rewrite::is_safe_host_header(authority.as_str())
            || req
                .headers()
                .get(http::header::HOST)
                .is_some_and(|h| !h.as_bytes().eq_ignore_ascii_case(host.as_bytes()))
        {
            return plain_error(StatusCode::BAD_REQUEST, "Invalid or conflicting authority");
        }
        req.headers_mut().insert(http::header::HOST, host);
    }
    let request_guard = live.metrics.track_request();

    // 3. Extract verified real client IP (anti-spoofing protected; borrows headers with zero clone).
    let inbound = req
        .extensions()
        .get::<InboundPeer>()
        .copied()
        .unwrap_or_else(|| {
            let peer_addr = req
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0)
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
            InboundPeer {
                physical_peer: peer_addr,
                ppv2_client: None,
            }
        });

    let client = ClientInfo::extract_with_ppv2(
        &state.runtime,
        inbound.physical_peer,
        inbound.ppv2_client,
        req.headers(),
        state.listener_is_tls,
    );

    // 4. Optional per-IP rate limiting.
    if let Some(limiter) = &state.rate_limiter
        && !limiter.allow(client.client_ip)
    {
        live.metrics
            .rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
        let mut resp = json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "M_LIMIT_EXCEEDED",
            "Too many requests",
        );
        resp.headers_mut()
            .insert(http::header::RETRY_AFTER, HeaderValue::from_static("1"));
        return resp;
    }

    let req_host = extract_request_host(&client, req.headers());

    // 5. Listener-level management endpoints (`/info`, `/metrics`, `POST /reload`) gated by `expose_info` ACL.
    if req.uri().path() == state.info_path || req.uri().path() == state.info_path_slash {
        if let Some(denied) = check_info_access(&state, &client) {
            return denied;
        }
        if let Some(inst) = state.vhost.resolve(req_host)
            && let Ok(upstreams) = inst.resolve_upstreams().await
        {
            let public = inst.resolve_public_context(&client, req.headers());
            return handle_profile_info(&state, &live.metrics, &inst, &public, &upstreams, &client);
        }
        return handle_listener_summary_info(&state, &live.metrics, &client);
    }

    if req.uri().path() == state.metrics_path || req.uri().path() == state.metrics_path_slash {
        if let Some(denied) = check_info_access(&state, &client) {
            return denied;
        }
        let body = live
            .metrics
            .render_prometheus(state.runtime.listeners.len(), state.vhost.instances().len());
        return Response::builder()
            .status(StatusCode::OK)
            .header(
                http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )
            .header("x-content-type-options", "nosniff")
            .body(Body::from(body))
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }

    if req.uri().path() == state.reload_path || req.uri().path() == state.reload_path_slash {
        if let Some(denied) = check_info_access(&state, &client) {
            return denied;
        }
        if method != Method::POST {
            let mut resp = json_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "M_UNRECOGNIZED",
                "Use POST to trigger a hot reload",
            );
            resp.headers_mut()
                .insert(http::header::ALLOW, HeaderValue::from_static("POST"));
            return resp;
        }
        let Some(reload_fn) = &live.reload_fn else {
            return json_error(
                StatusCode::NOT_IMPLEMENTED,
                "M_UNKNOWN",
                "Hot reload is unavailable without a configuration file",
            );
        };
        return match (reload_fn)().await {
            Ok(report) => json_response(
                StatusCode::OK,
                &json!({
                    "status": "reloaded",
                    "report": report,
                }),
                false,
            ),
            Err(err) => json_error(
                StatusCode::BAD_REQUEST,
                "M_UNKNOWN",
                &format!("Hot reload rejected (previous config kept active): {err}"),
            ),
        };
    }

    // 6. Resolve target upstream profile by Host (shared port) or dedicated port.
    let Some(inst) = state.vhost.resolve(req_host) else {
        warn!(
            listener = %state.plan.listen,
            host = ?req_host,
            client_ip = %client.client_ip,
            "unmatched Host header on multi-profile listener"
        );
        if state
            .vhost
            .instances()
            .iter()
            .all(|i| i.profile.mode.is_web())
        {
            return plain_error(StatusCode::MISDIRECTED_REQUEST, "Unknown host");
        }
        return json_error(
            StatusCode::MISDIRECTED_REQUEST,
            "M_NOT_FOUND",
            "No virtual host matches the requested Host",
        );
    };

    let public = inst.resolve_public_context(&client, req.headers());
    let target = classify_request(
        &inst.profile,
        &public,
        &client,
        req.headers(),
        &method,
        req.uri().path(),
        req.uri().query(),
    );

    debug!(
        profile = %inst.profile.name,
        client_ip = %client.client_ip,
        method = %method,
        path = %req.uri().path(),
        "routing request"
    );

    // Local zero-upstream fast paths: never fail even if upstream discovery is temporarily unreachable.
    match &target {
        RouteTarget::ProxyHealth => {
            return json_response(
                StatusCode::OK,
                &json!({
                    "status": "ok",
                    "service": "matrix-proxy",
                    "profile": inst.profile.name,
                    "mode": inst.profile.mode,
                    "version": env!("CARGO_PKG_VERSION"),
                }),
                false,
            );
        }
        RouteTarget::MatrixRootPage => {
            return build_matrix_root_response(&method);
        }
        _ => {}
    }

    let tuning = &state.runtime.server.transport;
    let traffic = Traffic::classify(&target, &req);
    let mut permits = [None, None, None];
    for (slot, limit) in permits.iter_mut().zip([
        if traffic != Traffic::Api {
            state.background_limit.as_ref()
        } else {
            None
        },
        inst.profile_limit.as_ref(),
        state.concurrency.as_ref(),
    ]) {
        if let Some(sem) = limit {
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                live.metrics
                    .concurrency_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
                let mut resp = json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "M_LIMIT_EXCEEDED",
                    "Proxy concurrency limit reached",
                );
                resp.headers_mut()
                    .insert(http::header::RETRY_AFTER, HeaderValue::from_static("1"));
                return resp;
            };
            *slot = Some(permit);
        }
    }
    let metrics = tuning.enable_upstream_metrics.then(|| live.metrics.clone());
    if metrics.is_some() && !req.body().is_end_stream() && !is_websocket_upgrade(req.headers()) {
        req = req.map(|body| {
            Body::new(TrackedBody {
                body,
                guards: None,
                metrics: metrics.clone(),
                idle: None,
                timer: None,
            })
        });
    }

    let upstreams = match inst.resolve_upstreams().await {
        Ok(u) => u,
        Err(err) => {
            live.metrics
                .upstream_errors_total
                .fetch_add(1, Ordering::Relaxed);
            error!(
                profile = %inst.profile.name,
                error = %format!("{err:#}"),
                "failed to resolve upstream service endpoints"
            );
            return json_error(
                StatusCode::BAD_GATEWAY,
                "M_UNKNOWN",
                "Failed to resolve upstream service",
            );
        }
    };

    let guards = Arc::new(RequestGuards {
        _request: request_guard,
        _permits: permits,
        lease: inst.scheduler.acquire(traffic, tuning),
    });
    if is_websocket_upgrade(req.headers()) {
        req.extensions_mut().insert(Arc::clone(&guards));
    }
    let response = match target {
        RouteTarget::ProxyHealth | RouteTarget::MatrixRootPage => unreachable!(),

        RouteTarget::ProxyInfo => {
            if let Some(denied) = check_info_access(&state, &client) {
                return denied;
            }
            handle_profile_info(&state, &live.metrics, &inst, &public, &upstreams, &client)
        }

        RouteTarget::WellKnownMatrixClient => {
            if method == Method::OPTIONS {
                return cors_preflight_response(req.headers(), false);
            }
            let rewriter = RewriteEngine::new(&inst.profile, &public, &upstreams);
            let doc = rewriter.build_well_known_client();
            let mut resp = json_response(StatusCode::OK, &doc, true);
            let ttl_secs = inst
                .discovery
                .as_ref()
                .map(|d| d.cache_ttl().as_secs())
                .unwrap_or(60);
            resp.headers_mut()
                .insert(http::header::CACHE_CONTROL, cache_control_header(ttl_secs));
            resp
        }

        RouteTarget::AuthMetadata { requested_path } => {
            if method == Method::OPTIONS {
                return cors_preflight_response(req.headers(), false);
            }
            handle_auth_metadata(
                &inst,
                &public,
                &upstreams,
                &client,
                &requested_path,
                req.headers(),
            )
            .await
        }

        RouteTarget::OidcDiscovery { upstream_path } => {
            if method == Method::OPTIONS {
                return cors_preflight_response(req.headers(), false);
            }
            handle_oidc_discovery(
                &inst,
                &public,
                &upstreams,
                &client,
                &upstream_path,
                req.headers(),
            )
            .await
        }

        RouteTarget::Matrix {
            upstream_path_and_query,
        } => {
            if method == Method::OPTIONS {
                return cors_preflight_response(req.headers(), false);
            }
            let target_url =
                build_upstream_target_url(&upstreams.matrix_url, &upstream_path_and_query);
            forward_request(
                &state,
                &inst,
                &public,
                &upstreams,
                &client,
                req,
                target_url,
                &guards.lease,
                ForwardKind::Matrix,
                false,
            )
            .await
        }

        RouteTarget::Auth {
            upstream_path_and_query,
            stripped_prefix,
        } => {
            if method == Method::OPTIONS {
                let trusted_origin = req
                    .headers()
                    .get(http::header::ORIGIN)
                    .and_then(|h| h.to_str().ok())
                    .is_some_and(|o| o == public.auth_origin() || o == public.matrix_origin());
                return cors_preflight_response(req.headers(), trusted_origin);
            }
            let auth_base = upstreams.effective_auth_url();
            let target_url = build_upstream_target_url(auth_base, &upstream_path_and_query);
            forward_request(
                &state,
                &inst,
                &public,
                &upstreams,
                &client,
                req,
                target_url,
                &guards.lease,
                ForwardKind::Auth,
                stripped_prefix,
            )
            .await
        }

        RouteTarget::Web {
            upstream_path_and_query,
        } => {
            // Generic HTTPS/HTTP web reverse-proxy: forward ALL HTTP methods (including OPTIONS)
            // verbatim to the upstream web server with zero Matrix CORS interception or buffering.
            let target_url =
                build_upstream_target_url(&upstreams.matrix_url, &upstream_path_and_query);
            forward_request(
                &state,
                &inst,
                &public,
                &upstreams,
                &client,
                req,
                target_url,
                &guards.lease,
                ForwardKind::Web,
                false,
            )
            .await
        }
    };
    if response.body().is_end_stream() {
        response
    } else {
        let sse = response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|m| m.trim().eq_ignore_ascii_case("text/event-stream"))
            });
        let idle = (!sse && tuning.upstream_body_idle_timeout_secs > 0)
            .then(|| Duration::from_secs(tuning.upstream_body_idle_timeout_secs));
        response.map(|body| {
            Body::new(TrackedBody {
                idle,
                timer: None,
                metrics,
                body,
                guards: Some(guards),
            })
        })
    }
}

fn check_info_access(state: &ListenerState, client: &ClientInfo) -> Option<Response<Body>> {
    match state.runtime.server.expose_info {
        ExposeInfoMode::Always => None,
        ExposeInfoMode::Disabled => Some(json_error(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Proxy info endpoint disabled",
        )),
        ExposeInfoMode::Trusted => {
            if state.runtime.is_trusted_proxy(client.client_ip) {
                None
            } else {
                Some(json_error(
                    StatusCode::FORBIDDEN,
                    "M_FORBIDDEN",
                    "Proxy info endpoint is restricted to trusted networks",
                ))
            }
        }
    }
}

fn runtime_metrics_json(state: &ListenerState, metrics: &ProxyMetrics) -> Value {
    json!({
        "config_generation": metrics.generation(),
        "reloads_total": metrics.reloads_total.load(Ordering::Relaxed),
        "reload_failures_total": metrics.reload_failures_total.load(Ordering::Relaxed),
        "last_reload_epoch_secs": metrics.last_reload_epoch_secs.load(Ordering::Relaxed),
        "uptime_secs": metrics.uptime_secs(),
        "requests_total": metrics.requests_total.load(Ordering::Relaxed),
        "requests_active": metrics.requests_active.load(Ordering::Relaxed),
        "upstream_errors_total": metrics.upstream_errors_total.load(Ordering::Relaxed),
        "upstream_retries_total": metrics.upstream_retries_total.load(Ordering::Relaxed),
        "proxy_protocol_retries_total": metrics.proxy_protocol_retries_total.load(Ordering::Relaxed),
        "hot_reload_enabled": state.runtime.server.hot_reload,
    })
}

fn handle_listener_summary_info(
    state: &ListenerState,
    metrics: &ProxyMetrics,
    client: &ClientInfo,
) -> Response<Body> {
    let profiles: Vec<Value> = state
        .vhost
        .instances()
        .iter()
        .map(|inst| {
            if inst.profile.mode.is_web() {
                json!({
                    "name": inst.profile.name,
                    "mode": inst.profile.mode,
                    "route_hosts": inst.profile.route_hosts,
                    "default": inst.profile.is_default,
                    "public_url": inst.profile.matrix_proxy_public_url.as_ref().map(normalized_base_url),
                    "upstream_url": inst.profile.upstream.upstream_matrix_server_url,
                    "preserve_host": inst.profile.web.preserve_host,
                    "rewrite_redirects": inst.profile.web.rewrite_redirects,
                    "rewrite_cookies": inst.profile.web.rewrite_cookies,
                    "outbound_proxy": inst.profile.upstream.outbound_proxy.as_deref().map(redact_proxy_url),
                    "upstream_ip_version": inst.profile.upstream.upstream_ip_version,
                    "upstream_proxy_protocol": inst.profile.matrix_proxy_protocol(),
                    "client_ip_mode": inst.profile.upstream.client_ip_mode,
                })
            } else {
                json!({
                    "name": inst.profile.name,
                    "mode": inst.profile.mode,
                    "route_hosts": inst.profile.route_hosts,
                    "default": inst.profile.is_default,
                    "matrix_proxy_public_url": inst.profile.matrix_proxy_public_url.as_ref().map(normalized_base_url),
                    "outbound_proxy": inst.profile.upstream.outbound_proxy.as_deref().map(redact_proxy_url),
                    "upstream_ip_version": inst.profile.upstream.upstream_ip_version,
                    "auth_proxy_mode": inst.profile.discovery.auth_proxy_mode,
                    "matrix_root_page": inst.profile.routing.matrix_root_page,
                    "matrix_rtc": inst.profile.matrix_rtc.info_json(),
                    "media_cache": inst.profile.media.cache_enabled,
                    "media_preload": inst.profile.media.preload_enabled,
                    "upstream_matrix_proxy_protocol": inst.profile.matrix_proxy_protocol(),
                    "upstream_auth_proxy_protocol": inst.profile.auth_proxy_protocol(),
                    "client_ip_mode": inst.profile.upstream.client_ip_mode,
                })
            }
        })
        .collect();

    let media_cache_info = state
        .media_cache
        .as_ref()
        .map(|c| c.stats_json())
        .unwrap_or_else(|| json!({ "enabled": false }));

    json_response(
        StatusCode::OK,
        &json!({
            "service": "matrix-proxy",
            "version": env!("CARGO_PKG_VERSION"),
            "listener": state.plan.listen.to_string(),
            "inbound_proxy_protocol": state.plan.inbound_proxy_protocol,
            "global_outbound_proxy": state.runtime.server.outbound_proxy.as_deref().map(redact_proxy_url),
            "shared_port": state.vhost.is_shared_port(),
            "seen_client_ip": client.client_ip.to_string(),
            "runtime": runtime_metrics_json(state, metrics),
            "media_cache": media_cache_info,
            "profiles": profiles,
        }),
        false,
    )
}

fn handle_profile_info(
    state: &ListenerState,
    metrics: &ProxyMetrics,
    inst: &ProxyInstance,
    public: &PublicContext,
    upstreams: &ResolvedUpstreams,
    client: &ClientInfo,
) -> Response<Body> {
    if inst.profile.mode.is_web() {
        let body = json!({
            "service": "matrix-proxy",
            "version": env!("CARGO_PKG_VERSION"),
            "profile": inst.profile.name,
            "mode": inst.profile.mode,
            "route_hosts": inst.profile.route_hosts,
            "inbound_proxy_protocol": state.plan.inbound_proxy_protocol,
            "seen_client_ip": client.client_ip.to_string(),
            "runtime": runtime_metrics_json(state, metrics),
            "public": {
                "public_url": normalized_base_url(&public.matrix_base),
            },
            "upstream": {
                "upstream_url": normalized_base_url(&upstreams.matrix_url),
                "outbound_proxy": inst.profile.upstream.outbound_proxy.as_deref().map(redact_proxy_url),
                "outbound_no_proxy": inst.profile.upstream.outbound_no_proxy,
                "client_ip_mode": inst.profile.upstream.client_ip_mode,
                "upstream_proxy_protocol": inst.profile.matrix_proxy_protocol(),
            },
            "web": inst.profile.web,
        });
        return json_response(StatusCode::OK, &body, false);
    }

    let media_cache_info = state
        .media_cache
        .as_ref()
        .map(|c| c.stats_json())
        .unwrap_or_else(|| json!({ "enabled": false }));

    let body = json!({
        "service": "matrix-proxy",
        "version": env!("CARGO_PKG_VERSION"),
        "profile": inst.profile.name,
        "mode": inst.profile.mode,
        "route_hosts": inst.profile.route_hosts,
        "inbound_proxy_protocol": state.plan.inbound_proxy_protocol,
        "seen_client_ip": client.client_ip.to_string(),
        "runtime": runtime_metrics_json(state, metrics),
        "media_cache": media_cache_info,
        "media": inst.profile.media,
        "public": {
            "matrix_proxy_public_url": normalized_base_url(&public.matrix_base),
            "matrix_proxy_public_auth_url": normalized_base_url(&public.auth_base),
            "dual_domain": public.dual_domain,
            "auth_mode": inst.profile.routing.auth_mode,
            "auth_prefix": public.auth_prefix,
        },
        "upstream": {
            "upstream_matrix_server_url": normalized_base_url(&upstreams.matrix_url),
            "upstream_matrix_auth_url": normalized_base_url(upstreams.effective_auth_url()),
            "auth_is_separate": upstreams.auth_is_separate(),
            "outbound_proxy": inst.profile.upstream.outbound_proxy.as_deref().map(redact_proxy_url),
            "outbound_no_proxy": inst.profile.upstream.outbound_no_proxy,
            "client_ip_mode": inst.profile.upstream.client_ip_mode,
            "upstream_matrix_proxy_protocol": inst.profile.matrix_proxy_protocol(),
            "upstream_auth_proxy_protocol": inst.profile.auth_proxy_protocol(),
        },
        "discovery": {
            "auth_proxy_mode": inst.profile.discovery.auth_proxy_mode,
            "matrix_rtc": inst.profile.matrix_rtc.info_json(),
            "rewrite_issuer": inst.profile.discovery.rewrite_issuer,
            "rewrite_auth_body": inst.profile.discovery.rewrite_auth_body,
            "observed_auth_origins": upstreams.observed_auth_origins,
        }
    });
    json_response(StatusCode::OK, &body, false)
}

fn cache_control_header(ttl_secs: u64) -> HeaderValue {
    HeaderValue::from_str(&format!("public, max-age={}", ttl_secs.max(1)))
        .unwrap_or_else(|_| HeaderValue::from_static("public, max-age=60"))
}

fn build_rewritten_metadata_response(
    inst: &ProxyInstance,
    public: &PublicContext,
    upstreams: &ResolvedUpstreams,
    raw_doc: Value,
) -> Response<Body> {
    let rewriter = RewriteEngine::new(&inst.profile, public, upstreams);
    let rewritten = rewriter.rewrite_auth_metadata(raw_doc);
    let mut resp = json_response(StatusCode::OK, &rewritten, true);
    let ttl_secs = inst
        .discovery
        .as_ref()
        .map(|d| d.cache_ttl().as_secs())
        .unwrap_or(60);
    resp.headers_mut()
        .insert(http::header::CACHE_CONTROL, cache_control_header(ttl_secs));
    resp
}

async fn handle_auth_metadata(
    inst: &ProxyInstance,
    public: &PublicContext,
    upstreams: &ResolvedUpstreams,
    client: &ClientInfo,
    requested_path: &str,
    req_headers: &HeaderMap,
) -> Response<Body> {
    let Some(discovery) = &inst.discovery else {
        return json_error(StatusCode::NOT_FOUND, "M_NOT_FOUND", "Not a Matrix profile");
    };
    let cache_key = format!("auth_meta:{requested_path}");
    let stale_fallback = match discovery.cached_metadata(&cache_key) {
        Some((doc, true)) => {
            return build_rewritten_metadata_response(inst, public, upstreams, doc);
        }
        Some((doc, false)) => Some(doc),
        None => None,
    };

    // Singleflight: coalesce concurrent cache-miss metadata fetches into one upstream probe.
    let _refresh_guard = discovery.metadata_refresh_lock().lock().await;
    if let Some((doc, true)) = discovery.cached_metadata(&cache_key) {
        let fresh_upstreams = discovery
            .get_upstreams()
            .await
            .unwrap_or_else(|_| Arc::new(upstreams.clone()));
        return build_rewritten_metadata_response(inst, public, &fresh_upstreams, doc);
    }

    let fallback_path = if requested_path == "/_matrix/client/v1/auth_metadata" {
        "/_matrix/client/unstable/org.matrix.msc2965/auth_metadata"
    } else {
        "/_matrix/client/v1/auth_metadata"
    };

    let matrix_pp = inst.profile.matrix_proxy_protocol();
    let matrix_host_ov = inst.profile.upstream.upstream_matrix_host_header.as_deref();
    let auth_pp = inst.profile.auth_proxy_protocol();
    let auth_host_ov = inst.profile.upstream.upstream_auth_host_header.as_deref();

    let mut candidates: Vec<(Url, ProxyProtocol, Option<&str>)> = vec![
        (
            build_upstream_target_url(&upstreams.matrix_url, requested_path),
            matrix_pp,
            matrix_host_ov,
        ),
        (
            build_upstream_target_url(&upstreams.matrix_url, fallback_path),
            matrix_pp,
            matrix_host_ov,
        ),
    ];

    if upstreams.auth_is_separate() {
        let auth_base = upstreams.effective_auth_url();
        candidates.push((
            build_upstream_target_url(auth_base, requested_path),
            auth_pp,
            auth_host_ov,
        ));
        candidates.push((
            build_upstream_target_url(auth_base, "/.well-known/oauth-authorization-server"),
            auth_pp,
            auth_host_ov,
        ));
        candidates.push((
            build_upstream_target_url(auth_base, "/.well-known/openid-configuration"),
            auth_pp,
            auth_host_ov,
        ));
    }

    let mut last_non_200: Option<(StatusCode, Vec<u8>, Option<HeaderValue>)> = None;

    for (url, pp, host_ov) in candidates {
        match fetch_metadata_json(inst, client, &url, pp, host_ov, req_headers).await {
            Ok((status, body_bytes, content_type)) if status.is_success() => {
                match serde_json::from_slice::<Value>(&body_bytes) {
                    Ok(json_val) => {
                        discovery.observe_auth_metadata(&json_val);
                        discovery.store_metadata(cache_key.clone(), json_val.clone());
                        let fresh_upstreams = discovery
                            .get_upstreams()
                            .await
                            .unwrap_or_else(|_| Arc::new(upstreams.clone()));
                        return build_rewritten_metadata_response(
                            inst,
                            public,
                            &fresh_upstreams,
                            json_val,
                        );
                    }
                    Err(err) => {
                        warn!(url = %url, error = %err, "auth_metadata returned invalid JSON");
                        last_non_200 = Some((status, body_bytes, content_type));
                    }
                }
            }
            Ok((status, body_bytes, content_type)) => {
                debug!(url = %url, status = %status, "auth_metadata candidate returned non-success");
                if last_non_200.is_none() {
                    last_non_200 = Some((status, body_bytes, content_type));
                }
            }
            Err(err) => {
                warn!(url = %url, error = %format!("{err:#}"), "auth_metadata upstream fetch error");
            }
        }
    }

    if let Some(stale) = stale_fallback {
        warn!(profile = %inst.profile.name, path = requested_path, "serving stale cached auth_metadata after upstream refresh failure");
        return build_rewritten_metadata_response(inst, public, upstreams, stale);
    }

    if let Some((status, body_bytes, content_type)) = last_non_200 {
        let mut builder = Response::builder().status(status);
        if let Some(ct) = content_type {
            builder = builder.header(http::header::CONTENT_TYPE, ct);
        }
        builder = add_matrix_cors_headers(builder);
        return builder.body(Body::from(body_bytes)).unwrap_or_else(|_| {
            json_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "response error")
        });
    }

    json_error(
        StatusCode::BAD_GATEWAY,
        "M_UNKNOWN",
        "Upstream auth_metadata unreachable",
    )
}

async fn handle_oidc_discovery(
    inst: &ProxyInstance,
    public: &PublicContext,
    upstreams: &ResolvedUpstreams,
    client: &ClientInfo,
    upstream_path: &str,
    req_headers: &HeaderMap,
) -> Response<Body> {
    let Some(discovery) = &inst.discovery else {
        return json_error(StatusCode::NOT_FOUND, "M_NOT_FOUND", "Not a Matrix profile");
    };
    let cache_key = format!("oidc:{upstream_path}");
    let stale_fallback = match discovery.cached_metadata(&cache_key) {
        Some((doc, true)) => {
            return build_rewritten_metadata_response(inst, public, upstreams, doc);
        }
        Some((doc, false)) => Some(doc),
        None => None,
    };

    let _refresh_guard = discovery.metadata_refresh_lock().lock().await;
    if let Some((doc, true)) = discovery.cached_metadata(&cache_key) {
        let fresh_upstreams = discovery
            .get_upstreams()
            .await
            .unwrap_or_else(|_| Arc::new(upstreams.clone()));
        return build_rewritten_metadata_response(inst, public, &fresh_upstreams, doc);
    }

    let auth_base = upstreams.effective_auth_url();
    let target_url = build_upstream_target_url(auth_base, upstream_path);
    let auth_pp = inst.profile.auth_proxy_protocol();
    let host_ov = inst.profile.upstream.upstream_auth_host_header.as_deref();

    match fetch_metadata_json(inst, client, &target_url, auth_pp, host_ov, req_headers).await {
        Ok((status, body_bytes, content_type)) if status.is_success() => {
            match serde_json::from_slice::<Value>(&body_bytes) {
                Ok(json_val) => {
                    discovery.observe_auth_metadata(&json_val);
                    discovery.store_metadata(cache_key, json_val.clone());
                    let fresh_upstreams = discovery
                        .get_upstreams()
                        .await
                        .unwrap_or_else(|_| Arc::new(upstreams.clone()));
                    build_rewritten_metadata_response(inst, public, &fresh_upstreams, json_val)
                }
                Err(_) => {
                    let mut builder = Response::builder().status(status);
                    if let Some(ct) = content_type {
                        builder = builder.header(http::header::CONTENT_TYPE, ct);
                    }
                    builder = add_matrix_cors_headers(builder);
                    builder.body(Body::from(body_bytes)).unwrap_or_else(|_| {
                        json_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "response error")
                    })
                }
            }
        }
        Ok((status, body_bytes, content_type)) => {
            if let Some(stale) = stale_fallback {
                warn!(profile = %inst.profile.name, path = upstream_path, status = %status, "serving stale cached OIDC discovery after upstream error");
                return build_rewritten_metadata_response(inst, public, upstreams, stale);
            }
            let mut builder = Response::builder().status(status);
            if let Some(ct) = content_type {
                builder = builder.header(http::header::CONTENT_TYPE, ct);
            }
            builder = add_matrix_cors_headers(builder);
            builder.body(Body::from(body_bytes)).unwrap_or_else(|_| {
                json_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "response error")
            })
        }
        Err(err) => {
            warn!(url = %target_url, error = %format!("{err:#}"), "OIDC discovery upstream fetch failed");
            if let Some(stale) = stale_fallback {
                return build_rewritten_metadata_response(inst, public, upstreams, stale);
            }
            json_error(
                StatusCode::BAD_GATEWAY,
                "M_UNKNOWN",
                "Upstream OIDC discovery unreachable",
            )
        }
    }
}

async fn fetch_metadata_json(
    inst: &ProxyInstance,
    client: &ClientInfo,
    url: &Url,
    proxy_protocol: ProxyProtocol,
    host_override: Option<&str>,
    incoming_headers: &HeaderMap,
) -> Result<(StatusCode, Vec<u8>, Option<HeaderValue>)> {
    let mut out_headers = HeaderMap::new();
    out_headers.insert(
        http::header::ACCEPT,
        HeaderValue::from_static("application/json"),
    );
    if let Some(ua) = incoming_headers.get(http::header::USER_AGENT) {
        out_headers.insert(http::header::USER_AGENT, ua.clone());
    }
    apply_upstream_client_ip_headers(
        &mut out_headers,
        client,
        inst.profile.upstream.client_ip_mode,
    );

    if proxy_protocol.is_enabled()
        && let Some(ppv2) = &inst.ppv2_client
    {
        return ppv2
            .get_bytes_for_client(
                url,
                host_override,
                out_headers,
                Duration::from_secs(15),
                proxy_protocol,
                Some(client.client_socket_addr()),
            )
            .await;
    }

    let reqwest_url = reqwest_url_for_sni(
        url,
        host_override,
        inst.profile.upstream.outbound_proxy.is_some(),
    );
    let mut builder = inst
        .rewrite_client()
        .get(reqwest_url)
        .timeout(Duration::from_secs(15))
        .header(reqwest::header::ACCEPT_ENCODING, "identity");

    for (name, val) in &out_headers {
        builder = builder.header(name, val);
    }
    if let Some(host_ov) = host_override {
        builder = builder.header(reqwest::header::HOST, host_ov);
    }

    let mut resp = builder.send().await?;
    let status = resp.status();
    let content_type = resp.headers().get(http::header::CONTENT_TYPE).cloned();
    let mut bytes = Vec::with_capacity(
        resp.content_length()
            .map(|n| (n as usize).min(MAX_METADATA_BODY_BYTES))
            .unwrap_or(2048),
    );
    while let Some(chunk) = resp.chunk().await.map_err(reqwest::Error::without_url)? {
        if bytes.len().saturating_add(chunk.len()) > MAX_METADATA_BODY_BYTES {
            anyhow::bail!(
                "metadata response from {url} exceeds {MAX_METADATA_BODY_BYTES}-byte safety cap"
            );
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok((status, bytes, content_type))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForwardKind {
    Matrix,
    Auth,
    Web,
}

#[allow(clippy::too_many_arguments)]
async fn forward_request(
    state: &ListenerState,
    inst: &ProxyInstance,
    public: &PublicContext,
    upstreams: &ResolvedUpstreams,
    client: &ClientInfo,
    req: Request<Body>,
    target_url: Url,
    lease: &Lease,
    kind: ForwardKind,
    strip_auth_prefix: bool,
) -> Response<Body> {
    let server_cfg = &state.runtime.server;
    let rewriter = RewriteEngine::new(&inst.profile, public, upstreams);
    let (outbound_pp, host_override_owned): (ProxyProtocol, Option<String>) = match kind {
        ForwardKind::Matrix => (
            inst.profile.matrix_proxy_protocol(),
            inst.profile.upstream.upstream_matrix_host_header.clone(),
        ),
        ForwardKind::Auth => (
            inst.profile.auth_proxy_protocol(),
            inst.profile.upstream.upstream_auth_host_header.clone(),
        ),
        ForwardKind::Web => {
            let host_ov = if inst.profile.web.preserve_host {
                extract_request_host(client, req.headers()).map(ToString::to_string)
            } else {
                inst.profile.upstream.upstream_matrix_host_header.clone()
            };
            (inst.profile.matrix_proxy_protocol(), host_ov)
        }
    };
    let host_override = host_override_owned.as_deref();
    let tls_host_override = if inst.profile.web.preserve_host {
        inst.profile.upstream.upstream_matrix_host_header.as_deref()
    } else {
        host_override
    };

    if is_websocket_upgrade(req.headers()) {
        return match proxy_websocket(
            server_cfg,
            &inst.profile,
            &inst.ws_tls_config,
            &rewriter,
            client,
            req,
            target_url,
            host_override,
            outbound_pp,
            strip_auth_prefix,
            kind,
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                state
                    .metrics
                    .upstream_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                warn!(profile = %inst.profile.name, error = %format!("{err:#}"), "websocket proxy error");
                upstream_error_response(
                    kind,
                    if err.is::<tokio::time::error::Elapsed>() {
                        StatusCode::GATEWAY_TIMEOUT
                    } else {
                        StatusCode::BAD_GATEWAY
                    },
                    "WebSocket upstream connection failed",
                )
            }
        };
    }

    let (parts, body) = req.into_parts();
    let is_auth = kind == ForwardKind::Auth;
    let is_full_auth_mode = inst.profile.discovery.auth_proxy_mode == AuthProxyMode::Full;
    let should_maybe_rewrite_body = is_auth
        && parts.method != Method::HEAD
        && !parts.headers.contains_key(http::header::RANGE)
        && inst.profile.discovery.rewrite_auth_body
        && is_full_auth_mode;
    let restrict_uia_encoding =
        kind == ForwardKind::Matrix && is_full_auth_mode && is_uia_matrix_path(target_url.path());

    let dynamic_req_hop = collect_connection_headers(&parts.headers);
    let query_auth = kind == ForwardKind::Matrix
        && target_url.query().is_some_and(|q| {
            (q.contains("access_token") || q.contains('%'))
                && target_url.query_pairs().any(|(k, _)| k == "access_token")
        });
    let bearer_token = if kind == ForwardKind::Matrix
        && !dynamic_req_hop
            .as_ref()
            .is_some_and(|set| set.contains("authorization"))
        && parts
            .headers
            .get_all(http::header::AUTHORIZATION)
            .iter()
            .count()
            == 1
        && !query_auth
    {
        extract_bearer_token(&parts.headers).map(ToString::to_string)
    } else {
        None
    };
    let media_route = if kind == ForwardKind::Matrix && !query_auth {
        parse_matrix_media_route(&parts.method, &target_url)
    } else {
        None
    };
    let profile_media_cache = state
        .media_cache
        .as_ref()
        .filter(|_| inst.profile.media.cache_enabled);
    let has_range_request = parts.headers.contains_key(http::header::RANGE);

    let mut media_cache_key: Option<CacheKey> = None;
    let mut in_flight_guard: Option<InFlightGuard> = None;

    if let (Some(route), Some(cache)) = (&media_route, profile_media_cache) {
        if let Some(spec) = &route.thumbnail_spec {
            cache.observe_avatar_thumb_size(&inst.profile.name, spec);
        }
        let key = route.cache_key(&inst.profile.name, &upstreams.matrix_origin);
        let caller_verified = bearer_token.as_deref().is_some_and(|t| {
            cache.is_token_verified(&inst.profile.name, &upstreams.matrix_origin, t)
        });

        if !route.requires_auth() || caller_verified {
            if let Some(hit) = cache.lookup(&key, caller_verified) {
                let is_ram = hit.is_ram();
                match cache
                    .build_hit_response(&key, hit, &parts.method, &parts.headers)
                    .await
                {
                    Ok(resp) => {
                        if is_ram {
                            state
                                .metrics
                                .media_cache_hits_ram_total
                                .fetch_add(1, Ordering::Relaxed);
                        } else {
                            state
                                .metrics
                                .media_cache_hits_disk_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        if route.is_thumbnail
                            && let Some(preloader) = &inst.preloader
                        {
                            preloader.enqueue_full_download_for_thumbnail(
                                route,
                                &upstreams.matrix_url,
                                &upstreams.matrix_origin,
                                bearer_token.clone(),
                                client,
                            );
                        }
                        return resp;
                    }
                    Err(err) => {
                        debug!(
                            profile = %inst.profile.name,
                            error = %format!("{err:#}"),
                            "L2 media cache read failed; falling back to upstream"
                        );
                        cache.remove_l2_entry(&key);
                    }
                }
            }
            if cache.is_negatively_cached(&key, caller_verified) {
                return serve_negative_or_thumbnail_fallback(
                    cache,
                    &state.metrics,
                    &inst.profile,
                    route,
                    &upstreams.matrix_origin,
                    caller_verified,
                    &parts.method,
                    &parts.headers,
                )
                .await;
            }
        }

        if parts.method == Method::GET && !has_range_request {
            match cache.begin_in_flight(&key) {
                InFlightOutcome::Leader(guard) => {
                    in_flight_guard = Some(guard);
                }
                InFlightOutcome::Waiter(wait) => {
                    let _ = tokio::time::timeout(Duration::from_secs(5), wait).await;
                    if !route.requires_auth() || caller_verified {
                        if let Some(hit) = cache.lookup(&key, caller_verified) {
                            let is_ram = hit.is_ram();
                            if let Ok(resp) = cache
                                .build_hit_response(&key, hit, &parts.method, &parts.headers)
                                .await
                            {
                                if is_ram {
                                    state
                                        .metrics
                                        .media_cache_hits_ram_total
                                        .fetch_add(1, Ordering::Relaxed);
                                } else {
                                    state
                                        .metrics
                                        .media_cache_hits_disk_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                if route.is_thumbnail
                                    && let Some(preloader) = &inst.preloader
                                {
                                    preloader.enqueue_full_download_for_thumbnail(
                                        route,
                                        &upstreams.matrix_url,
                                        &upstreams.matrix_origin,
                                        bearer_token.clone(),
                                        client,
                                    );
                                }
                                return resp;
                            }
                        } else if cache.is_negatively_cached(&key, caller_verified) {
                            return serve_negative_or_thumbnail_fallback(
                                cache,
                                &state.metrics,
                                &inst.profile,
                                route,
                                &upstreams.matrix_origin,
                                caller_verified,
                                &parts.method,
                                &parts.headers,
                            )
                            .await;
                        }
                    }
                }
            }
        }

        state
            .metrics
            .media_cache_misses_total
            .fetch_add(1, Ordering::Relaxed);
        media_cache_key = Some(key);
    }

    let mut out_headers = HeaderMap::with_capacity(parts.headers.len() + 3);

    for (name, value) in &parts.headers {
        if is_hop_by_hop_header(name)
            || dynamic_req_hop
                .as_ref()
                .is_some_and(|set| set.contains(name.as_str()))
            || name == http::header::HOST
            || is_upstream_stripped_forwarded_header(name)
        {
            continue;
        }
        if (should_maybe_rewrite_body || restrict_uia_encoding)
            && name == http::header::ACCEPT_ENCODING
        {
            continue;
        }
        if kind == ForwardKind::Web
            && name == "destination"
            && matches!(parts.method.as_str(), "COPY" | "MOVE")
            && let Ok(destination) = value.to_str()
            && let Some(rewritten) = rewriter.webdav_destination(destination, host_override)
        {
            out_headers.append(name.clone(), rewritten);
            continue;
        }
        if (name == http::header::ORIGIN || name == http::header::REFERER)
            && let Ok(val_str) = value.to_str()
            && let Some(rewritten) =
                rewriter.rewrite_request_origin_header(val_str, &target_url, strip_auth_prefix)
            && let Ok(hv) = HeaderValue::from_str(&rewritten)
        {
            out_headers.append(name.clone(), hv);
            continue;
        }
        out_headers.append(name.clone(), value.clone());
    }

    if should_maybe_rewrite_body {
        out_headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    } else if restrict_uia_encoding {
        // Ensure UIA `401`/`403` JSON responses (e.g. cross-signing reset `m.oauth.url`) arrive
        // in gzip or identity encoding so they can always be decoded and rewritten.
        out_headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, identity"),
        );
    }

    apply_upstream_client_ip_headers(
        &mut out_headers,
        client,
        inst.profile.upstream.client_ip_mode,
    );
    if kind == ForwardKind::Web {
        for (k, v) in &inst.profile.web.upstream_headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                if name == http::header::HOST {
                    continue;
                }
                out_headers.insert(name, val);
            }
        }
    }

    let has_body = !body.is_end_stream()
        || !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS)
        || parts
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .map(|n| n > 0)
            .unwrap_or(false)
        || parts.headers.contains_key(http::header::TRANSFER_ENCODING);

    // With no explicit length, Hyper H1 otherwise assumes a bodyless GET/HEAD.
    // The H2 transport removes this hop-by-hop framing field before sending.
    if has_body
        && matches!(parts.method, Method::GET | Method::HEAD)
        && !out_headers.contains_key(http::header::CONTENT_LENGTH)
    {
        out_headers.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }

    let req_method = parts.method.clone();
    let body_was_empty = body.is_end_stream();
    let mut outbound_body = match prepare_outbound_body(
        kind,
        &req_method,
        target_url.path(),
        &parts.headers,
        has_body,
        body,
    )
    .await
    {
        Ok(b) => b,
        Err(err) => {
            debug!(profile = %inst.profile.name, upstream = %target_url.origin().ascii_serialization(), error = %err, "client closed before completing request body");
            return upstream_error_response(
                kind,
                StatusCode::BAD_REQUEST,
                "Client closed connection while sending request body",
            );
        }
    };
    if let OutboundBody::Buffered(ref buf) = outbound_body {
        out_headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from(buf.len()));
    }

    let mut media_ctx = MediaResponseContext {
        inst,
        media_cache: profile_media_cache,
        upstream_matrix_url: &upstreams.matrix_url,
        upstream_matrix_origin: &upstreams.matrix_origin,
        client,
        method: &req_method,
        target_path: target_url.path(),
        bearer_token,
        media_route,
        cache_key: media_cache_key,
        in_flight_guard,
        has_range_request,
    };

    let tuning = &server_cfg.transport;
    let stats = tuning
        .enable_upstream_metrics
        .then_some(&state.metrics.upstream);
    let header_deadline = lease.traffic.deadline(
        tuning,
        &target_url,
        matches!(outbound_body, OutboundBody::Streaming(_)) && !body_was_empty,
    );
    let started = std::time::Instant::now();
    // Path A: Native Hyper HTTP/2+HTTP/1.1 with standard PROXY Protocol v1/v2 carrying real client IP!
    if outbound_pp.is_enabled()
        && let Some(ppv2) = &inst.ppv2_client
    {
        let upstream_fut = ppv2.send_scheduled(
            lease.slot,
            parts.method,
            &target_url,
            host_override,
            tls_host_override,
            out_headers,
            &mut outbound_body,
            outbound_pp,
            Some(client.client_socket_addr()),
        );
        let legacy = inst.profile.upstream.request_timeout_secs;
        let timeout = match (header_deadline, legacy) {
            (d, 0) => d,
            (Some(d), n) => Some(d.min(Duration::from_secs(n))),
            (None, n) => Some(Duration::from_secs(n)),
        };
        let upstream_resp = if let Some(deadline) = timeout {
            match tokio::time::timeout(deadline, upstream_fut).await {
                Ok(res) => res,
                Err(_) => {
                    state
                        .metrics
                        .upstream_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    if let Some(m) = stats {
                        m.header_timeouts.fetch_add(1, Ordering::Relaxed);
                    }
                    warn!(profile = %inst.profile.name, upstream = %target_url.origin().ascii_serialization(), "PPv2 upstream request timed out");
                    return upstream_error_response(
                        kind,
                        StatusCode::GATEWAY_TIMEOUT,
                        "Upstream server timed out",
                    );
                }
            }
        } else {
            upstream_fut.await
        };

        let upstream_resp = match upstream_resp {
            Ok(r) => r,
            Err(err) => {
                state
                    .metrics
                    .upstream_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                warn!(profile = %inst.profile.name, upstream = %target_url.origin().ascii_serialization(), error = %format!("{err:#}"), "PPv2 upstream request failed");
                return upstream_error_response(
                    kind,
                    StatusCode::BAD_GATEWAY,
                    "Failed to connect to upstream server",
                );
            }
        };

        if let Some(m) = stats {
            m.ttfb[lease.traffic as usize].observe(started.elapsed());
        }
        if upstream_resp.status() == StatusCode::NOT_FOUND
            && kind == ForwardKind::Matrix
            && let Some(fallback_resp) = try_thumbnail_404_download_fallback(
                state,
                &rewriter,
                public,
                &parts.headers,
                outbound_pp,
                host_override,
                &mut media_ctx,
            )
            .await
        {
            return fallback_resp;
        }

        return finish_hyper_response(
            server_cfg,
            &rewriter,
            public,
            &parts.headers,
            kind,
            should_maybe_rewrite_body,
            media_ctx,
            upstream_resp,
        )
        .await;
    }

    // Path B: Standard HTTP/HTTPS upstream via tuned Reqwest connection pool.
    let http_client = if should_maybe_rewrite_body {
        inst.rewrite_client()
    } else {
        match lease.client(&inst.stream_client, || {
            build_http_client(
                server_cfg,
                &inst.profile,
                &collect_pinned_sni_hosts(&inst.profile),
                false,
                false,
            )
        }) {
            Ok(c) => c,
            Err(err) => {
                error!(profile=%inst.profile.name,error=%err,"failed to initialize upstream pool");
                return upstream_error_response(
                    kind,
                    StatusCode::BAD_GATEWAY,
                    "Upstream pool unavailable",
                );
            }
        }
    };

    let reqwest_url = reqwest_url_for_sni(
        &target_url,
        tls_host_override,
        inst.profile.upstream.outbound_proxy.is_some(),
    );
    let build_reqwest = |body_opt: Option<reqwest::Body>| {
        let mut req = http_client.request(parts.method.clone(), reqwest_url.clone());
        if let Some(host_ov) = host_override {
            req = req.header(reqwest::header::HOST, host_ov);
        }
        for (name, value) in &out_headers {
            req = req.header(name.clone(), value.clone());
        }
        if let Some(req_body) = body_opt {
            req = req.body(req_body);
        }
        req
    };

    let can_replay = outbound_body.is_replayable();
    let send = async {
        let lane = if is_auth {
            &inst.auth_lane
        } else {
            lease.lane()
        };
        let generation = lane.generation();
        let first = lane
            .send(
                build_reqwest(outbound_body.into_reqwest_body()),
                tuning,
                false,
                false,
                stats,
            )
            .await?;
        let origin_host = || {
            target_url.host_str().filter(|h| {
                h.parse::<IpAddr>().is_err()
                    && inst
                        .profile
                        .upstream
                        .outbound_proxy
                        .as_ref()
                        .is_none_or(|_| {
                            should_bypass_outbound_proxy(
                                h,
                                &inst.profile.upstream.outbound_no_proxy,
                            )
                        })
            })
        };
        if tuning.adaptive_ip_selection
            && generation.is_multiple_of(2)
            && let Ok(r) = &first
            && let Some(host) = origin_host()
            && let Some(ip) = r.remote_addr()
        {
            global_dns_resolver().success(host, ip.ip());
        }
        if let Err(e) = &first
            && e.is_connect()
            && let Some(host) = origin_host()
        {
            global_dns_resolver().failed(
                host,
                tuning.dns_failure_refresh,
                tuning.adaptive_ip_selection,
            );
        }
        match first {
            Err(err) if is_retryable_reqwest_error(&err) => {
                lane.invalidate(generation);
                if !can_replay {
                    return Err(err.without_url().into());
                }
                state
                    .metrics
                    .upstream_retries_total
                    .fetch_add(1, Ordering::Relaxed);
                let retry_start = std::time::Instant::now();
                let retry = lane
                    .send(
                        build_reqwest(outbound_body.into_reqwest_body()),
                        tuning,
                        true,
                        err.is_connect(),
                        stats,
                    )
                    .await?;
                if let Some(m) = stats {
                    m.reconnect.observe(retry_start.elapsed());
                }
                retry.map_err(|e| anyhow::Error::new(e.without_url()))
            }
            other => other.map_err(|e| anyhow::Error::new(e.without_url())),
        }
    };
    let send = lease.with_budget(
        tuning
            .enable_upstream_metrics
            .then(|| state.metrics.clone()),
        send,
    );
    let result = if let Some(deadline) = header_deadline {
        tokio::time::timeout(deadline, send)
            .await
            .map_err(anyhow::Error::new)
            .and_then(|r| r)
    } else {
        send.await
    };
    let upstream_resp = match result {
        Ok(r) => r,
        Err(err) => {
            state
                .metrics
                .upstream_errors_total
                .fetch_add(1, Ordering::Relaxed);
            let timeout = err.is::<tokio::time::error::Elapsed>()
                || err
                    .downcast_ref::<reqwest::Error>()
                    .is_some_and(|e| e.is_timeout());
            if timeout && let Some(m) = stats {
                m.header_timeouts.fetch_add(1, Ordering::Relaxed);
            }
            warn!(profile=%inst.profile.name,upstream=%target_url.origin().ascii_serialization(),error=%err,"upstream request failed");
            return if timeout {
                upstream_error_response(
                    kind,
                    StatusCode::GATEWAY_TIMEOUT,
                    "Upstream server timed out",
                )
            } else {
                upstream_error_response(
                    kind,
                    StatusCode::BAD_GATEWAY,
                    "Failed to connect to upstream server",
                )
            };
        }
    };
    if let Some(m) = stats {
        m.ttfb[lease.traffic as usize].observe(started.elapsed());
    }
    if upstream_resp.status() == StatusCode::NOT_FOUND
        && kind == ForwardKind::Matrix
        && let Some(fallback_resp) = try_thumbnail_404_download_fallback(
            state,
            &rewriter,
            public,
            &parts.headers,
            outbound_pp,
            host_override,
            &mut media_ctx,
        )
        .await
    {
        return fallback_resp;
    }

    finish_reqwest_response(
        server_cfg,
        &rewriter,
        public,
        &parts.headers,
        kind,
        should_maybe_rewrite_body,
        media_ctx,
        upstream_resp,
    )
    .await
}

struct MediaResponseContext<'a> {
    inst: &'a ProxyInstance,
    media_cache: Option<&'a Arc<MediaCache>>,
    upstream_matrix_url: &'a Url,
    upstream_matrix_origin: &'a str,
    client: &'a ClientInfo,
    method: &'a Method,
    target_path: &'a str,
    bearer_token: Option<String>,
    media_route: Option<MediaRouteInfo>,
    cache_key: Option<CacheKey>,
    in_flight_guard: Option<InFlightGuard>,
    has_range_request: bool,
}

enum ResponseStreamHook {
    None,
    MediaCache {
        cache: Arc<MediaCache>,
        key: CacheKey,
        meta: CompactMeta,
        max_bytes: usize,
        initial_capacity: usize,
        in_flight: Option<InFlightGuard>,
    },
    PreloadScan {
        preloader: Arc<MediaPreloader>,
        content_encoding: String,
        upstream_matrix_url: Url,
        upstream_matrix_origin: String,
        bearer_token: Option<String>,
        client: ClientInfo,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MediaCacheControl {
    PassThrough,
    Immutable(bool),
    NoStore,
}

#[allow(clippy::too_many_arguments)]
async fn serve_negative_or_thumbnail_fallback(
    cache: &Arc<MediaCache>,
    metrics: &ProxyMetrics,
    profile: &ProxyProfile,
    route: &MediaRouteInfo,
    upstream_origin: &str,
    caller_verified: bool,
    method: &Method,
    req_headers: &HeaderMap,
) -> Response<Body> {
    if route.is_thumbnail && profile.media.thumbnail_404_fallback {
        let dl_key = cache_key_for_download(
            route.requires_auth(),
            &profile.name,
            upstream_origin,
            &route.server_name,
            &route.media_id,
        );
        if let Some(dl_hit) = cache.lookup(&dl_key, caller_verified)
            && dl_hit.meta().is_fallback_image()
        {
            let is_ram = dl_hit.is_ram();
            let tag = if is_ram {
                "FALLBACK-HIT-RAM"
            } else {
                "FALLBACK-HIT-DISK"
            };
            if let Ok(resp) = cache
                .build_hit_response_with_tag(&dl_key, dl_hit, method, req_headers, tag)
                .await
            {
                if is_ram {
                    metrics
                        .media_cache_hits_ram_total
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    metrics
                        .media_cache_hits_disk_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                return resp;
            }
        }
    }
    metrics
        .media_cache_negative_hits_total
        .fetch_add(1, Ordering::Relaxed);
    MediaCache::build_negative_404_response(method)
}

#[allow(clippy::too_many_arguments)]
async fn try_thumbnail_404_download_fallback(
    state: &ListenerState,
    rewriter: &RewriteEngine<'_>,
    public: &PublicContext,
    req_headers: &HeaderMap,
    outbound_pp: ProxyProtocol,
    host_override: Option<&str>,
    ctx: &mut MediaResponseContext<'_>,
) -> Option<Response<Body>> {
    let route = ctx.media_route.as_ref()?;
    if !route.is_thumbnail
        || ctx.has_range_request
        || !ctx.inst.profile.media.thumbnail_404_fallback
        || (route.requires_auth() && ctx.bearer_token.is_none())
    {
        return None;
    }

    let requires_auth = route.requires_auth() || ctx.bearer_token.is_some();
    let caller_verified = ctx
        .media_cache
        .zip(ctx.bearer_token.as_deref())
        .is_some_and(|(c, t)| {
            c.is_token_verified(&ctx.inst.profile.name, ctx.upstream_matrix_origin, t)
        });
    let dl_key = cache_key_for_download(
        route.requires_auth(),
        &ctx.inst.profile.name,
        ctx.upstream_matrix_origin,
        &route.server_name,
        &route.media_id,
    );

    if let (Some(cache), Some(thumb_key)) = (ctx.media_cache, ctx.cache_key.as_ref()) {
        // Record short-TTL (30s) negative cache for the broken thumbnail key so retries serve
        // cached fallback (or instant NEG-404) while allowing recovery once upstream is fixed.
        cache.record_negative_404(thumb_key, requires_auth);

        // 1. Instant <0.1ms L1/L2 cache hit on `/download` if already cached.
        if (!route.requires_auth() || caller_verified)
            && let Some(dl_hit) = cache.lookup(&dl_key, caller_verified)
            && dl_hit.meta().is_fallback_image()
        {
            let is_ram = dl_hit.is_ram();
            let tag = if is_ram {
                "FALLBACK-HIT-RAM"
            } else {
                "FALLBACK-HIT-DISK"
            };
            if let Ok(resp) = cache
                .build_hit_response_with_tag(&dl_key, dl_hit, ctx.method, req_headers, tag)
                .await
            {
                if is_ram {
                    state
                        .metrics
                        .media_cache_hits_ram_total
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    state
                        .metrics
                        .media_cache_hits_disk_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Some(resp);
            }
        }

        // 2. Skip upstream `/download` probe if `/download` is already negatively cached.
        if cache.has_any_negative_404(&dl_key) {
            return None;
        }
    }

    // 3. Bounded upstream `/download` probe (<= 10s timeout, image/* only, <= 4 MiB).
    let dl_url = build_upstream_target_url(
        ctx.upstream_matrix_url,
        &route.full_download_upstream_path(),
    );
    let mut fb_headers = HeaderMap::with_capacity(6);
    fb_headers.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    if let Some(ua) = req_headers.get(http::header::USER_AGENT) {
        fb_headers.insert(http::header::USER_AGENT, ua.clone());
    }
    if let Some(token) = &ctx.bearer_token
        && let Ok(hv) = HeaderValue::from_str(&format!("Bearer {token}"))
    {
        fb_headers.insert(http::header::AUTHORIZATION, hv);
    }
    apply_upstream_client_ip_headers(
        &mut fb_headers,
        ctx.client,
        ctx.inst.profile.upstream.client_ip_mode,
    );

    let fb_timeout = if ctx.inst.profile.upstream.request_timeout_secs == 0 {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(ctx.inst.profile.upstream.request_timeout_secs.min(10))
    };
    let is_head = *ctx.method == Method::HEAD;

    if outbound_pp.is_enabled()
        && let Some(ppv2) = &ctx.inst.ppv2_client
    {
        let Ok(Ok(fb_resp)) = tokio::time::timeout(
            fb_timeout,
            ppv2.send_request(
                ctx.method.clone(),
                &dl_url,
                host_override,
                fb_headers,
                Body::empty(),
                outbound_pp,
                Some(ctx.client.client_socket_addr()),
            ),
        )
        .await
        else {
            return None;
        };
        return build_thumbnail_fallback_hyper_response(
            rewriter,
            public,
            req_headers,
            ctx,
            dl_key,
            requires_auth,
            is_head,
            fb_resp,
        );
    }

    let reqwest_dl_url = reqwest_url_for_sni(
        &dl_url,
        host_override,
        ctx.inst.profile.upstream.outbound_proxy.is_some(),
    );
    let mut req_b = ctx
        .inst
        .stream_client
        .request(ctx.method.clone(), reqwest_dl_url)
        .timeout(fb_timeout);
    if let Some(host_ov) = host_override {
        req_b = req_b.header(reqwest::header::HOST, host_ov);
    }
    for (name, val) in &fb_headers {
        req_b = req_b.header(name.clone(), val.clone());
    }
    let Ok(fb_resp) = req_b.send().await else {
        return None;
    };
    build_thumbnail_fallback_reqwest_response(
        rewriter,
        public,
        req_headers,
        ctx,
        dl_key,
        requires_auth,
        is_head,
        fb_resp,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_thumbnail_fallback_hyper_response(
    rewriter: &RewriteEngine<'_>,
    public: &PublicContext,
    req_headers: &HeaderMap,
    ctx: &mut MediaResponseContext<'_>,
    dl_key: CacheKey,
    requires_auth: bool,
    is_head: bool,
    fb_resp: Response<hyper::body::Incoming>,
) -> Option<Response<Body>> {
    let (resp_parts, resp_body) = fb_resp.into_parts();
    if resp_parts.status == StatusCode::NOT_FOUND {
        if let Some(cache) = ctx.media_cache {
            cache.record_negative_404(&dl_key, requires_auth);
        }
        return None;
    }
    if resp_parts.status != StatusCode::OK || !is_fallback_image_headers(&resp_parts.headers) {
        return None;
    }
    if ctx
        .media_route
        .as_ref()
        .is_some_and(MediaRouteInfo::requires_auth)
        && let (Some(cache), Some(token)) = (ctx.media_cache, ctx.bearer_token.as_deref())
    {
        cache.record_verified_token(&ctx.inst.profile.name, ctx.upstream_matrix_origin, token);
    }

    let out_builder = build_rewritten_response_headers(
        StatusCode::OK,
        &resp_parts.headers,
        rewriter,
        public,
        req_headers,
        ForwardKind::Matrix,
        false,
        MediaCacheControl::Immutable(requires_auth),
        Some("FALLBACK-DL"),
    );

    let body = if is_head {
        Body::empty()
    } else if let Some(cache) = ctx.media_cache {
        let max_bytes = MAX_THUMBNAIL_FALLBACK_BYTES.min(cache.max_item_bytes());
        if is_cacheable_media_headers(&resp_parts.headers, max_bytes) {
            let content_len_hint = resp_parts
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let meta = build_compact_meta_from_headers(
                &resp_parts.headers,
                requires_auth,
                content_len_hint as u64,
            );
            Body::from_stream(MediaCacheTeeStream::new(
                resp_body.into_data_stream(),
                Arc::clone(cache),
                dl_key,
                meta,
                max_bytes,
                content_len_hint,
                ctx.in_flight_guard.take(),
            ))
        } else {
            Body::new(resp_body)
        }
    } else {
        Body::new(resp_body)
    };

    out_builder.body(body).ok()
}

#[allow(clippy::too_many_arguments)]
fn build_thumbnail_fallback_reqwest_response(
    rewriter: &RewriteEngine<'_>,
    public: &PublicContext,
    req_headers: &HeaderMap,
    ctx: &mut MediaResponseContext<'_>,
    dl_key: CacheKey,
    requires_auth: bool,
    is_head: bool,
    fb_resp: reqwest::Response,
) -> Option<Response<Body>> {
    let status = fb_resp.status();
    if status == StatusCode::NOT_FOUND {
        if let Some(cache) = ctx.media_cache {
            cache.record_negative_404(&dl_key, requires_auth);
        }
        return None;
    }
    if status != StatusCode::OK || !is_fallback_image_headers(fb_resp.headers()) {
        return None;
    }
    if ctx
        .media_route
        .as_ref()
        .is_some_and(MediaRouteInfo::requires_auth)
        && let (Some(cache), Some(token)) = (ctx.media_cache, ctx.bearer_token.as_deref())
    {
        cache.record_verified_token(&ctx.inst.profile.name, ctx.upstream_matrix_origin, token);
    }

    let (out_builder, tee_info) = {
        let resp_headers = fb_resp.headers();
        let out_builder = build_rewritten_response_headers(
            StatusCode::OK,
            resp_headers,
            rewriter,
            public,
            req_headers,
            ForwardKind::Matrix,
            false,
            MediaCacheControl::Immutable(requires_auth),
            Some("FALLBACK-DL"),
        );
        let tee_info = if !is_head && let Some(cache) = ctx.media_cache {
            let max_bytes = MAX_THUMBNAIL_FALLBACK_BYTES.min(cache.max_item_bytes());
            if is_cacheable_media_headers(resp_headers, max_bytes) {
                let content_len_hint = resp_headers
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let meta = build_compact_meta_from_headers(
                    resp_headers,
                    requires_auth,
                    content_len_hint as u64,
                );
                Some((
                    Arc::clone(cache),
                    meta,
                    max_bytes,
                    content_len_hint,
                    ctx.in_flight_guard.take(),
                ))
            } else {
                None
            }
        } else {
            None
        };
        (out_builder, tee_info)
    };

    let body = if is_head {
        Body::empty()
    } else if let Some((cache, meta, max_bytes, initial_capacity, in_flight)) = tee_info {
        Body::from_stream(MediaCacheTeeStream::new(
            fb_resp.bytes_stream(),
            cache,
            dl_key,
            meta,
            max_bytes,
            initial_capacity,
            in_flight,
        ))
    } else {
        Body::from_stream(fb_resp.bytes_stream())
    };

    out_builder.body(body).ok()
}

fn prepare_media_and_preload_hook(
    kind: ForwardKind,
    status: StatusCode,
    resp_headers: &HeaderMap,
    do_body_rewrite: bool,
    mut ctx: MediaResponseContext<'_>,
) -> (MediaCacheControl, Option<&'static str>, ResponseStreamHook) {
    if kind != ForwardKind::Matrix {
        return (
            MediaCacheControl::PassThrough,
            None,
            ResponseStreamHook::None,
        );
    }

    // Public Matrix endpoints (e.g. /versions) may ignore Authorization.
    // Only a successful request that requires authentication can verify it.
    let protected_media = ctx
        .media_route
        .as_ref()
        .is_some_and(MediaRouteInfo::requires_auth);
    if let (Some(cache), Some(token)) = (ctx.media_cache, ctx.bearer_token.as_deref()) {
        let logout = *ctx.method == Method::POST
            && matches!(
                ctx.target_path,
                "/_matrix/client/v3/logout"
                    | "/_matrix/client/r0/logout"
                    | "/_matrix/client/v3/logout/all"
                    | "/_matrix/client/r0/logout/all"
            );
        let verified = protected_media
            || (*ctx.method == Method::GET
                && matches!(
                    ctx.target_path,
                    "/_matrix/client/v3/sync"
                        | "/_matrix/client/r0/sync"
                        | "/_matrix/client/v3/account/whoami"
                        | "/_matrix/client/r0/account/whoami"
                ))
            || is_safe_replayable_matrix_post(kind, ctx.method, ctx.target_path);
        if status == StatusCode::UNAUTHORIZED || (status.is_success() && logout) {
            cache.revoke_token(&ctx.inst.profile.name, ctx.upstream_matrix_origin, token);
        } else if status.is_success() && verified {
            cache.record_verified_token(&ctx.inst.profile.name, ctx.upstream_matrix_origin, token);
        }
    }
    let requires_auth = protected_media || ctx.bearer_token.is_some();
    if ctx.media_route.is_some() && status.is_success() && !allows_media_storage(resp_headers) {
        return (
            MediaCacheControl::NoStore,
            Some("BYPASS"),
            ResponseStreamHook::None,
        );
    }

    if status == StatusCode::NOT_FOUND && ctx.media_route.is_some() {
        if let (Some(cache), Some(route), Some(key)) = (
            ctx.media_cache,
            ctx.media_route.as_ref(),
            ctx.cache_key.as_ref(),
        ) {
            cache.record_negative_404(key, route.requires_auth() || ctx.bearer_token.is_some());
            return (
                MediaCacheControl::NoStore,
                Some("MISS-404"),
                ResponseStreamHook::None,
            );
        }
        return (MediaCacheControl::NoStore, None, ResponseStreamHook::None);
    }

    let is_media_ok = ctx.media_route.is_some() && status == StatusCode::OK;
    if is_media_ok {
        if let Some(route) = &ctx.media_route
            && route.is_thumbnail
            && let Some(preloader) = &ctx.inst.preloader
        {
            preloader.enqueue_full_download_for_thumbnail(
                route,
                ctx.upstream_matrix_url,
                ctx.upstream_matrix_origin,
                ctx.bearer_token.clone(),
                ctx.client,
            );
        }

        if let (Some(cache), Some(route), Some(key)) = (
            ctx.media_cache,
            ctx.media_route.as_ref(),
            ctx.cache_key.take(),
        ) {
            let cacheable = !do_body_rewrite
                && *ctx.method == Method::GET
                && !ctx.has_range_request
                && is_cacheable_media_headers(resp_headers, cache.max_item_bytes());
            if cacheable {
                let content_len_hint = resp_headers
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let meta = build_compact_meta_from_headers(
                    resp_headers,
                    route.requires_auth() || ctx.bearer_token.is_some(),
                    content_len_hint as u64,
                );
                return (
                    MediaCacheControl::Immutable(requires_auth),
                    Some("MISS"),
                    ResponseStreamHook::MediaCache {
                        cache: Arc::clone(cache),
                        key,
                        meta,
                        max_bytes: cache.max_item_bytes(),
                        initial_capacity: content_len_hint,
                        in_flight: ctx.in_flight_guard.take(),
                    },
                );
            }
            return (
                MediaCacheControl::Immutable(requires_auth),
                Some("BYPASS"),
                ResponseStreamHook::None,
            );
        }
        return (
            MediaCacheControl::Immutable(requires_auth),
            None,
            ResponseStreamHook::None,
        );
    }

    if ctx.media_route.is_some() && requires_auth {
        return (MediaCacheControl::NoStore, None, ResponseStreamHook::None);
    }

    if !do_body_rewrite
        && status == StatusCode::OK
        && ctx.media_route.is_none()
        && let Some(preloader) = &ctx.inst.preloader
        && is_preload_scan_path(ctx.method, ctx.target_path)
    {
        let content_type = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let content_len = resp_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok());
        if is_json_content_type(&content_type)
            && content_len
                .map(|n| n <= MAX_PRELOAD_SCAN_RAW_BYTES)
                .unwrap_or(true)
        {
            let content_encoding = resp_headers
                .get(http::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            return (
                MediaCacheControl::PassThrough,
                None,
                ResponseStreamHook::PreloadScan {
                    preloader: Arc::clone(preloader),
                    content_encoding,
                    upstream_matrix_url: ctx.upstream_matrix_url.clone(),
                    upstream_matrix_origin: ctx.upstream_matrix_origin.to_string(),
                    bearer_token: ctx.bearer_token,
                    client: ctx.client.clone(),
                },
            );
        }
    }

    (
        MediaCacheControl::PassThrough,
        None,
        ResponseStreamHook::None,
    )
}

const MAX_MATRIX_UIA_REWRITE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyRewriteMode {
    None,
    AuthText,
    MatrixUiaJson,
}

fn is_uia_matrix_path(path: &str) -> bool {
    path.contains("/keys/device_signing/upload")
        || path.contains("/delete_devices")
        || path.contains("/devices/")
        || path.contains("/account/")
}

fn is_json_content_type(ct: &str) -> bool {
    ct.starts_with("application/json") || ct.starts_with("application/problem+json")
}

fn is_decodable_encoding(ce: &str) -> bool {
    ce.is_empty() || ce == "identity" || ce == "gzip" || ce == "x-gzip" || ce == "deflate"
}

fn apply_buffered_body_rewrite(
    mode: BodyRewriteMode,
    rewriter: &RewriteEngine<'_>,
    content_encoding: &str,
    bytes: Vec<u8>,
) -> Result<Vec<u8>> {
    let decoded = if content_encoding.is_empty() || content_encoding == "identity" {
        bytes
    } else {
        maybe_gunzip(content_encoding, &bytes)?
    };
    Ok(match mode {
        BodyRewriteMode::None => decoded,
        BodyRewriteMode::AuthText => match String::from_utf8(decoded) {
            Ok(text) => rewriter.rewrite_auth_text_body(&text).into_bytes(),
            Err(err) => err.into_bytes(),
        },
        BodyRewriteMode::MatrixUiaJson => match serde_json::from_slice::<Value>(&decoded) {
            Ok(val) => {
                let (rewritten, changed) = rewriter.rewrite_matrix_uia_json(val);
                if changed {
                    serde_json::to_vec(&rewritten).unwrap_or(decoded)
                } else {
                    decoded
                }
            }
            Err(_) => decoded,
        },
    })
}

#[allow(clippy::too_many_arguments)]
async fn finish_hyper_response(
    server_cfg: &ServerConfig,
    rewriter: &RewriteEngine<'_>,
    public: &PublicContext,
    req_headers: &HeaderMap,
    kind: ForwardKind,
    should_maybe_rewrite_body: bool,
    media_ctx: MediaResponseContext<'_>,
    upstream_resp: Response<hyper::body::Incoming>,
) -> Response<Body> {
    // Zero-clone response parts split (eliminates full HeaderMap::clone() on every response!).
    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let status = resp_parts.status;
    let resp_headers = &resp_parts.headers;

    let (rewrite_mode, content_encoding, max_bytes) = check_body_rewrite(
        kind,
        status,
        resp_headers,
        rewriter.profile.discovery.auth_proxy_mode,
        should_maybe_rewrite_body,
        server_cfg.max_rewrite_body_bytes,
    );
    let do_body_rewrite = rewrite_mode != BodyRewriteMode::None
        && *media_ctx.method != Method::HEAD
        && !matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
        );

    let (immutable_media, cache_header, stream_hook) =
        prepare_media_and_preload_hook(kind, status, resp_headers, do_body_rewrite, media_ctx);

    let out_builder = build_rewritten_response_headers(
        status,
        resp_headers,
        rewriter,
        public,
        req_headers,
        kind,
        do_body_rewrite,
        immutable_media,
        cache_header,
    );

    if do_body_rewrite {
        let orig_content_encoding = resp_headers.get(http::header::CONTENT_ENCODING).cloned();
        match read_bounded_incoming(
            resp_body,
            max_bytes,
            server_cfg.transport.upstream_body_idle_timeout_secs,
        )
        .await
        {
            Ok(BoundedBody::Buffered(bytes)) => {
                let Ok(out) =
                    apply_buffered_body_rewrite(rewrite_mode, rewriter, &content_encoding, bytes)
                else {
                    return upstream_error_response(
                        kind,
                        StatusCode::BAD_GATEWAY,
                        "Invalid upstream response encoding",
                    );
                };
                out_builder
                    .header(http::header::CONTENT_LENGTH, out.len().to_string())
                    .body(Body::from(out))
                    .unwrap_or_else(|_| {
                        upstream_error_response(kind, StatusCode::BAD_GATEWAY, "response error")
                    })
            }
            Ok(BoundedBody::Overflowed(body)) => {
                let out_builder = if let Some(ce) = orig_content_encoding {
                    out_builder.header(http::header::CONTENT_ENCODING, ce)
                } else {
                    out_builder
                };
                out_builder.body(body).unwrap_or_else(|_| {
                    upstream_error_response(kind, StatusCode::BAD_GATEWAY, "response error")
                })
            }
            Err(err) => {
                warn!(error = %err, "error reading PPv2 response body");
                upstream_error_response(kind, StatusCode::BAD_GATEWAY, "Upstream read error")
            }
        }
    } else {
        let body = match stream_hook {
            ResponseStreamHook::None => Body::new(resp_body),
            ResponseStreamHook::MediaCache {
                cache,
                key,
                meta,
                max_bytes,
                initial_capacity,
                in_flight,
            } => Body::from_stream(MediaCacheTeeStream::new(
                resp_body.into_data_stream(),
                cache,
                key,
                meta,
                max_bytes,
                initial_capacity,
                in_flight,
            )),
            ResponseStreamHook::PreloadScan {
                preloader,
                content_encoding,
                upstream_matrix_url,
                upstream_matrix_origin,
                bearer_token,
                client,
            } => Body::from_stream(PreloadScanTeeStream::new(
                resp_body.into_data_stream(),
                MAX_PRELOAD_SCAN_RAW_BYTES,
                move |raw| {
                    preloader.enqueue_from_json_payload(
                        raw,
                        content_encoding,
                        upstream_matrix_url,
                        upstream_matrix_origin,
                        bearer_token,
                        client,
                    );
                },
            )),
        };
        out_builder
            .body(body)
            .unwrap_or_else(|_| json_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "response error"))
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_reqwest_response(
    server_cfg: &ServerConfig,
    rewriter: &RewriteEngine<'_>,
    public: &PublicContext,
    req_headers: &HeaderMap,
    kind: ForwardKind,
    should_maybe_rewrite_body: bool,
    media_ctx: MediaResponseContext<'_>,
    upstream_resp: reqwest::Response,
) -> Response<Body> {
    let status = upstream_resp.status();
    // Borrow upstream headers directly without cloning HeaderMap!
    let (
        rewrite_mode,
        content_encoding,
        orig_content_encoding,
        max_bytes,
        do_body_rewrite,
        stream_hook,
        out_builder,
    ) = {
        let resp_headers = upstream_resp.headers();
        let (rewrite_mode, content_encoding, max_bytes) = check_body_rewrite(
            kind,
            status,
            resp_headers,
            rewriter.profile.discovery.auth_proxy_mode,
            should_maybe_rewrite_body,
            server_cfg.max_rewrite_body_bytes,
        );
        let do_body_rewrite = rewrite_mode != BodyRewriteMode::None
            && *media_ctx.method != Method::HEAD
            && !matches!(
                status,
                StatusCode::NO_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
            );
        let orig_content_encoding = if do_body_rewrite {
            resp_headers.get(http::header::CONTENT_ENCODING).cloned()
        } else {
            None
        };

        let (immutable_media, cache_header, stream_hook) =
            prepare_media_and_preload_hook(kind, status, resp_headers, do_body_rewrite, media_ctx);

        let out_builder = build_rewritten_response_headers(
            status,
            resp_headers,
            rewriter,
            public,
            req_headers,
            kind,
            do_body_rewrite,
            immutable_media,
            cache_header,
        );
        (
            rewrite_mode,
            content_encoding,
            orig_content_encoding,
            max_bytes,
            do_body_rewrite,
            stream_hook,
            out_builder,
        )
    };

    if do_body_rewrite {
        match read_bounded_reqwest(
            upstream_resp,
            max_bytes,
            server_cfg.transport.upstream_body_idle_timeout_secs,
        )
        .await
        {
            Ok(BoundedBody::Buffered(bytes)) => {
                let Ok(out) =
                    apply_buffered_body_rewrite(rewrite_mode, rewriter, &content_encoding, bytes)
                else {
                    return upstream_error_response(
                        kind,
                        StatusCode::BAD_GATEWAY,
                        "Invalid upstream response encoding",
                    );
                };
                out_builder
                    .header(http::header::CONTENT_LENGTH, out.len().to_string())
                    .body(Body::from(out))
                    .unwrap_or_else(|_| {
                        upstream_error_response(kind, StatusCode::BAD_GATEWAY, "response error")
                    })
            }
            Ok(BoundedBody::Overflowed(body)) => {
                let out_builder = if let Some(ce) = orig_content_encoding {
                    out_builder.header(http::header::CONTENT_ENCODING, ce)
                } else {
                    out_builder
                };
                out_builder.body(body).unwrap_or_else(|_| {
                    upstream_error_response(kind, StatusCode::BAD_GATEWAY, "response error")
                })
            }
            Err(err) => {
                warn!(error = %err, "error reading upstream response body");
                upstream_error_response(kind, StatusCode::BAD_GATEWAY, "Upstream read error")
            }
        }
    } else {
        let stream = upstream_resp.bytes_stream();
        let body = match stream_hook {
            ResponseStreamHook::None => Body::from_stream(stream),
            ResponseStreamHook::MediaCache {
                cache,
                key,
                meta,
                max_bytes,
                initial_capacity,
                in_flight,
            } => Body::from_stream(MediaCacheTeeStream::new(
                stream,
                cache,
                key,
                meta,
                max_bytes,
                initial_capacity,
                in_flight,
            )),
            ResponseStreamHook::PreloadScan {
                preloader,
                content_encoding,
                upstream_matrix_url,
                upstream_matrix_origin,
                bearer_token,
                client,
            } => Body::from_stream(PreloadScanTeeStream::new(
                stream,
                MAX_PRELOAD_SCAN_RAW_BYTES,
                move |raw| {
                    preloader.enqueue_from_json_payload(
                        raw,
                        content_encoding,
                        upstream_matrix_url,
                        upstream_matrix_origin,
                        bearer_token,
                        client,
                    );
                },
            )),
        };
        out_builder
            .body(body)
            .unwrap_or_else(|_| json_error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", "response error"))
    }
}

fn check_body_rewrite(
    kind: ForwardKind,
    status: StatusCode,
    resp_headers: &HeaderMap,
    auth_proxy_mode: AuthProxyMode,
    should_maybe_rewrite_body: bool,
    max_auth_bytes: usize,
) -> (BodyRewriteMode, String, usize) {
    let maybe_matrix_uia = kind == ForwardKind::Matrix
        && auth_proxy_mode == AuthProxyMode::Full
        && matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN);
    // Zero-allocation fast path for 99.9% of Matrix API & media responses (`/sync`, `/send`, `/media`).
    if !should_maybe_rewrite_body && !maybe_matrix_uia {
        return (BodyRewriteMode::None, String::new(), 0);
    }

    let content_type = resp_headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let content_encoding = resp_headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let content_len = resp_headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok());

    if should_maybe_rewrite_body
        && is_rewritable_auth_content_type(&content_type)
        && is_decodable_encoding(&content_encoding)
        && content_len.map(|n| n <= max_auth_bytes).unwrap_or(true)
    {
        return (BodyRewriteMode::AuthText, content_encoding, max_auth_bytes);
    }

    if maybe_matrix_uia
        && is_json_content_type(&content_type)
        && is_decodable_encoding(&content_encoding)
        && content_len
            .map(|n| n <= MAX_MATRIX_UIA_REWRITE_BYTES)
            .unwrap_or(true)
    {
        return (
            BodyRewriteMode::MatrixUiaJson,
            content_encoding,
            MAX_MATRIX_UIA_REWRITE_BYTES,
        );
    }

    (BodyRewriteMode::None, content_encoding, 0)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_rewritten_response_headers(
    status: StatusCode,
    resp_headers: &HeaderMap,
    rewriter: &RewriteEngine<'_>,
    public: &PublicContext,
    req_headers: &HeaderMap,
    kind: ForwardKind,
    do_body_rewrite: bool,
    media_cache_ctrl: MediaCacheControl,
    media_cache_header: Option<&'static str>,
) -> axum::http::response::Builder {
    let is_auth = kind == ForwardKind::Auth;
    let is_web = kind == ForwardKind::Web;
    let dynamic_resp_hop = collect_connection_headers(resp_headers);
    let mut out_builder = Response::builder().status(status);
    let mut has_acao = false;

    for (name, value) in resp_headers {
        if is_hop_by_hop_header(name)
            || dynamic_resp_hop
                .as_ref()
                .is_some_and(|set| set.contains(name.as_str()))
        {
            continue;
        }
        if is_web
            && rewriter
                .profile
                .web
                .response_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(name.as_str()))
        {
            continue;
        }
        if !public.public_is_https()
            && name
                .as_str()
                .eq_ignore_ascii_case("strict-transport-security")
        {
            continue;
        }
        if do_body_rewrite
            && matches!(
                name.as_str(),
                "content-length"
                    | "content-encoding"
                    | "etag"
                    | "digest"
                    | "content-digest"
                    | "content-md5"
                    | "accept-ranges"
            )
        {
            continue;
        }
        if matches!(media_cache_ctrl, MediaCacheControl::Immutable(_))
            && (name == http::header::CACHE_CONTROL
                || name == http::header::ACCEPT_RANGES
                || name.as_str().eq_ignore_ascii_case("x-matrix-proxy-cache"))
        {
            continue;
        }
        if media_cache_ctrl == MediaCacheControl::NoStore
            && (name == http::header::CACHE_CONTROL
                || name.as_str().eq_ignore_ascii_case("x-matrix-proxy-cache"))
        {
            continue;
        }

        if name == http::header::LOCATION
            && (!is_web || rewriter.profile.web.rewrite_redirects)
            && let Ok(loc) = value.to_str()
        {
            let rewritten = rewriter.rewrite_location_header(loc, is_auth);
            if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                out_builder = out_builder.header(name.clone(), hv);
                continue;
            }
        }

        if name == http::header::SET_COOKIE
            && (!is_web || rewriter.profile.web.rewrite_cookies)
            && let Ok(cookie) = value.to_str()
        {
            let rewritten = rewriter.rewrite_set_cookie(cookie, is_auth);
            if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                out_builder = out_builder.header(name.clone(), hv);
                continue;
            }
        }

        if !is_web
            && (name
                .as_str()
                .eq_ignore_ascii_case("content-security-policy")
                || name
                    .as_str()
                    .eq_ignore_ascii_case("content-security-policy-report-only"))
            && let Ok(csp) = value.to_str()
        {
            let rewritten = rewriter.rewrite_csp_header(csp);
            if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                out_builder = out_builder.header(name.clone(), hv);
                continue;
            }
        }

        if !is_web && name == http::header::ACCESS_CONTROL_ALLOW_ORIGIN {
            has_acao = true;
            if let Ok(acao) = value.to_str() {
                let rewritten = rewriter.rewrite_url_str(acao, is_auth);
                if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                    out_builder = out_builder.header(name.clone(), hv);
                    continue;
                }
            }
        }

        out_builder = out_builder.header(name.clone(), value.clone());
    }

    if is_web {
        for (k, v) in &rewriter.profile.web.response_headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                out_builder = out_builder.header(name, val);
            }
        }
    } else if kind == ForwardKind::Matrix && !has_acao {
        out_builder = add_matrix_cors_headers(out_builder);
    } else if kind == ForwardKind::Auth
        && !has_acao
        && let Some(origin) = req_headers.get(http::header::ORIGIN)
        && let Ok(origin_str) = origin.to_str()
        && (origin_str == public.auth_origin() || origin_str == public.matrix_origin())
    {
        out_builder = out_builder
            .header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone())
            .header(http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
            .header(http::header::VARY, "Origin");
    }

    match media_cache_ctrl {
        MediaCacheControl::Immutable(requires_auth) => {
            out_builder = out_builder
                .header(
                    http::header::CACHE_CONTROL,
                    if requires_auth {
                        PRIVATE_MEDIA_CACHE_CONTROL
                    } else {
                        IMMUTABLE_MEDIA_CACHE_CONTROL
                    },
                )
                .header(http::header::ACCEPT_RANGES, "bytes");
        }
        MediaCacheControl::NoStore => {
            out_builder = out_builder.header(http::header::CACHE_CONTROL, NO_STORE_CACHE_CONTROL);
        }
        MediaCacheControl::PassThrough => {}
    }
    if let Some(cache_tag) = media_cache_header {
        out_builder = out_builder.header("x-matrix-proxy-cache", cache_tag);
    }

    out_builder
}

enum BoundedBody {
    Buffered(Vec<u8>),
    Overflowed(Body),
}

async fn next_chunk<T>(future: impl Future<Output = T>, idle_secs: u64) -> Result<T> {
    if idle_secs == 0 {
        return Ok(future.await);
    }
    tokio::time::timeout(Duration::from_secs(idle_secs), future)
        .await
        .context("upstream rewrite body stalled")
}

async fn read_bounded_reqwest(
    mut resp: reqwest::Response,
    max_bytes: usize,
    idle_secs: u64,
) -> Result<BoundedBody> {
    let mut buf = Vec::new();
    while let Some(chunk) = next_chunk(resp.chunk(), idle_secs)
        .await?
        .map_err(reqwest::Error::without_url)?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            let prefix = Bytes::from(buf);
            let rest = resp.bytes_stream();
            let combined = futures_util::stream::iter([Ok(prefix), Ok(chunk)]).chain(rest);
            return Ok(BoundedBody::Overflowed(Body::from_stream(combined)));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(BoundedBody::Buffered(buf))
}

async fn read_bounded_incoming(
    mut incoming: hyper::body::Incoming,
    max_bytes: usize,
    idle_secs: u64,
) -> Result<BoundedBody> {
    let mut buf = Vec::new();
    while let Some(frame_res) = next_chunk(incoming.frame(), idle_secs).await? {
        let frame = frame_res.context("upstream body frame error")?;
        if let Ok(chunk) = frame.into_data() {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                let prefix = Bytes::from(buf);
                let rest = incoming.into_data_stream();
                let combined = futures_util::stream::iter([Ok(prefix), Ok(chunk)]).chain(rest);
                return Ok(BoundedBody::Overflowed(Body::from_stream(combined)));
            }
            buf.extend_from_slice(&chunk);
        }
    }
    Ok(BoundedBody::Buffered(buf))
}

/// Zero-allocation fast path when no custom `Connection` header tokens exist (99.9%+ of H2 traffic).
pub(crate) fn collect_connection_headers(headers: &HeaderMap) -> Option<AHashSet<String>> {
    if !headers.contains_key(http::header::CONNECTION) {
        return None;
    }
    let mut out: Option<AHashSet<String>> = None;
    for val in headers.get_all(http::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim();
                if !t.is_empty()
                    && !t.eq_ignore_ascii_case("keep-alive")
                    && !t.eq_ignore_ascii_case("close")
                {
                    out.get_or_insert_with(AHashSet::new)
                        .insert(t.to_ascii_lowercase());
                }
            }
        }
    }
    out
}

fn is_rewritable_auth_content_type(ct: &str) -> bool {
    ct.starts_with("text/html")
        || ct.starts_with("application/json")
        || ct.starts_with("application/problem+json")
        || ct.starts_with("text/javascript")
        || ct.starts_with("application/javascript")
        || ct.starts_with("text/css")
}

pub(crate) fn is_hop_by_hop_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

pub(crate) fn is_upstream_stripped_forwarded_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "forwarded"
            | "x-forwarded-for"
            | "x-real-ip"
            | "x-forwarded-host"
            | "x-forwarded-proto"
            | "x-forwarded-port"
            | "cf-connecting-ip"
            | "true-client-ip"
    )
}

fn add_matrix_cors_headers(
    builder: axum::http::response::Builder,
) -> axum::http::response::Builder {
    builder
        .header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(
            http::header::ACCESS_CONTROL_ALLOW_METHODS,
            "GET, POST, PUT, DELETE, PATCH, OPTIONS",
        )
        .header(
            http::header::ACCESS_CONTROL_ALLOW_HEADERS,
            "X-Requested-With, Content-Type, Authorization, Date, Origin, Accept",
        )
}

fn cors_preflight_response(req_headers: &HeaderMap, allow_credentials: bool) -> Response<Body> {
    let mut builder = Response::builder().status(StatusCode::NO_CONTENT);

    if allow_credentials {
        if let Some(origin) = req_headers.get(http::header::ORIGIN) {
            builder = builder
                .header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone())
                .header(http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
                .header(http::header::VARY, "Origin");
        } else {
            builder = builder.header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");
        }
    } else {
        builder = builder.header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");
    }

    let req_hdrs = req_headers
        .get(http::header::ACCESS_CONTROL_REQUEST_HEADERS)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("X-Requested-With, Content-Type, Authorization, Date, Origin, Accept");

    builder
        .header(
            http::header::ACCESS_CONTROL_ALLOW_METHODS,
            "GET, POST, PUT, DELETE, PATCH, OPTIONS",
        )
        .header(http::header::ACCESS_CONTROL_ALLOW_HEADERS, req_hdrs)
        .header(http::header::ACCESS_CONTROL_MAX_AGE, "86400")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn json_response(status: StatusCode, value: &Value, with_matrix_cors: bool) -> Response<Body> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::builder()
        .status(status)
        .header(
            http::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .header("x-content-type-options", "nosniff");
    if with_matrix_cors {
        builder = add_matrix_cors_headers(builder);
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn json_error(status: StatusCode, errcode: &str, message: &str) -> Response<Body> {
    json_response(
        status,
        &json!({
            "errcode": errcode,
            "error": message,
        }),
        true,
    )
}

fn plain_error(status: StatusCode, message: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(message.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn upstream_error_response(kind: ForwardKind, status: StatusCode, message: &str) -> Response<Body> {
    if kind == ForwardKind::Web {
        plain_error(status, message)
    } else {
        json_error(status, "M_UNKNOWN", message)
    }
}

/// Upper bound (64 KiB) for buffering strictly read-only Matrix `POST` request bodies
/// (Sliding Sync / `keys/query`) so stale pooled connections can be transparently retried once
/// without risking memory bloat or duplicate side effects.
const MAX_REPLAYABLE_REQUEST_BODY_BYTES: usize = 64 * 1024;

/// Strictly allowlists idempotent read-only Matrix `POST` endpoints that are safe to replay once
/// when a pooled upstream TCP/H2 connection closes or resets before returning a response.
/// Never includes message sends, uploads, auth/login/register, or generic Web proxy `POST`s.
fn is_safe_replayable_matrix_post(kind: ForwardKind, method: &Method, path: &str) -> bool {
    if kind != ForwardKind::Matrix || *method != Method::POST {
        return false;
    }
    matches!(
        path,
        "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync"
            | "/_matrix/client/unstable/org.matrix.msc3575/sync"
            | "/_matrix/client/unstable/org.matrix.msc4186/sync"
            | "/_matrix/client/v4/sync"
            | "/_matrix/client/v3/keys/query"
            | "/_matrix/client/r0/keys/query"
    )
}

fn is_retryable_reqwest_error(err: &reqwest::Error) -> bool {
    !err.is_timeout() && !err.is_builder() && !err.is_redirect() && !err.is_decode()
}

async fn prepare_outbound_body(
    kind: ForwardKind,
    method: &Method,
    path: &str,
    req_headers: &HeaderMap,
    has_body: bool,
    mut body: Body,
) -> std::result::Result<OutboundBody, String> {
    if !has_body {
        return Ok(OutboundBody::Empty);
    }
    if !is_safe_replayable_matrix_post(kind, method, path) {
        return Ok(OutboundBody::Streaming(Some(body)));
    }
    if let Some(len) = req_headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && len > MAX_REPLAYABLE_REQUEST_BODY_BYTES
    {
        return Ok(OutboundBody::Streaming(Some(body)));
    }

    let mut chunks: Vec<Bytes> = Vec::with_capacity(2);
    let mut total_len: usize = 0;

    while let Some(frame_res) = body.frame().await {
        let frame = match frame_res {
            Ok(f) => f,
            Err(err) => return Err(format!("failed to read client request body: {err}")),
        };
        if let Ok(data) = frame.into_data() {
            if data.is_empty() {
                continue;
            }
            total_len = total_len.saturating_add(data.len());
            chunks.push(data);
            if total_len > MAX_REPLAYABLE_REQUEST_BODY_BYTES {
                // Smoothly fall back to streaming if a chunked payload exceeds 64 KiB.
                let prefix =
                    futures_util::stream::iter(chunks.into_iter().map(Ok::<Bytes, axum::Error>));
                let reconstructed = Body::from_stream(prefix.chain(body.into_data_stream()));
                return Ok(OutboundBody::Streaming(Some(reconstructed)));
            }
        }
    }

    let bytes = match chunks.len() {
        0 => Bytes::new(),
        1 => chunks.into_iter().next().unwrap_or_default(),
        _ => {
            let mut buf = Vec::with_capacity(total_len);
            for chunk in chunks {
                buf.extend_from_slice(&chunk);
            }
            Bytes::from(buf)
        }
    };
    Ok(OutboundBody::Buffered(bytes))
}
