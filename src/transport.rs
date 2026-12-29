//! Bounded upstream scheduling. Leases are held until the last response frame.
use crate::config::TransportConfig;
use crate::metrics::ProxyMetrics;
use crate::router::RouteTarget;
use crate::ws::is_websocket_upgrade;
use axum::body::Body;
use http::{Method, Request, header};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, Semaphore};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Traffic {
    Api,
    Sync,
    Bulk,
}

impl Traffic {
    pub fn classify(target: &RouteTarget, req: &Request<Body>) -> Self {
        let path = match target {
            RouteTarget::Matrix {
                upstream_path_and_query,
            } => {
                let path = upstream_path_and_query
                    .split('?')
                    .next()
                    .unwrap_or_default();
                if matches!(
                    path,
                    "/_matrix/client/v3/sync"
                        | "/_matrix/client/r0/sync"
                        | "/_matrix/client/v4/sync"
                        | "/_matrix/client/unstable/org.matrix.msc3575/sync"
                        | "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync"
                        | "/_matrix/client/unstable/org.matrix.msc4186/sync"
                ) {
                    return Self::Sync;
                }
                if path.starts_with("/_matrix/media/")
                    || path.starts_with("/_matrix/client/v1/media/")
                {
                    return Self::Bulk;
                }
                path
            }
            RouteTarget::Web { .. } => req.uri().path(),
            _ => return Self::Api,
        };
        let headers = req.headers();
        if headers.contains_key(header::RANGE)
            || is_websocket_upgrade(headers)
            || headers
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("text/event-stream"))
            || headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                .is_some_and(|n| n >= 1024 * 1024)
            || (matches!(target, RouteTarget::Web { .. })
                && (req.method() == Method::PUT
                    || path.starts_with("/remote.php/dav/")
                    || path.starts_with("/remote.php/webdav/")))
        {
            Self::Bulk
        } else {
            Self::Api
        }
    }

    pub fn deadline(
        self,
        cfg: &TransportConfig,
        url: &url::Url,
        streaming_upload: bool,
    ) -> Option<Duration> {
        let seconds = cfg.upstream_response_header_timeout_secs;
        if seconds == 0 || streaming_upload {
            return None;
        }
        let mut deadline = Duration::from_secs(seconds);
        if self == Self::Sync {
            let timeout = url
                .query_pairs()
                .find(|(key, _)| key == "timeout")
                .and_then(|(_, v)| v.parse::<u64>().ok())
                .unwrap_or(30_000)
                .min(3_600_000);
            deadline = deadline.max(
                Duration::from_millis(timeout) + Duration::from_secs(cfg.sync_timeout_grace_secs),
            );
        }
        Some(deadline)
    }
}

pub(crate) struct Scheduler {
    pools: [Arc<Group>; 3],
}

struct Group {
    connects: Arc<Semaphore>,
    total: AtomicUsize,
    lanes: Box<[Lane]>,
}

#[derive(Default)]
pub(crate) struct Lane {
    active: AtomicUsize,
    client: OnceLock<reqwest::Client>,
    init: parking_lot::Mutex<()>,
    // Even generations require a leader to (re)connect. A late error from an
    // older generation must never invalidate the newly established connection.
    generation: AtomicU64,
    leader: Mutex<()>,
    last_failure: parking_lot::Mutex<Option<Instant>>,
}

pub(crate) struct Lease {
    group: Arc<Group>,
    index: usize,
    pub traffic: Traffic,
    pub slot: usize,
}

impl Scheduler {
    pub fn new(cfg: &TransportConfig) -> Self {
        Self {
            pools: std::array::from_fn(|_| {
                Arc::new(Group {
                    connects: Arc::new(Semaphore::new(cfg.max_concurrent_connects_per_host)),
                    total: AtomicUsize::new(0),
                    lanes: (0..cfg.h2_max_connections_per_host)
                        .map(|_| Lane::default())
                        .collect(),
                })
            }),
        }
    }
    pub fn acquire(&self, traffic: Traffic, cfg: &TransportConfig) -> Lease {
        let pool = match traffic {
            Traffic::Sync if cfg.separate_sync_pool => 1,
            Traffic::Bulk if cfg.separate_bulk_pool => 2,
            _ => 0,
        };
        let group = self.pools[pool].clone();
        let n = group.total.fetch_add(1, Ordering::Relaxed) + 1;
        let width = if cfg.adaptive_h2_pool {
            n.div_ceil(cfg.h2_streams_per_connection)
                .clamp(cfg.h2_min_connections_per_host, group.lanes.len())
        } else {
            cfg.h2_min_connections_per_host
        };
        let index = if width == 1 {
            0
        } else {
            (0..width)
                .min_by_key(|&i| group.lanes[i].active.load(Ordering::Relaxed))
                .unwrap_or(0)
        };
        group.lanes[index].active.fetch_add(1, Ordering::Relaxed);
        Lease {
            group,
            index,
            traffic,
            slot: pool * 16 + index,
        }
    }
}
impl Lease {
    pub async fn with_budget<F: Future>(
        &self,
        metrics: Option<Arc<ProxyMetrics>>,
        future: F,
    ) -> F::Output {
        DIAL.scope(
            Dial {
                connects: self.group.connects.clone(),
                metrics,
            },
            future,
        )
        .await
    }

    pub fn lane(&self) -> &Lane {
        &self.group.lanes[self.index]
    }
    pub fn client<'a>(
        &'a self,
        base: &'a reqwest::Client,
        create: impl FnOnce() -> anyhow::Result<reqwest::Client>,
    ) -> anyhow::Result<&'a reqwest::Client> {
        if self.slot == 0 {
            return Ok(base);
        }
        let cell = &self.lane().client;
        if let Some(client) = cell.get() {
            return Ok(client);
        }
        let _guard = self.lane().init.lock();
        if let Some(client) = cell.get() {
            return Ok(client);
        }
        let client = create()?;
        Ok(cell.get_or_init(|| client))
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.lane().active.fetch_sub(1, Ordering::Relaxed);
        self.group.total.fetch_sub(1, Ordering::Relaxed);
    }
}

// A connector only runs for a new socket. Waiting for the HTTP response
// instead would serialize the first batch of long polls for up to minutes.
tokio::task_local! {static CONNECTED: Arc<Notify>;}
// The same base client can be shared by otherwise unrelated virtual hosts.
// Capture the initiating profile's budget at call time, before Hyper may move
// an unfinished connection attempt to its own background task.
#[derive(Clone)]
struct Dial {
    connects: Arc<Semaphore>,
    metrics: Option<Arc<ProxyMetrics>>,
}
tokio::task_local! {static DIAL: Dial;}
pub(crate) fn dns_observed(elapsed: Duration) {
    let _ = DIAL.try_with(|d| {
        if let Some(m) = &d.metrics {
            m.upstream.dns.observe(elapsed);
        }
    });
}
#[derive(Clone)]
pub(crate) struct DialLayer;
impl<S> tower::Layer<S> for DialLayer {
    type Service = DialService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        DialService(inner)
    }
}
#[derive(Clone)]
pub(crate) struct DialService<S>(S);
impl<S, R> tower::Service<R> for DialService<S>
where
    S: tower::Service<R>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = futures_util::future::BoxFuture<'static, Result<Self::Response, Self::Error>>;
    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }
    fn call(&mut self, req: R) -> Self::Future {
        let connect = self.0.call(req);
        let Ok(dial) = DIAL.try_with(Clone::clone) else {
            return Box::pin(connect);
        };
        let wake = CONNECTED.try_with(Clone::clone).ok();
        Box::pin(async move {
            let queued = Instant::now();
            let _permit = dial
                .connects
                .acquire()
                .await
                .expect("dial semaphore is never closed");
            if let Some(m) = &dial.metrics {
                m.upstream.queue.observe(queued.elapsed());
            }
            let start = Instant::now();
            let result = connect.await;
            if let Some(m) = &dial.metrics {
                m.upstream.connect.observe(start.elapsed());
            }
            if result.is_ok()
                && let Some(wake) = wake
            {
                wake.notify_one();
            }
            result
        })
    }
}

pub(crate) async fn backoff(jitter_ms: u64, failed_connect: bool) {
    let jitter = if jitter_ms == 0 {
        0
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos() as u64
            % (jitter_ms + 1)
    };
    tokio::time::sleep(Duration::from_millis(
        if failed_connect { 100 } else { 3 } + jitter,
    ))
    .await;
}

impl Lane {
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    pub fn invalidate(&self, generation: u64) {
        let _ = self.generation.compare_exchange(
            generation | 1,
            (generation | 1).wrapping_add(1),
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
    }

    pub async fn send(
        &self,
        req: reqwest::RequestBuilder,
        cfg: &TransportConfig,
        retry: bool,
        failed_connect: bool,
        metrics: Option<&crate::metrics::UpstreamMetrics>,
    ) -> anyhow::Result<reqwest::Result<reqwest::Response>> {
        if !cfg.reconnect_coalescing || self.generation() % 2 == 1 {
            if !cfg.reconnect_coalescing && retry {
                backoff(cfg.reconnect_jitter_ms, failed_connect).await;
            }
            return Ok(req.send().await);
        }
        let start = Instant::now();
        let guard = self.leader.lock().await;
        if let Some(m) = metrics {
            m.queue.observe(start.elapsed());
        }
        let generation = self.generation();
        if generation % 2 == 1 {
            drop(guard);
            return Ok(req.send().await);
        }
        if self
            .last_failure
            .lock()
            .is_some_and(|at| at.elapsed() < Duration::from_millis(75))
        {
            anyhow::bail!("upstream reconnect failed");
        }
        if retry {
            backoff(cfg.reconnect_jitter_ms, failed_connect).await;
        }
        let wake = Arc::new(Notify::new());
        let send = CONNECTED.scope(wake.clone(), req.send());
        tokio::pin!(send);
        let response = tokio::select! {
            biased;
            r=&mut send=>Some(r),
            _=wake.notified()=>{
                // Allow Hyper's H2 dispatcher to enter the pool after TLS.
                tokio::time::timeout(Duration::from_millis(3),&mut send).await.ok()
            }
            // An already-warm socket (e.g. startup prewarm) may have no connector call.
            _=tokio::time::sleep(Duration::from_millis(750))=>None,
        };
        if response.as_ref().is_some_and(Result::is_err) {
            if retry {
                *self.last_failure.lock() = Some(Instant::now());
            }
        } else {
            self.generation
                .store(generation.wrapping_add(1), Ordering::Release);
            *self.last_failure.lock() = None;
        }
        drop(guard);
        Ok(match response {
            Some(r) => r,
            None => send.await,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn compatibility_and_limits() {
        let cfg=Config::from_toml_str("[upstream]\nupstream_matrix_server_url='https://matrix.test'\n[server]\nmax_concurrent_requests=37\n[server.tuning]\npool_max_idle_per_host=12\nseparate_sync_pool=false\nh2_max_connections_per_host=2").unwrap();
        assert_eq!(cfg.server.max_concurrent_requests, 37);
        assert_eq!(cfg.server.pool_max_idle_per_host, 12);
        assert!(!cfg.server.transport.separate_sync_pool);
        assert_eq!(cfg.server.transport.h2_max_connections_per_host, 2);
        assert_eq!(cfg.server.transport.upstream_body_idle_timeout_secs, 0);
        for bad in [
            "h2_max_connections_per_host=0",
            "h2_min_connections_per_host=6",
            "h2_streams_per_connection=0",
            "max_concurrent_connects_per_host=0",
            "reserved_api_concurrency_percent=100",
            "h2_keepalive_timeout_secs=0",
        ] {
            assert!(
                Config::from_toml_str(&format!("[upstream]\nupstream_matrix_server_url='https://matrix.test'\n[server.tuning]\n{bad}")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn adaptive_scheduling_is_bounded_and_releases_on_drop() {
        let cfg = TransportConfig {
            h2_streams_per_connection: 2,
            h2_max_connections_per_host: 2,
            ..Default::default()
        };
        let pool = Scheduler::new(&cfg);
        let held: Vec<_> = (0..12).map(|_| pool.acquire(Traffic::Sync, &cfg)).collect();
        assert_eq!(held[0].slot, 16);
        assert_eq!(held[2].slot, 17);
        assert!(held.iter().all(|l| matches!(l.slot, 16 | 17)));
        assert_eq!(pool.acquire(Traffic::Bulk, &cfg).slot, 32);
        assert_eq!(pool.acquire(Traffic::Api, &cfg).slot, 0);
        drop(held);
        assert_eq!(pool.pools[1].total.load(Ordering::Relaxed), 0);
        let legacy = TransportConfig {
            separate_sync_pool: false,
            separate_bulk_pool: false,
            ..cfg
        };
        assert_eq!(pool.acquire(Traffic::Sync, &legacy).slot, 0);
        assert_eq!(pool.acquire(Traffic::Bulk, &legacy).slot, 0);
    }

    #[test]
    fn sync_deadline_has_grace_and_does_not_cut_uploads() {
        let cfg = TransportConfig {
            upstream_response_header_timeout_secs: 12,
            sync_timeout_grace_secs: 10,
            ..Default::default()
        };
        let url =
            url::Url::parse("https://matrix.test/_matrix/client/v3/sync?timeout=30000").unwrap();
        assert_eq!(
            Traffic::Api.deadline(&cfg, &url, false),
            Some(Duration::from_secs(12))
        );
        assert_eq!(
            Traffic::Sync.deadline(&cfg, &url, false),
            Some(Duration::from_secs(40))
        );
        assert_eq!(Traffic::Bulk.deadline(&cfg, &url, true), None);
        assert_eq!(
            Traffic::Sync.deadline(&Default::default(), &url, false),
            None
        );
    }

    #[test]
    fn stale_error_cannot_invalidate_new_generation() {
        let lane = Lane::default();
        lane.generation.store(3, Ordering::Release);
        lane.invalidate(1);
        assert_eq!(lane.generation(), 3);
        lane.invalidate(3);
        lane.invalidate(3);
        assert_eq!(lane.generation(), 4);
    }

    #[test]
    fn classify_only_matrix_sync_and_keep_range_separate() {
        let path = "/_matrix/client/unstable/org.matrix.msc4186/sync?timeout=30000".to_owned();
        let req = Request::builder()
            .method("POST")
            .uri(&path)
            .body(Body::empty())
            .unwrap();
        let web = RouteTarget::Web {
            upstream_path_and_query: path.clone(),
        };
        assert_eq!(Traffic::classify(&web, &req), Traffic::Api);
        assert_eq!(
            Traffic::classify(
                &RouteTarget::Matrix {
                    upstream_path_and_query: path
                },
                &req
            ),
            Traffic::Sync
        );
        let range = Request::builder()
            .header(header::RANGE, "bytes=0-")
            .body(Body::empty())
            .unwrap();
        assert_eq!(Traffic::classify(&web, &range), Traffic::Bulk);
    }
}
