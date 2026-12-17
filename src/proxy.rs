use crate::cache::{
    apply_map_headers, cache_path, canonical_header_name, copy_http_headers_to_map, header_first,
    inm_matches, is_hop_header, is_open_range_from_zero, legacy_cache_path,
    parse_single_byte_range, read_file_line_and_head, read_file_section, urls_match_for_cache,
    validate_asset_bytes, ActivityRing, CacheStore, CachedMeta, EntryMeta,
};
use crate::certs::CertAuthority;
use crate::config::{
    extract_host_from_url, is_asset_host, is_lan_client_ipv4_match, is_self_host_port,
    join_host_port, normalize_cdn_shard_url, split_host_port, CHECK_PATH, DEAD_SHARD_TTL,
    LEGACY_CHECK_PATH,
};
use crate::logging::LogRing;
use crate::upstream::{
    build_client_tls_config, dial_upstream_tunnel, new_upstream_clients, normalize_upstream_url,
    ForwardHttpClient, ParsedUpstream, UpstreamHttpClient, LAN_CLIENT_CTX,
};
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{combinators::BoxBody, BodyExt, Empty, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::pki_types::CertificateDer;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::copy_bidirectional;
use tokio::sync::{mpsc, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;

pub type RespBody = BoxBody<Bytes, io::Error>;
const COALESCE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

pub const CHECK_PAGE: &str = r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>GBF-Dock 检测通过</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.6 "Segoe UI Variable Text","Segoe UI","Microsoft YaHei UI",sans-serif;background:#f3f5f9;color:#18202b}
div{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:28px 34px;max-width:520px;box-shadow:0 4px 18px rgba(0,0,0,.06)}h1{margin:0 0 8px;font-size:20px;color:#0f7b0f}
@media(prefers-color-scheme:dark){body{background:#181a1f;color:#f3f6fb}div{background:#232730;border-color:#383f4d}h1{color:#6ccb5f}}</style></head>
<body><div><h1>✓ 检测通过</h1>这个浏览器访问碧蓝幻想资源时会经过 GBF-Dock，根证书也受信任。<br>可以关掉这个页面，正常玩游戏了。</div></body></html>"#;

pub fn empty_body() -> RespBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

pub fn full_body(bytes: impl Into<Bytes>) -> RespBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

pub fn text_response(status: StatusCode, msg: impl Into<String>) -> Response<RespBody> {
    let body = msg.into();
    Response::builder()
        .status(status)
        .header("Content-Type", "text/plain; charset=utf-8")
        .body(full_body(body))
        .unwrap()
}

struct MpscStreamBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, io::Error>>,
}

impl Body for MpscStreamBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

pub trait LocalHttpDispatcher: Send + Sync {
    fn handle_local<'a>(
        &'a self,
        req: Request<Incoming>,
        remote: SocketAddr,
    ) -> Pin<Box<dyn std::future::Future<Output = Response<RespBody>> + Send + 'a>>;
}

pub struct ProxyState {
    pub addr: String,
    pub dir: PathBuf,
    pub cert_dir: PathBuf,
    pub ttl: Duration,
    pub ca: Arc<CertAuthority>,
    pub mitm_tls: Arc<rustls::ServerConfig>,
    pub mitm_acceptor: TlsAcceptor,
    pub client_tls: Arc<rustls::ClientConfig>,
    pub tls_connector: TlsConnector,
    pub upstream: Arc<RwLock<Option<ParsedUpstream>>>,
    pub host_override: Arc<RwLock<Option<SocketAddr>>>,
    pub tr: UpstreamHttpClient,
    pub forward_tr: ForwardHttpClient,
    pub store: Arc<CacheStore>,
    pub logs: Arc<LogRing>,
    pub allow_lan: AtomicBool,
    pub admin_addr: RwLock<String>,
    pub local_handler: RwLock<Option<Arc<dyn LocalHttpDispatcher>>>,

    fetching: Mutex<HashMap<PathBuf, watch::Receiver<bool>>>,
    inflight: Mutex<HashSet<PathBuf>>,
    seen_hosts: Mutex<HashSet<String>>,
    dead_shards: Mutex<HashMap<String, SystemTime>>,
    tmp_seq: AtomicU64,

    pub events: ActivityRing,
    pub hits: AtomicI64,
    pub misses: AtomicI64,
    pub merged: AtomicI64,
    pub revalidated: AtomicI64,
    pub errors: AtomicI64,
    pub passthrough: AtomicI64,
    pub served_bytes: AtomicI64,
    pub hits_304: AtomicI64,
    pub ram_hits: AtomicI64,
    pub checked_at: AtomicI64,
}

impl ProxyState {
    pub fn new(
        dir: PathBuf,
        cert_dir: PathBuf,
        addr: String,
        ttl: Duration,
        logs: Arc<LogRing>,
        extra_client_roots: Vec<CertificateDer<'static>>,
    ) -> Result<Arc<Self>, String> {
        let ca = CertAuthority::load_or_generate(&cert_dir)?;
        let mitm_tls = crate::certs::build_mitm_server_config(Arc::clone(&ca))?;
        let mitm_acceptor = TlsAcceptor::from(Arc::clone(&mitm_tls));
        let client_tls = build_client_tls_config(&extra_client_roots);
        let tls_connector = TlsConnector::from(Arc::clone(&client_tls));
        let upstream = Arc::new(RwLock::new(None));
        let host_override = Arc::new(RwLock::new(None));
        let (tr, forward_tr) = new_upstream_clients(
            Arc::clone(&upstream),
            Arc::clone(&client_tls),
            Arc::clone(&host_override),
        );
        let store = Arc::new(CacheStore::new(
            dir.join("cache"),
            crate::ram_cache::DEFAULT_RAM_CACHE_MAX_BYTES,
            crate::ram_cache::DEFAULT_RAM_CACHE_MAX_ITEM_BYTES,
        ));

        let p = Arc::new(Self {
            addr,
            dir,
            cert_dir,
            ttl,
            ca,
            mitm_tls,
            mitm_acceptor,
            client_tls,
            tls_connector,
            upstream,
            host_override,
            tr,
            forward_tr,
            store,
            logs,
            allow_lan: AtomicBool::new(false),
            admin_addr: RwLock::new(String::new()),
            local_handler: RwLock::new(None),
            fetching: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashSet::new()),
            seen_hosts: Mutex::new(HashSet::new()),
            dead_shards: Mutex::new(HashMap::new()),
            tmp_seq: AtomicU64::new(1),
            events: ActivityRing::new(),
            hits: AtomicI64::new(0),
            misses: AtomicI64::new(0),
            merged: AtomicI64::new(0),
            revalidated: AtomicI64::new(0),
            errors: AtomicI64::new(0),
            passthrough: AtomicI64::new(0),
            served_bytes: AtomicI64::new(0),
            hits_304: AtomicI64::new(0),
            ram_hits: AtomicI64::new(0),
            checked_at: AtomicI64::new(0),
        });

        let log_ref = Arc::clone(&p.logs);
        let loaded = p
            .store
            .load_meta_index(&|m| log_ref.log_line(m))
            .is_some();
        if !loaded {
            let p_boot = Arc::clone(&p);
            tokio::task::spawn_blocking(move || p_boot.store.bootstrap_meta_index());
        }
        Ok(p)
    }

    pub fn set_local_handler(&self, handler: Arc<dyn LocalHttpDispatcher>) {
        *self.local_handler.write().expect("local handler lock") = Some(handler);
    }

    pub fn set_test_upstream_addr(&self, sa: SocketAddr) {
        *self.host_override.write().expect("host_override lock") = Some(sa);
    }

    pub fn set_admin_addr(&self, addr: &str) {
        *self.admin_addr.write().expect("admin_addr") = addr.trim().to_string();
    }

    pub fn get_admin_addr(&self) -> String {
        self.admin_addr.read().expect("admin_addr").clone()
    }

    pub fn get_upstream(&self) -> String {
        self.upstream
            .read()
            .expect("upstream")
            .as_ref()
            .map(|u| u.raw.clone())
            .unwrap_or_default()
    }

    pub fn set_upstream(&self, raw: &str) -> Result<(), String> {
        let parsed = normalize_upstream_url(raw)?;
        if let Some(ref p) = parsed {
            if is_self_host_port(&p.host_port, &self.addr) {
                return Err(format!(
                    "上游代理不能指向本程序监听地址 {}（会造成死循环）",
                    self.addr
                ));
            }
        }
        *self.upstream.write().expect("upstream write") = parsed;
        Ok(())
    }

    pub fn set_cache_root(&self, dir: &str) -> Result<String, String> {
        let trimmed = dir.trim();
        if trimmed.is_empty() {
            self.store.flush_meta_index();
            *self.store.cache_root.write().expect("cache_root") = self.store.default_root.clone();
            self.store.ram.clear();
            self.store.meta_idx.write().expect("meta_idx").clear();
            self.store.meta_idx_ready.store(false, Ordering::Relaxed);
            self.store.meta_idx_dirty.store(false, Ordering::Relaxed);
            let logs = Arc::clone(&self.logs);
            if self.store.load_meta_index(&|m| logs.log_line(m)).is_none() {
                self.store.scan_cache_usage();
            }
            return Ok(self.store.default_root.to_string_lossy().into_owned());
        }

        let abs = crate::config::clean_abs_path(Path::new(trimmed));
        if !self.cert_dir.as_os_str().is_empty() {
            if crate::config::is_same_or_nested_path(&abs, &self.cert_dir) {
                return Err("缓存目录不能设在证书目录内".to_string());
            }
            if let Some(cfg_root) = self.cert_dir.parent() {
                let cfg_base = cfg_root
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if crate::config::canonical_path_cmp(&abs, cfg_root)
                    || ((cfg_base.eq_ignore_ascii_case(crate::config::APP_CONFIG_DIR_NAME)
                        || cfg_base.eq_ignore_ascii_case(crate::config::LEGACY_CONFIG_DIR_NAME))
                        && crate::config::is_same_or_nested_path(&abs, cfg_root))
                {
                    return Err("缓存目录不能设在程序配置目录内".to_string());
                }
            }
        }
        if let Some(msg) = validate_custom_cache_root(&abs) {
            return Err(msg);
        }
        fs::create_dir_all(&abs).map_err(|e| format!("无法创建缓存目录：{}", e))?;
        let probe = abs.join(format!("probe-{}", std::process::id()));
        fs::write(&probe, b"ok").map_err(|e| format!("缓存目录不可写：{}", e))?;
        let _ = fs::remove_file(&probe);

        self.store.flush_meta_index();
        *self.store.cache_root.write().expect("cache_root") = abs.clone();
        self.store.ram.clear();
        self.store.meta_idx.write().expect("meta_idx").clear();
        self.store.meta_idx_ready.store(false, Ordering::Relaxed);
        self.store.meta_idx_dirty.store(false, Ordering::Relaxed);
        let logs = Arc::clone(&self.logs);
        if self.store.load_meta_index(&|m| logs.log_line(m)).is_none() {
            self.store.scan_cache_usage();
        }
        Ok(abs.to_string_lossy().into_owned())
    }

    pub fn is_forbidden_lan_target(&self, host: &str, port: &str) -> bool {
        let lan_ips = crate::platform::local_lan_ipv4s();
        let admin = self.get_admin_addr();
        if !port.is_empty() {
            let hp = join_host_port(host, port);
            if is_self_host_port(&hp, &self.addr) {
                return true;
            }
        }
        is_lan_client_ipv4_match(host, port, &admin, &lan_ips)
    }

    fn mark_meta_dirty_maybe_save(self: &Arc<Self>) {
        if self.store.should_spawn_meta_save() {
            let p = Arc::clone(self);
            tokio::task::spawn_blocking(move || {
                let _ = p.store.save_meta_index();
                p.store.meta_save_scheduled.store(false, Ordering::Release);
            });
        }
    }

    pub fn record_event(&self, raw_url: &str, hdr: &BTreeMap<String, Vec<String>>, kind: &str, n_bytes: i64) {
        self.events.add(
            kind,
            crate::cache::classify_asset_url(raw_url, hdr),
            &crate::cache::short_asset_path(raw_url),
            n_bytes,
        );
    }

    fn is_shard_marked_dead(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        let mut g = self.dead_shards.lock().expect("dead_shards");
        let Some(&ts) = g.get(host) else {
            return false;
        };
        if ts.elapsed().is_ok_and(|d| d > DEAD_SHARD_TTL) {
            g.remove(host);
            return false;
        }
        true
    }

    fn mark_shard_dead(&self, host: &str) {
        if !host.is_empty() {
            self.dead_shards
                .lock()
                .expect("dead_shards")
                .insert(host.to_string(), SystemTime::now());
        }
    }

    fn resolve_upstream_targets(&self, target: &str) -> (String, String) {
        let canonical = normalize_cdn_shard_url(target);
        if canonical == target {
            return (target.to_string(), String::new());
        }
        if self.is_shard_marked_dead(&extract_host_from_url(target)) {
            return (canonical, String::new());
        }
        (target.to_string(), canonical)
    }

    pub fn stats_summary(&self) -> String {
        format!(
            "缓存命中 {} · 新下载 {} · 合并请求 {} · 后台确认更新 {} · 透传 {} · 本地提供 {:.1} MB",
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
            self.merged.load(Ordering::Relaxed),
            self.revalidated.load(Ordering::Relaxed),
            self.passthrough.load(Ordering::Relaxed),
            self.served_bytes.load(Ordering::Relaxed) as f64 / 1e6
        )
    }

    fn next_tmp_path(&self, cache_file: &Path) -> PathBuf {
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let parent = cache_file.parent().unwrap_or_else(|| Path::new("."));
        parent.join(format!("tmp-{}-{}", std::process::id(), seq))
    }

    fn finalize_stored_file(
        self: &Arc<Self>,
        tmp_path: &Path,
        cache_file: &Path,
        target: &str,
        cache_hdr: &BTreeMap<String, Vec<String>>,
        header_line_len: i64,
        body_size: i64,
        ram_bytes: Option<Bytes>,
    ) -> Result<(), String> {
        let _g = self.store.usage_mu.lock().expect("usage_mu");
        let old_md = fs::metadata(cache_file).ok();
        let existed = old_md.is_some();
        let old_size = old_md.map(|m| m.len() as i64).unwrap_or(0);

        if let Err(e) = fs::rename(tmp_path, cache_file) {
            // Windows rename may fail on existing file? fs::rename overwrites on Win10+, but fallback remove+rename just in case
            let _ = fs::remove_file(cache_file);
            fs::rename(tmp_path, cache_file).map_err(|e2| format!("缓存落盘改名失败：{} / {}", e, e2))?;
        }

        if let Ok(st) = fs::metadata(cache_file) {
            self.store
                .cached_bytes
                .fetch_add(st.len() as i64 - old_size, Ordering::Relaxed);
            if !existed {
                self.store.cached_files.fetch_add(1, Ordering::Relaxed);
            }
            let mod_time = st.modified().unwrap_or_else(|_| SystemTime::now());
            let now = SystemTime::now();
            self.store.meta_idx.write().expect("meta_idx").insert(
                cache_file.to_path_buf(),
                CachedMeta {
                    url: target.to_string(),
                    header: cache_hdr.clone(),
                    header_len: header_line_len,
                    body_size,
                    mod_time,
                    last_access: now,
                    loose_query: false,
                },
            );
            if let Some(rb) = ram_bytes {
                self.store.ram.put(
                    cache_file.to_string_lossy().into_owned(),
                    target.to_string(),
                    cache_hdr.clone(),
                    rb,
                    mod_time,
                    false,
                );
            } else {
                self.store.ram.delete(&cache_file.to_string_lossy());
            }
            self.mark_meta_dirty_maybe_save();
        }
        Ok(())
    }
}

pub async fn serve_data_connection(
    p: Arc<ProxyState>,
    stream: tokio::net::TcpStream,
    remote: SocketAddr,
) {
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let p_conn = Arc::clone(&p);
    let svc = service_fn(move |req: Request<Incoming>| {
        let p_req = Arc::clone(&p_conn);
        async move { Ok::<_, hyper::Error>(handle_top_request(p_req, req, remote).await) }
    });
    let _ = http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(io, svc)
        .with_upgrades()
        .await;
}

async fn handle_top_request(
    p: Arc<ProxyState>,
    req: Request<Incoming>,
    remote: SocketAddr,
) -> Response<RespBody> {
    let (loopback, private_lan) = crate::config::classify_socket_addr(remote);
    if !loopback && (!p.allow_lan.load(Ordering::Relaxed) || !private_lan) {
        return text_response(StatusCode::FORBIDDEN, "forbidden");
    }

    if req.method() == Method::CONNECT {
        return handle_connect(p, req, loopback).await;
    }

    if req.uri().scheme().is_some() && req.uri().authority().is_some() {
        let scheme = req.uri().scheme_str().unwrap_or("http").to_ascii_lowercase();
        let authority = req.uri().authority().expect("checked").as_str().to_string();
        let (ahost, aport) = split_host_port(&authority)
            .unwrap_or_else(|| (authority.clone(), String::new()));
        if !loopback {
            if p.is_forbidden_lan_target(&ahost, &aport) {
                return text_response(StatusCode::FORBIDDEN, "forbidden");
            }
            if let Some(hv) = req.headers().get(http::header::HOST).and_then(|v| v.to_str().ok()) {
                let (rh, rp) = split_host_port(hv).unwrap_or_else(|| (hv.to_string(), String::new()));
                if p.is_forbidden_lan_target(&rh, &rp) {
                    return text_response(StatusCode::FORBIDDEN, "forbidden");
                }
            }
        }
        let origin = format!("{}://{}", scheme, authority);
        let ctx_fut = serve_asset_or_forward(p, req, &origin, loopback);
        if !loopback {
            return LAN_CLIENT_CTX.scope(true, ctx_fut).await;
        }
        return ctx_fut.await;
    }

    let handler = p.local_handler.read().expect("local handler").clone();
    if let Some(h) = handler {
        h.handle_local(req, remote).await
    } else {
        text_response(StatusCode::NOT_FOUND, "not found")
    }
}

async fn handle_connect(
    p: Arc<ProxyState>,
    req: Request<Incoming>,
    loopback: bool,
) -> Response<RespBody> {
    let authority = req.uri().authority().map(|a| a.as_str().to_string())
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();

    let Some((host, port)) = split_host_port(&authority) else {
        return text_response(StatusCode::BAD_REQUEST, "invalid CONNECT target");
    };
    if !loopback && p.is_forbidden_lan_target(&host, &port) {
        return text_response(StatusCode::FORBIDDEN, "forbidden");
    }
    if is_self_host_port(&authority, &p.addr) {
        return text_response(StatusCode::BAD_REQUEST, "gbf-dock: loop detected");
    }

    if is_asset_host(&host) {
        let key = format!("connect {}", host);
        if p.seen_hosts.lock().expect("seen").insert(key) {
            p.logs.log_line(format!("收到浏览器对 {} 的连接", host));
        }
    }

    let is_mitm = port == "443" && is_asset_host(&host);
    let upstream_stream = if !is_mitm {
        let cur_up = p.upstream.read().expect("upstream").clone();
        match dial_upstream_tunnel(cur_up.as_ref(), &p.tls_connector, &authority, &host, !loopback).await {
            Ok(s) => Some(s),
            Err(e) => {
                if e == "forbidden LAN target" {
                    return text_response(StatusCode::FORBIDDEN, "forbidden");
                }
                return text_response(StatusCode::BAD_GATEWAY, e);
            }
        }
    } else {
        None
    };

    let p_up = Arc::clone(&p);
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let io = TokioIo::new(upgraded);
                if let Some(mut up_stream) = upstream_stream {
                    let mut client_io = io;
                    let _ = copy_bidirectional(&mut client_io, &mut up_stream).await;
                } else {
                    match p_up.mitm_acceptor.accept(io).await {
                        Ok(tls_stream) => {
                            let tls_io = TokioIo::new(tls_stream);
                            let p_h = Arc::clone(&p_up);
                            let svc = service_fn(move |inner_req: Request<Incoming>| {
                                let p_r = Arc::clone(&p_h);
                                async move {
                                    let host_hdr = inner_req
                                        .headers()
                                        .get(http::header::HOST)
                                        .and_then(|v| v.to_str().ok())
                                        .or_else(|| inner_req.uri().authority().map(|a| a.as_str()))
                                        .unwrap_or("")
                                        .to_string();
                                    let origin = format!("https://{}", host_hdr);
                                    let fut = serve_asset_or_forward(p_r, inner_req, &origin, loopback);
                                    if !loopback {
                                        Ok::<_, hyper::Error>(LAN_CLIENT_CTX.scope(true, fut).await)
                                    } else {
                                        Ok::<_, hyper::Error>(fut.await)
                                    }
                                }
                            });
                            let _ = auto::Builder::new(TokioExecutor::new())
                                .serve_connection(tls_io, svc)
                                .await;
                        }
                        Err(_) => {}
                    }
                }
            }
            Err(_) => {}
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(empty_body())
        .unwrap()
}

async fn serve_asset_or_forward(
    p: Arc<ProxyState>,
    req: Request<Incoming>,
    origin: &str,
    _loopback: bool,
) -> Response<RespBody> {
    let path_q = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target = format!("{}{}", origin, path_q);
    let raw_host = origin
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host = split_host_port(raw_host)
        .map(|(h, _)| h)
        .unwrap_or_else(|| raw_host.to_string());

    let is_asset = is_asset_host(&host);
    if (*req.method() != Method::GET && *req.method() != Method::HEAD) || !is_asset {
        return forward_request(p, req, &target, is_asset).await;
    }

    let url_path = req.uri().path();
    if url_path == CHECK_PATH || url_path == LEGACY_CHECK_PATH {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        p.checked_at.store(now, Ordering::Relaxed);
        p.logs
            .log_line("浏览器检测通过：浏览器经过了 GBF-Dock，证书受信任");
        return Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "text/html; charset=utf-8")
            .header("Cache-Control", "no-store")
            .body(full_body(CHECK_PAGE))
            .unwrap();
    }

    if p.seen_hosts.lock().expect("seen").insert(host.clone()) {
        p.logs
            .log_line(format!("开始缓存来自 {} 的游戏资源", host));
    }

    let cache_root = p.store.get_cache_root();
    let cache_file = cache_path(&cache_root, &target);

    if let Some(resp) = try_serve_cached(&p, &req, &target, &cache_file, true).await {
        return resp;
    }

    if *req.method() == Method::HEAD {
        return forward_request(p, req, &target, true).await;
    }

    // Request coalescing for uncached files
    enum CoalesceRole {
        Leader(watch::Sender<bool>),
        Follower(watch::Receiver<bool>),
    }
    let role = {
        let mut g = p.fetching.lock().expect("fetching");
        if let Some(rx) = g.get(&cache_file) {
            CoalesceRole::Follower(rx.clone())
        } else {
            let (tx, rx) = watch::channel(false);
            g.insert(cache_file.clone(), rx);
            CoalesceRole::Leader(tx)
        }
    };

    let done_tx = match role {
        CoalesceRole::Follower(mut rx) => {
            let _ = tokio::time::timeout(COALESCE_WAIT_TIMEOUT, rx.wait_for(|&done| done)).await;
            p.merged.fetch_add(1, Ordering::Relaxed);
            if let Some(resp) = try_serve_cached(&p, &req, &target, &cache_file, false).await {
                let cl = resp
                    .headers()
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);
                let hdr_map = copy_http_headers_to_map(resp.headers(), &[]);
                p.record_event(&target, &hdr_map, "merge", cl);
                return resp;
            }
            return forward_request(p, req, &target, true).await;
        }
        CoalesceRole::Leader(tx) => tx,
    };

    let guard = FetchingGuard {
        p: Arc::clone(&p),
        path: cache_file.clone(),
        done_tx: Some(done_tx),
    };
    p.misses.fetch_add(1, Ordering::Relaxed);

    let req_range = req
        .headers()
        .get(http::header::RANGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let open_range_zero = is_open_range_from_zero(&req_range);

    if req_range.is_empty() || open_range_zero {
        match stream_fetch_and_store(
            &p,
            req.headers(),
            req.uri().path(),
            &target,
            &cache_file,
            open_range_zero,
            guard,
        )
        .await
        {
            Ok(Some(resp)) => return resp,
            Ok(None) => {
                if let Some(resp) = try_serve_cached(&p, &req, &target, &cache_file, false).await {
                    return resp;
                }
                return forward_request(p, req, &target, true).await;
            }
            Err(e) => {
                p.errors.fetch_add(1, Ordering::Relaxed);
                p.record_event(&target, &BTreeMap::new(), "err", 0);
                p.logs.log_line(format!("下载失败 {}：{}", target, e));
                return text_response(StatusCode::BAD_GATEWAY, format!("gbf-dock: {}", e));
            }
        }
    }

    // Specific byte-range miss: fetch full asset first, then serve from cache
    let _guard = guard;
    match fetch_and_store_full(&p, req.headers(), req.uri().path(), &target, &cache_file).await {
        Ok(Some(passthrough_resp)) => passthrough_resp,
        Ok(None) => {
            if let Some(resp) = try_serve_cached(&p, &req, &target, &cache_file, false).await {
                resp
            } else {
                forward_request(p, req, &target, true).await
            }
        }
        Err(e) => {
            p.errors.fetch_add(1, Ordering::Relaxed);
            p.record_event(&target, &BTreeMap::new(), "err", 0);
            p.logs.log_line(format!("下载失败 {}：{}", target, e));
            text_response(StatusCode::BAD_GATEWAY, format!("gbf-dock: {}", e))
        }
    }
}

struct FetchingGuard {
    p: Arc<ProxyState>,
    path: PathBuf,
    done_tx: Option<watch::Sender<bool>>,
}

impl Drop for FetchingGuard {
    fn drop(&mut self) {
        self.p.fetching.lock().expect("fetching").remove(&self.path);
        if let Some(tx) = self.done_tx.take() {
            let _ = tx.send(true);
        }
    }
}

async fn try_serve_cached(
    p: &Arc<ProxyState>,
    req: &Request<Incoming>,
    target: &str,
    cache_file: &Path,
    hit: bool,
) -> Option<Response<RespBody>> {
    if let Some(resp) = try_serve_cached_file(p, req, target, cache_file, hit).await {
        return Some(resp);
    }
    let root = p.store.get_cache_root();
    let legacy = legacy_cache_path(&root, target);
    if legacy != cache_file {
        return try_serve_cached_file(p, req, target, &legacy, hit).await;
    }
    None
}

async fn try_serve_cached_file(
    p: &Arc<ProxyState>,
    req: &Request<Incoming>,
    target: &str,
    cache_file: &Path,
    hit: bool,
) -> Option<Response<RespBody>> {
    let key_str = cache_file.to_string_lossy().into_owned();
    let range_hdr = req
        .headers()
        .get(http::header::RANGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let inm_hdr = req
        .headers()
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    // 1. RAM SLRU fast path
    if let Some(entry) = p.store.ram.get(&key_str) {
        if urls_match_for_cache(&entry.url, target, entry.loose_query) {
            let etag = header_first(&entry.header, "Etag");
            if range_hdr.is_empty() && !etag.is_empty() && inm_matches(&inm_hdr, etag) {
                if hit {
                    p.hits.fetch_add(1, Ordering::Relaxed);
                    p.ram_hits.fetch_add(1, Ordering::Relaxed);
                    p.hits_304.fetch_add(1, Ordering::Relaxed);
                    p.record_event(target, &entry.header, "304", 0);
                    schedule_freshness_on_hit(p, target, cache_file, req.headers(), &entry.header, entry.mod_time, entry.last_access);
                }
                let mut builder = Response::builder().status(StatusCode::NOT_MODIFIED);
                let headers = builder.headers_mut().unwrap();
                apply_map_headers(headers, &entry.header);
                return Some(builder.body(empty_body()).unwrap());
            }
            if *req.method() == Method::HEAD && range_hdr.is_empty() {
                if hit {
                    p.hits.fetch_add(1, Ordering::Relaxed);
                    p.ram_hits.fetch_add(1, Ordering::Relaxed);
                    p.record_event(target, &entry.header, "ram", 0);
                    schedule_freshness_on_hit(p, target, cache_file, req.headers(), &entry.header, entry.mod_time, entry.last_access);
                }
                let mut builder = Response::builder().status(StatusCode::OK);
                let headers = builder.headers_mut().unwrap();
                apply_map_headers(headers, &entry.header);
                headers.insert(
                    http::header::CONTENT_LENGTH,
                    HeaderValue::from_str(&entry.size.to_string()).unwrap(),
                );
                return Some(builder.body(empty_body()).unwrap());
            }
            if hit {
                p.hits.fetch_add(1, Ordering::Relaxed);
                p.ram_hits.fetch_add(1, Ordering::Relaxed);
                p.record_event(target, &entry.header, "ram", entry.size);
                schedule_freshness_on_hit(p, target, cache_file, req.headers(), &entry.header, entry.mod_time, entry.last_access);
            }
            p.served_bytes.fetch_add(entry.size, Ordering::Relaxed);
            return Some(build_ranged_bytes_response(&entry.header, entry.body, &range_hdr));
        }
    }

    // 2. Meta index check for fast 304 / HEAD
    let mut cm_opt = p.store.meta_idx.read().expect("meta_idx").get(cache_file).cloned();
    if let Some(ref cm) = cm_opt {
        if !urls_match_for_cache(&cm.url, target, cm.loose_query) {
            return None;
        }
        let etag = header_first(&cm.header, "Etag");
        if range_hdr.is_empty() && !etag.is_empty() && inm_matches(&inm_hdr, etag) {
            if hit {
                p.hits.fetch_add(1, Ordering::Relaxed);
                p.hits_304.fetch_add(1, Ordering::Relaxed);
                p.record_event(target, &cm.header, "304", 0);
                schedule_freshness_on_hit(p, target, cache_file, req.headers(), &cm.header, cm.mod_time, cm.last_access);
            }
            let mut builder = Response::builder().status(StatusCode::NOT_MODIFIED);
            apply_map_headers(builder.headers_mut().unwrap(), &cm.header);
            return Some(builder.body(empty_body()).unwrap());
        }
        if *req.method() == Method::HEAD && range_hdr.is_empty() {
            if hit {
                p.hits.fetch_add(1, Ordering::Relaxed);
                p.record_event(target, &cm.header, "hit", 0);
                schedule_freshness_on_hit(p, target, cache_file, req.headers(), &cm.header, cm.mod_time, cm.last_access);
            }
            let mut builder = Response::builder().status(StatusCode::OK);
            let headers = builder.headers_mut().unwrap();
            apply_map_headers(headers, &cm.header);
            headers.insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&cm.body_size.to_string()).unwrap(),
            );
            return Some(builder.body(empty_body()).unwrap());
        }
    }

    // 3. Disk file fallback
    let Ok(md) = fs::metadata(cache_file) else {
        p.store.meta_idx.write().expect("meta_idx").remove(cache_file);
        p.store.ram.delete(&key_str);
        return None;
    };
    let file_size = md.len() as i64;
    let mod_time = md.modified().unwrap_or(UNIX_EPOCH);

    let need_reparse = match cm_opt {
        None => true,
        Some(ref cm) => file_size < cm.header_len || file_size != cm.header_len + cm.body_size,
    };
    if need_reparse {
        let (meta, hdr_len, body_size, _, _, mtime) = read_file_line_and_head(cache_file)?;
        if !urls_match_for_cache(&meta.url, target, meta.loose_query) {
            return None;
        }
        let parsed_cm = CachedMeta {
            url: meta.url,
            header: meta.header,
            header_len: hdr_len as i64,
            body_size,
            mod_time: mtime,
            last_access: mtime,
            loose_query: meta.loose_query,
        };
        p.store
            .meta_idx
            .write()
            .expect("meta_idx")
            .insert(cache_file.to_path_buf(), parsed_cm.clone());
        p.mark_meta_dirty_maybe_save();
        cm_opt = Some(parsed_cm);
    }

    let cm = cm_opt?;
    let etag = header_first(&cm.header, "Etag");
    if range_hdr.is_empty() && !etag.is_empty() && inm_matches(&inm_hdr, etag) {
        if hit {
            p.hits.fetch_add(1, Ordering::Relaxed);
            p.hits_304.fetch_add(1, Ordering::Relaxed);
            p.record_event(target, &cm.header, "304", 0);
            schedule_freshness_on_hit(p, target, cache_file, req.headers(), &cm.header, mod_time, cm.last_access);
        }
        let mut builder = Response::builder().status(StatusCode::NOT_MODIFIED);
        apply_map_headers(builder.headers_mut().unwrap(), &cm.header);
        return Some(builder.body(empty_body()).unwrap());
    }

    if hit {
        p.hits.fetch_add(1, Ordering::Relaxed);
        p.record_event(target, &cm.header, "hit", cm.body_size);
        schedule_freshness_on_hit(p, target, cache_file, req.headers(), &cm.header, mod_time, cm.last_access);
    }

    let cf = cache_file.to_path_buf();
    let hdr_len = cm.header_len as u64;
    let body_size = cm.body_size as usize;

    // If fits in RAM cache or small/medium file, read into Bytes and populate RAM SLRU
    if cm.body_size > 0 && cm.body_size <= p.store.ram.max_item_bytes() {
        let res = tokio::task::spawn_blocking(move || read_file_section(&cf, hdr_len, body_size))
            .await
            .ok()?
            .ok()?;
        p.store.ram.put(
            key_str,
            cm.url.clone(),
            cm.header.clone(),
            res.clone(),
            cm.mod_time,
            cm.loose_query,
        );
        p.served_bytes.fetch_add(cm.body_size, Ordering::Relaxed);
        return Some(build_ranged_bytes_response(&cm.header, res, &range_hdr));
    }

    // Large file: handle range or stream from disk
    if !range_hdr.is_empty() {
        if let Ok((start, end)) = parse_single_byte_range(&range_hdr, cm.body_size as u64) {
            let slice_len = (end - start + 1) as usize;
            let cf2 = cache_file.to_path_buf();
            let offset = hdr_len + start;
            let data = tokio::task::spawn_blocking(move || read_file_section(&cf2, offset, slice_len))
                .await
                .ok()?
                .ok()?;
            p.served_bytes.fetch_add(slice_len as i64, Ordering::Relaxed);
            let mut builder = Response::builder().status(StatusCode::PARTIAL_CONTENT);
            let headers = builder.headers_mut().unwrap();
            apply_map_headers(headers, &cm.header);
            headers.insert("Accept-Ranges", HeaderValue::from_static("bytes"));
            headers.insert(
                "Content-Range",
                HeaderValue::from_str(&format!("bytes {}-{}/{}", start, end, cm.body_size)).unwrap(),
            );
            headers.insert(
                "Content-Length",
                HeaderValue::from_str(&slice_len.to_string()).unwrap(),
            );
            return Some(builder.body(full_body(data)).unwrap());
        }
        let mut builder = Response::builder().status(StatusCode::RANGE_NOT_SATISFIABLE);
        let headers = builder.headers_mut().unwrap();
        headers.insert(
            "Content-Range",
            HeaderValue::from_str(&format!("bytes */{}", cm.body_size)).unwrap(),
        );
        return Some(builder.body(empty_body()).unwrap());
    }

    // Stream large file from disk
    p.served_bytes.fetch_add(cm.body_size, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(8);
    let cf2 = cache_file.to_path_buf();
    tokio::task::spawn_blocking(move || {
        if let Ok(mut f) = File::open(&cf2) {
            use std::io::Seek;
            if f.seek(io::SeekFrom::Start(hdr_len)).is_ok() {
                let mut left = body_size;
                let mut buf = vec![0u8; 32 * 1024];
                while left > 0 {
                    let to_read = left.min(buf.len());
                    match f.read(&mut buf[..to_read]) {
                        Ok(0) => break,
                        Ok(k) => {
                            left -= k;
                            if tx
                                .blocking_send(Ok(Frame::data(Bytes::copy_from_slice(&buf[..k]))))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.blocking_send(Err(e));
                            break;
                        }
                    }
                }
            }
        }
    });
    let mut builder = Response::builder().status(StatusCode::OK);
    let headers = builder.headers_mut().unwrap();
    apply_map_headers(headers, &cm.header);
    headers.insert("Accept-Ranges", HeaderValue::from_static("bytes"));
    headers.insert(
        "Content-Length",
        HeaderValue::from_str(&cm.body_size.to_string()).unwrap(),
    );
    let body = BodyExt::boxed(MpscStreamBody { rx });
    Some(builder.body(body).unwrap())
}

fn build_ranged_bytes_response(
    cached_hdr: &BTreeMap<String, Vec<String>>,
    body: Bytes,
    range_hdr: &str,
) -> Response<RespBody> {
    let total = body.len() as u64;
    if range_hdr.trim().is_empty() {
        let mut builder = Response::builder().status(StatusCode::OK);
        let headers = builder.headers_mut().unwrap();
        apply_map_headers(headers, cached_hdr);
        headers.insert("Accept-Ranges", HeaderValue::from_static("bytes"));
        headers.insert(
            "Content-Length",
            HeaderValue::from_str(&total.to_string()).unwrap(),
        );
        return builder.body(full_body(body)).unwrap();
    }

    match parse_single_byte_range(range_hdr, total) {
        Ok((start, end)) => {
            let slice = body.slice(start as usize..=end as usize);
            let slen = slice.len();
            let mut builder = Response::builder().status(StatusCode::PARTIAL_CONTENT);
            let headers = builder.headers_mut().unwrap();
            apply_map_headers(headers, cached_hdr);
            headers.insert("Accept-Ranges", HeaderValue::from_static("bytes"));
            headers.insert(
                "Content-Range",
                HeaderValue::from_str(&format!("bytes {}-{}/{}", start, end, total)).unwrap(),
            );
            headers.insert(
                "Content-Length",
                HeaderValue::from_str(&slen.to_string()).unwrap(),
            );
            builder.body(full_body(slice)).unwrap()
        }
        Err(()) => Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header("Content-Range", format!("bytes */{}", total))
            .body(empty_body())
            .unwrap(),
    }
}

fn schedule_freshness_on_hit(
    p: &Arc<ProxyState>,
    target: &str,
    cache_file: &Path,
    req_hdr: &HeaderMap,
    cached_hdr: &BTreeMap<String, Vec<String>>,
    verified_at: SystemTime,
    accessed_at: SystemTime,
) {
    if verified_at
        .elapsed()
        .is_ok_and(|d| d > p.ttl)
    {
        let p2 = Arc::clone(p);
        let tgt = target.to_string();
        let cf = cache_file.to_path_buf();
        let rh = req_hdr.clone();
        let ch = cached_hdr.clone();
        tokio::spawn(async move {
            revalidate_asset(p2, tgt, cf, rh, ch).await;
        });
    }
    if accessed_at == UNIX_EPOCH
        || accessed_at
            .elapsed()
            .is_ok_and(|d| d > Duration::from_secs(12 * 3600))
    {
        let p2 = Arc::clone(p);
        let cf = cache_file.to_path_buf();
        tokio::spawn(async move {
            touch_warm(&p2, &cf);
        });
    }
}

fn touch_warm(p: &Arc<ProxyState>, cache_file: &Path) {
    let now = SystemTime::now();
    let mut dirty = false;
    {
        let mut wr = p.store.meta_idx.write().expect("meta_idx");
        if let Some(cm) = wr.get_mut(cache_file) {
            if cm.header_len > 0
                && (cm.last_access == UNIX_EPOCH
                    || now
                        .duration_since(cm.last_access)
                        .is_ok_and(|d| d >= Duration::from_secs(12 * 3600)))
            {
                cm.last_access = now;
                dirty = true;
            }
        }
    }
    if dirty {
        p.mark_meta_dirty_maybe_save();
    }
    p.store.ram.touch_access(&cache_file.to_string_lossy(), now);
}

fn build_upstream_get(
    target: &str,
    src: &HeaderMap,
    extra_inm: Option<&str>,
    extra_ims: Option<&str>,
) -> Result<Request<Full<Bytes>>, String> {
    let uri: Uri = target.parse().map_err(|e| format!("无效目标地址：{}", e))?;
    let mut b = Request::builder().method(Method::GET).uri(uri);
    {
        let dst = b.headers_mut().unwrap();
        for (k, v) in src.iter() {
            let name = k.as_str();
            if is_hop_header(name)
                || name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("range")
                || name.eq_ignore_ascii_case("if-range")
                || name.eq_ignore_ascii_case("if-none-match")
                || name.eq_ignore_ascii_case("if-modified-since")
                || name.eq_ignore_ascii_case("accept-encoding")
            {
                continue;
            }
            dst.append(k.clone(), v.clone());
        }
        // Only advertise gzip or identity so we can transparently decompress & validate
        dst.insert("accept-encoding", HeaderValue::from_static("gzip"));
        if let Some(v) = extra_inm {
            if !v.is_empty() {
                if let Ok(hv) = HeaderValue::from_str(v) {
                    dst.insert("if-none-match", hv);
                }
            }
        }
        if let Some(v) = extra_ims {
            if !v.is_empty() {
                if let Ok(hv) = HeaderValue::from_str(v) {
                    dst.insert("if-modified-since", hv);
                }
            }
        }
    }
    b.body(Full::new(Bytes::new())).map_err(|e| e.to_string())
}

fn is_cacheable_status_and_headers(status: StatusCode, hdr: &HeaderMap) -> bool {
    if status != StatusCode::OK {
        return false;
    }
    let cc = hdr
        .get(http::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if cc.contains("no-store") {
        return false;
    }
    let ce = hdr
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    ce.is_empty() || ce == "gzip"
}

fn is_gzip_encoded(hdr: &HeaderMap) -> bool {
    hdr.get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"))
}

fn response_content_length(hdr: &HeaderMap) -> Option<i64> {
    if is_gzip_encoded(hdr) {
        return None; // Decompressed length differs from compressed Content-Length
    }
    hdr.get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
}

fn clean_response_headers_for_client(src: &HeaderMap, decoded_gzip: bool) -> HeaderMap {
    let mut dst = HeaderMap::new();
    for (k, v) in src.iter() {
        let name = k.as_str();
        if is_hop_header(name) {
            continue;
        }
        if decoded_gzip
            && (name.eq_ignore_ascii_case("content-encoding")
                || name.eq_ignore_ascii_case("content-length"))
        {
            continue;
        }
        dst.append(k.clone(), v.clone());
    }
    dst
}

fn clean_response_headers_for_cache(src: &HeaderMap, decoded_gzip: bool) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in src.iter() {
        let name = k.as_str();
        if is_hop_header(name)
            || name.eq_ignore_ascii_case("set-cookie")
            || name.eq_ignore_ascii_case("date")
            || name.eq_ignore_ascii_case("age")
        {
            continue;
        }
        if decoded_gzip && name.eq_ignore_ascii_case("content-encoding") {
            continue;
        }
        if let Ok(val) = v.to_str() {
            out.entry(canonical_header_name(name))
                .or_default()
                .push(val.to_string());
        }
    }
    out
}

fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut cur = err.source();
    while let Some(src) = cur {
        let s = src.to_string();
        if parts.last().is_none_or(|p| p != &s) {
            parts.push(s);
        }
        cur = src.source();
    }
    parts.join(": ")
}

fn is_fallback_eligible_err_msg(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    [
        "eof",
        "connection reset",
        "forcibly closed",
        "broken pipe",
        "no such host",
        "lookup ",
        "connection refused",
        "connectex",
        "handshake",
        "tls",
        "certificate",
        "timeout",
        "timed out",
        "unreachable",
        "reset",
        "closed",
    ]
    .iter()
    .any(|sub| low.contains(sub))
}

async fn read_body_bytes(mut incoming: Incoming) -> Result<Bytes, String> {
    let mut buf = Vec::new();
    while let Some(frame) = incoming.frame().await {
        let f = frame.map_err(|e| e.to_string())?;
        if let Ok(data) = f.into_data() {
            buf.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(buf))
}

async fn stream_fetch_and_store(
    p: &Arc<ProxyState>,
    req_hdr: &HeaderMap,
    url_path: &str,
    target: &str,
    cache_file: &Path,
    open_range_zero: bool,
    guard: FetchingGuard,
) -> Result<Option<Response<RespBody>>, String> {
    let (primary, fallback) = p.resolve_upstream_targets(target);
    let mut chosen_resp: Option<Response<Incoming>> = None;
    let mut first_body = Vec::new();
    let mut is_gz = false;
    let mut at_eof = false;

    for attempt in 0..2 {
        let cur_target = if attempt > 0 && !fallback.is_empty() {
            &fallback
        } else {
            &primary
        };
        let up_req = build_upstream_get(cur_target, req_hdr, None, None)?;
        let resp = match tokio::time::timeout(Duration::from_secs(60), p.tr.request(up_req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let msg = format_error_chain(&e);
                if attempt == 0 && !fallback.is_empty() && is_fallback_eligible_err_msg(&msg) {
                    p.mark_shard_dead(&extract_host_from_url(&primary));
                    p.logs.log_line(format!(
                        "旧分片 {} 不可达，已自动回退主域名 {} 拉取（{}）",
                        extract_host_from_url(&primary),
                        extract_host_from_url(&fallback),
                        msg
                    ));
                    continue;
                }
                if attempt == 0 && fallback.is_empty() && is_fallback_eligible_err_msg(&msg) {
                    p.logs.log_line(format!("回源连接中断，正在重试一次：{}（{}）", cur_target, msg));
                    continue;
                }
                return Err(msg);
            }
            Err(_) => return Err("回源响应超时".to_string()),
        };

        if !is_cacheable_status_and_headers(resp.status(), resp.headers()) {
            p.passthrough.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(relay_incoming_response(resp)));
        }

        is_gz = is_gzip_encoded(resp.headers());
        let (parts, mut incoming) = resp.into_parts();
        if is_gz {
            // Read full gzip stream so we can decompress cleanly, validate, and store
            let mut raw = Vec::new();
            let mut read_err = None;
            while let Some(frame_res) = incoming.frame().await {
                match frame_res {
                    Ok(f) => {
                        if let Ok(d) = f.into_data() {
                            raw.extend_from_slice(&d);
                        }
                    }
                    Err(e) => {
                        read_err = Some(e.to_string());
                        break;
                    }
                }
            }
            if let Some(msg) = read_err {
                if attempt == 0 && !fallback.is_empty() && is_fallback_eligible_err_msg(&msg) {
                    p.mark_shard_dead(&extract_host_from_url(&primary));
                    continue;
                }
                if attempt == 0 && fallback.is_empty() && is_fallback_eligible_err_msg(&msg) {
                    continue;
                }
                return Err(msg);
            }
            let mut decoder = GzDecoder::new(&raw[..]);
            let mut decoded = Vec::new();
            if let Err(e) = decoder.read_to_end(&mut decoded) {
                return Err(format!("gzip 解压失败：{}", e));
            }
            let split = decoded.len().min(512);
            first_body = decoded[..split].to_vec();
            let rest_buf = decoded[split..].to_vec();
            let dummy = Response::from_parts(parts, Empty::<Bytes>::new());
            // handle below without Incoming
            return finish_prebuffered_response(
                p,
                dummy.headers(),
                dummy.status(),
                url_path,
                target,
                cache_file,
                open_range_zero,
                first_body,
                rest_buf,
                true,
            )
            .await;
        }

        // Plain body: pull first >= 16 bytes for magic validation before committing headers to client
        let mut head = Vec::with_capacity(512);
        let mut read_err = None;
        let mut eof = false;
        while head.len() < 16 {
            match incoming.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        head.extend_from_slice(&data);
                    }
                }
                Some(Err(e)) => {
                    read_err = Some(e.to_string());
                    break;
                }
                None => {
                    eof = true;
                    break;
                }
            }
        }
        let cl_hdr = response_content_length(&parts.headers);
        let truncated_zero = eof && head.is_empty() && cl_hdr != Some(0);
        if (read_err.is_some() && !eof && is_fallback_eligible_err_msg(read_err.as_deref().unwrap_or("")))
            || truncated_zero
        {
            if attempt == 0 {
                if !fallback.is_empty() {
                    p.mark_shard_dead(&extract_host_from_url(&primary));
                    p.logs.log_line(format!(
                        "旧分片 {} 首包异常，已自动回退主域名 {} 拉取",
                        extract_host_from_url(&primary),
                        extract_host_from_url(&fallback)
                    ));
                    continue;
                }
                if read_err.is_none() || is_fallback_eligible_err_msg(read_err.as_deref().unwrap_or("")) {
                    p.logs
                        .log_line(format!("首包读取中断，正在重建连接重试一次：{}", cur_target));
                    continue;
                }
            }
            if let Some(msg) = read_err {
                return Err(msg);
            }
            if cl_hdr.is_some_and(|cl| cl > 0) {
                return Err("unexpected EOF".to_string());
            }
        }
        if let Some(msg) = read_err {
            return Err(msg);
        }

        first_body = head;
        at_eof = eof;
        chosen_resp = Some(Response::from_parts(parts, incoming));
        break;
    }

    let resp = chosen_resp.ok_or_else(|| "上游重试后仍未成功".to_string())?;
    let (parts, mut incoming) = resp.into_parts();
    let check_hdr = copy_http_headers_to_map(&parts.headers, &[]);
    let head_check = &first_body[..first_body.len().min(512)];

    if let Err(reason) = validate_asset_bytes(url_path, &check_hdr, head_check, at_eof && first_body.len() <= 512) {
        p.passthrough.fetch_add(1, Ordering::Relaxed);
        p.logs.log_line(format!("跳过异常响应（{}），不写入缓存：{}", reason, target));
        let clean_hdr = clean_response_headers_for_client(&parts.headers, is_gz);
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(8);
        if !first_body.is_empty() {
            let _ = tx.send(Ok(Frame::data(Bytes::from(first_body)))).await;
        }
        if !at_eof {
            tokio::spawn(async move {
                while let Some(frame_res) = incoming.frame().await {
                    match frame_res {
                        Ok(f) => {
                            if let Ok(d) = f.into_data() {
                                if tx.send(Ok(Frame::data(d))).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(io::Error::other(e.to_string()))).await;
                            break;
                        }
                    }
                }
            });
        }
        let mut builder = Response::builder().status(parts.status);
        *builder.headers_mut().unwrap() = clean_hdr;
        return Ok(Some(builder.body(BodyExt::boxed(MpscStreamBody { rx })).unwrap()));
    }

    let expected_cl = response_content_length(&parts.headers);
    let cache_hdr = clean_response_headers_for_cache(&parts.headers, is_gz);
    let meta_json = serde_json::to_vec(&EntryMeta {
        url: target.to_string(),
        header: cache_hdr.clone(),
        loose_query: false,
    })
    .map_err(|e| e.to_string())?;
    let header_line_len = (meta_json.len() + 1) as i64;

    if let Some(parent) = cache_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp_path = p.next_tmp_path(cache_file);
    let mut tmp_file = File::create(&tmp_path).ok();
    let mut tmp_err = None;
    if let Some(ref mut f) = tmp_file {
        if let Err(e) = f
            .write_all(&meta_json)
            .and_then(|_| f.write_all(b"\n"))
            .and_then(|_| f.write_all(&first_body))
        {
            tmp_err = Some(e);
        }
    }

    let max_ram_item = p.store.ram.max_item_bytes();
    let mut keep_ram =
        max_ram_item > 0 && expected_cl.map(|cl| cl <= max_ram_item).unwrap_or(true);
    let mut ram_buf = if keep_ram {
        if first_body.len() as i64 <= max_ram_item {
            first_body.clone()
        } else {
            keep_ram = false;
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let stream_to_client = !open_range_zero || expected_cl.is_some_and(|cl| cl > 0);
    let (tx_opt, rx_opt) = if stream_to_client {
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(8);
        if !first_body.is_empty() {
            let _ = tx.send(Ok(Frame::data(Bytes::from(first_body.clone())))).await;
        }
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    let p_bg = Arc::clone(p);
    let cache_file_bg = cache_file.to_path_buf();
    let target_bg = target.to_string();
    let total_start = first_body.len() as i64;

    let finish_task = async move {
        let _guard = guard;
        let mut total_body = total_start;
        let mut up_err: Option<String> = None;
        let mut client_tx = tx_opt;

        if !at_eof {
            while let Some(frame_res) = incoming.frame().await {
                match frame_res {
                    Ok(frame) => {
                        if let Ok(data) = frame.into_data() {
                            if data.is_empty() {
                                continue;
                            }
                            total_body += data.len() as i64;
                            if keep_ram {
                                if total_body <= max_ram_item {
                                    ram_buf.extend_from_slice(&data);
                                } else {
                                    keep_ram = false;
                                    ram_buf.clear();
                                    ram_buf.shrink_to_fit();
                                }
                            }
                            if tmp_err.is_none() {
                                if let Some(ref mut f) = tmp_file {
                                    if let Err(e) = f.write_all(&data) {
                                        tmp_err = Some(e);
                                    }
                                }
                            }
                            if let Some(ref tx) = client_tx {
                                if tx.send(Ok(Frame::data(data))).await.is_err() {
                                    client_tx = None;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        up_err = Some(e.to_string());
                        break;
                    }
                }
            }
        }
        drop(client_tx);

        if let Some(mut f) = tmp_file {
            if let Err(e) = f.flush() {
                if tmp_err.is_none() {
                    tmp_err = Some(e);
                }
            }
            drop(f);
            let valid_len = total_body > 0 && expected_cl.map(|cl| total_body == cl).unwrap_or(true);
            if up_err.is_none() && tmp_err.is_none() && valid_len {
                let ram_opt = if keep_ram && ram_buf.len() as i64 == total_body {
                    Some(Bytes::from(ram_buf))
                } else {
                    None
                };
                if p_bg
                    .finalize_stored_file(
                        &tmp_path,
                        &cache_file_bg,
                        &target_bg,
                        &cache_hdr,
                        header_line_len,
                        total_body,
                        ram_opt,
                    )
                    .is_err()
                {
                    let _ = fs::remove_file(&tmp_path);
                } else if stream_to_client {
                    p_bg.record_event(&target_bg, &cache_hdr, "miss", total_body);
                }
            } else {
                let _ = fs::remove_file(&tmp_path);
            }
        }
        up_err
    };

    if stream_to_client {
        tokio::spawn(async move {
            let _ = finish_task.await;
        });
        let mut resp_hdr = clean_response_headers_for_client(&parts.headers, is_gz);
        let status = if open_range_zero {
            let cl = expected_cl.unwrap();
            resp_hdr.insert("accept-ranges", HeaderValue::from_static("bytes"));
            resp_hdr.insert(
                "content-range",
                HeaderValue::from_str(&format!("bytes 0-{}/{}", cl - 1, cl)).unwrap(),
            );
            resp_hdr.insert(
                "content-length",
                HeaderValue::from_str(&cl.to_string()).unwrap(),
            );
            StatusCode::PARTIAL_CONTENT
        } else {
            parts.status
        };
        let mut builder = Response::builder().status(status);
        *builder.headers_mut().unwrap() = resp_hdr;
        let rx = rx_opt.unwrap();
        Ok(Some(builder.body(BodyExt::boxed(MpscStreamBody { rx })).unwrap()))
    } else {
        if let Some(e) = finish_task.await {
            return Err(e);
        }
        Ok(None)
    }
}

async fn finish_prebuffered_response(
    p: &Arc<ProxyState>,
    raw_hdr: &HeaderMap,
    status: StatusCode,
    url_path: &str,
    target: &str,
    cache_file: &Path,
    open_range_zero: bool,
    mut first: Vec<u8>,
    rest: Vec<u8>,
    decoded_gzip: bool,
) -> Result<Option<Response<RespBody>>, String> {
    first.extend_from_slice(&rest);
    let body_bytes = Bytes::from(first);
    let check_hdr = copy_http_headers_to_map(raw_hdr, if decoded_gzip { &["content-encoding"] } else { &[] });
    let head_slice = &body_bytes[..body_bytes.len().min(512)];

    if let Err(reason) = validate_asset_bytes(url_path, &check_hdr, head_slice, true) {
        p.passthrough.fetch_add(1, Ordering::Relaxed);
        p.logs.log_line(format!("跳过异常响应（{}），不写入缓存：{}", reason, target));
        let clean = clean_response_headers_for_client(raw_hdr, decoded_gzip);
        let mut builder = Response::builder().status(status);
        *builder.headers_mut().unwrap() = clean;
        return Ok(Some(builder.body(full_body(body_bytes)).unwrap()));
    }

    let cache_hdr = clean_response_headers_for_cache(raw_hdr, decoded_gzip);
    let meta_json = serde_json::to_vec(&EntryMeta {
        url: target.to_string(),
        header: cache_hdr.clone(),
        loose_query: false,
    })
    .map_err(|e| e.to_string())?;
    let header_line_len = (meta_json.len() + 1) as i64;
    if let Some(parent) = cache_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp_path = p.next_tmp_path(cache_file);
    if let Ok(mut f) = File::create(&tmp_path) {
        if f.write_all(&meta_json)
            .and_then(|_| f.write_all(b"\n"))
            .and_then(|_| f.write_all(&body_bytes))
            .is_ok()
        {
            let max_ram = p.store.ram.max_item_bytes();
            let ram_opt = if (body_bytes.len() as i64) <= max_ram {
                Some(body_bytes.clone())
            } else {
                None
            };
            let _ = p.finalize_stored_file(
                &tmp_path,
                cache_file,
                target,
                &cache_hdr,
                header_line_len,
                body_bytes.len() as i64,
                ram_opt,
            );
        } else {
            let _ = fs::remove_file(&tmp_path);
        }
    }

    p.record_event(target, &cache_hdr, "miss", body_bytes.len() as i64);
    let mut clean = clean_response_headers_for_client(raw_hdr, decoded_gzip);
    let total = body_bytes.len();
    let out_status = if open_range_zero && total > 0 {
        clean.insert("accept-ranges", HeaderValue::from_static("bytes"));
        clean.insert(
            "content-range",
            HeaderValue::from_str(&format!("bytes 0-{}/{}", total - 1, total)).unwrap(),
        );
        clean.insert("content-length", HeaderValue::from_str(&total.to_string()).unwrap());
        StatusCode::PARTIAL_CONTENT
    } else {
        clean.insert("content-length", HeaderValue::from_str(&total.to_string()).unwrap());
        status
    };
    let mut builder = Response::builder().status(out_status);
    *builder.headers_mut().unwrap() = clean;
    Ok(Some(builder.body(full_body(body_bytes)).unwrap()))
}

async fn fetch_and_store_full(
    p: &Arc<ProxyState>,
    src_hdr: &HeaderMap,
    url_path: &str,
    target: &str,
    cache_file: &Path,
) -> Result<Option<Response<RespBody>>, String> {
    // Strip Range so CDN gives complete 200 file we can store
    let mut clean_src = src_hdr.clone();
    clean_src.remove(http::header::RANGE);
    let (primary, fallback) = p.resolve_upstream_targets(target);

    for attempt in 0..2 {
        let cur = if attempt > 0 && !fallback.is_empty() {
            &fallback
        } else {
            &primary
        };
        let req = build_upstream_get(cur, &clean_src, None, None)?;
        let resp = match tokio::time::timeout(Duration::from_secs(60), p.tr.request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let msg = format_error_chain(&e);
                if attempt == 0 && !fallback.is_empty() && is_fallback_eligible_err_msg(&msg) {
                    p.mark_shard_dead(&extract_host_from_url(&primary));
                    continue;
                }
                if attempt == 0 && fallback.is_empty() && is_fallback_eligible_err_msg(&msg) {
                    continue;
                }
                return Err(msg);
            }
            Err(_) => return Err("回源响应超时".to_string()),
        };

        if !is_cacheable_status_and_headers(resp.status(), resp.headers()) {
            p.passthrough.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(relay_incoming_response(resp)));
        }

        let is_gz = is_gzip_encoded(resp.headers());
        let expected_cl = response_content_length(resp.headers());
        let (parts, incoming) = resp.into_parts();
        let raw_bytes = read_body_bytes(incoming).await?;
        let decoded = if is_gz {
            let mut d = GzDecoder::new(&raw_bytes[..]);
            let mut out = Vec::new();
            d.read_to_end(&mut out)
                .map_err(|e| format!("gzip 解压失败：{}", e))?;
            Bytes::from(out)
        } else {
            raw_bytes
        };

        if decoded.is_empty() || expected_cl.is_some_and(|cl| cl >= 0 && decoded.len() as i64 != cl) {
            if attempt == 0 && !fallback.is_empty() {
                p.mark_shard_dead(&extract_host_from_url(&primary));
                continue;
            }
            return Err("响应长度异常或为空".to_string());
        }

        let check_hdr = copy_http_headers_to_map(&parts.headers, if is_gz { &["content-encoding"] } else { &[] });
        let head_slice = &decoded[..decoded.len().min(512)];
        if let Err(reason) = validate_asset_bytes(url_path, &check_hdr, head_slice, decoded.len() <= 512) {
            return Err(format!("校验未通过（{}）", reason));
        }

        let cache_hdr = clean_response_headers_for_cache(&parts.headers, is_gz);
        let meta_json = serde_json::to_vec(&EntryMeta {
            url: target.to_string(),
            header: cache_hdr.clone(),
            loose_query: false,
        })
        .map_err(|e| e.to_string())?;
        let hdr_len = (meta_json.len() + 1) as i64;
        if let Some(parent) = cache_file.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp_path = p.next_tmp_path(cache_file);
        {
            let mut f = File::create(&tmp_path).map_err(|e| e.to_string())?;
            f.write_all(&meta_json).map_err(|e| e.to_string())?;
            f.write_all(b"\n").map_err(|e| e.to_string())?;
            f.write_all(&decoded).map_err(|e| e.to_string())?;
        }
        let max_ram = p.store.ram.max_item_bytes();
        let ram_opt = if (decoded.len() as i64) <= max_ram {
            Some(decoded.clone())
        } else {
            None
        };
        if let Err(e) = p.finalize_stored_file(
            &tmp_path,
            cache_file,
            target,
            &cache_hdr,
            hdr_len,
            decoded.len() as i64,
            ram_opt,
        ) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        p.record_event(target, &cache_hdr, "miss", decoded.len() as i64);
        return Ok(None);
    }

    Err("上游重试后仍未成功".to_string())
}

async fn revalidate_asset(
    p: Arc<ProxyState>,
    target: String,
    cache_file: PathBuf,
    src_hdr: HeaderMap,
    cached_hdr: BTreeMap<String, Vec<String>>,
) {
    {
        let mut g = p.inflight.lock().expect("inflight");
        if !g.insert(cache_file.clone()) {
            return;
        }
    }
    struct InflightGuard(Arc<ProxyState>, PathBuf);
    impl Drop for InflightGuard {
        fn drop(&mut self) {
            self.0.inflight.lock().expect("inflight").remove(&self.1);
        }
    }
    let _g = InflightGuard(Arc::clone(&p), cache_file.clone());

    let (primary, fallback) = p.resolve_upstream_targets(&target);
    let etag = header_first(&cached_hdr, "Etag");
    let lm = header_first(&cached_hdr, "Last-Modified");

    let try_one = |u: &str| {
        let p2 = Arc::clone(&p);
        let req_res = build_upstream_get(u, &src_hdr, Some(etag), Some(lm));
        async move {
            let req = req_res?;
            tokio::time::timeout(Duration::from_secs(120), p2.tr.request(req))
                .await
                .map_err(|_| "revalidate timeout".to_string())?
                .map_err(|e| format_error_chain(&e))
        }
    };

    let mut res = try_one(&primary).await;
    if let Err(ref e) = res {
        if !fallback.is_empty() && is_fallback_eligible_err_msg(e) {
            p.mark_shard_dead(&extract_host_from_url(&primary));
            res = try_one(&fallback).await;
        }
    }
    let Ok(resp) = res else {
        return;
    };

    if resp.status() == StatusCode::NOT_MODIFIED {
        let now = SystemTime::now();
        if let Ok(f) = File::options().write(true).open(&cache_file) {
            let _ = f.set_modified(now);
        }
        {
            let mut wr = p.store.meta_idx.write().expect("meta_idx");
            if let Some(cm) = wr.get_mut(&cache_file) {
                cm.mod_time = now;
                if now > cm.last_access {
                    cm.last_access = now;
                }
            }
        }
        p.mark_meta_dirty_maybe_save();
        p.store.ram.touch(&cache_file.to_string_lossy(), now);
    } else if is_cacheable_status_and_headers(resp.status(), resp.headers()) {
        let url_path = Url::parse(&target).map(|u| u.path().to_string()).unwrap_or_default();
        let is_gz = is_gzip_encoded(resp.headers());
        let (parts, incoming) = resp.into_parts();
        if let Ok(raw) = read_body_bytes(incoming).await {
            let decoded = if is_gz {
                let mut d = GzDecoder::new(&raw[..]);
                let mut out = Vec::new();
                if d.read_to_end(&mut out).is_ok() {
                    Some(Bytes::from(out))
                } else {
                    None
                }
            } else {
                Some(raw)
            };
            if let Some(body) = decoded {
                let check_hdr = copy_http_headers_to_map(&parts.headers, if is_gz { &["content-encoding"] } else { &[] });
                if !body.is_empty()
                    && validate_asset_bytes(&url_path, &check_hdr, &body[..body.len().min(512)], body.len() <= 512).is_ok()
                {
                    let cache_hdr = clean_response_headers_for_cache(&parts.headers, is_gz);
                    if let Ok(meta_json) = serde_json::to_vec(&EntryMeta {
                        url: target.clone(),
                        header: cache_hdr.clone(),
                        loose_query: false,
                    }) {
                        let tmp = p.next_tmp_path(&cache_file);
                        if let Ok(mut f) = File::create(&tmp) {
                            if f.write_all(&meta_json)
                                .and_then(|_| f.write_all(b"\n"))
                                .and_then(|_| f.write_all(&body))
                                .is_ok()
                            {
                                let ram_opt = if (body.len() as i64) <= p.store.ram.max_item_bytes() {
                                    Some(body.clone())
                                } else {
                                    None
                                };
                                let _ = p.finalize_stored_file(
                                    &tmp,
                                    &cache_file,
                                    &target,
                                    &cache_hdr,
                                    (meta_json.len() + 1) as i64,
                                    body.len() as i64,
                                    ram_opt,
                                );
                            } else {
                                let _ = fs::remove_file(&tmp);
                            }
                        }
                    }
                }
            }
        }
    }
    p.revalidated.fetch_add(1, Ordering::Relaxed);
}

async fn forward_request(
    p: Arc<ProxyState>,
    req: Request<Incoming>,
    target: &str,
    is_asset: bool,
) -> Response<RespBody> {
    let is_get_head = *req.method() == Method::GET || *req.method() == Method::HEAD;
    if is_asset && is_get_head {
        let (primary, fallback) = p.resolve_upstream_targets(target);
        let method = req.method().clone();
        let headers = req.headers().clone();
        let make_req = |u: &str| -> Result<Request<Full<Bytes>>, String> {
            let uri: Uri = u.parse().map_err(|e| format!("{}", e))?;
            let mut b = Request::builder().method(method.clone()).uri(uri);
            let dst = b.headers_mut().unwrap();
            for (k, v) in headers.iter() {
                if !is_hop_header(k.as_str()) {
                    dst.append(k.clone(), v.clone());
                }
            }
            b.body(Full::new(Bytes::new())).map_err(|e| e.to_string())
        };
        let req1 = match make_req(&primary) {
            Ok(r) => r,
            Err(e) => return text_response(StatusCode::BAD_REQUEST, e),
        };
        let res1 = p.tr.request(req1).await;
        match res1 {
            Ok(resp) => return relay_incoming_response(resp),
            Err(e) => {
                let msg = e.to_string();
                if !fallback.is_empty() && is_fallback_eligible_err_msg(&msg) {
                    p.mark_shard_dead(&extract_host_from_url(&primary));
                    p.logs.log_line(format!(
                        "旧分片 {} 不可达，已自动回退主域名 {} 转发（{}）",
                        extract_host_from_url(&primary),
                        extract_host_from_url(&fallback),
                        msg
                    ));
                    if let Ok(req2) = make_req(&fallback) {
                        if let Ok(resp2) = p.tr.request(req2).await {
                            return relay_incoming_response(resp2);
                        }
                    }
                }
                return text_response(StatusCode::BAD_GATEWAY, format!("gbf-dock: {}", msg));
            }
        }
    }

    let (parts, incoming) = req.into_parts();
    let uri: Uri = match target.parse() {
        Ok(u) => u,
        Err(e) => return text_response(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let mut b = Request::builder().method(parts.method).uri(uri);
    {
        let dst = b.headers_mut().unwrap();
        for (k, v) in parts.headers.iter() {
            if !is_hop_header(k.as_str()) {
                dst.append(k.clone(), v.clone());
            }
        }
        if let Some(cl) = parts.headers.get(http::header::CONTENT_LENGTH) {
            dst.insert(http::header::CONTENT_LENGTH, cl.clone());
        }
    }
    let out_req = match b.body(incoming) {
        Ok(r) => r,
        Err(e) => return text_response(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match p.forward_tr.request(out_req).await {
        Ok(resp) => relay_incoming_response(resp),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("forbidden LAN target") {
                return text_response(StatusCode::FORBIDDEN, "forbidden");
            }
            text_response(StatusCode::BAD_GATEWAY, format!("gbf-dock: {}", msg))
        }
    }
}

fn relay_incoming_response(resp: Response<Incoming>) -> Response<RespBody> {
    let (parts, mut incoming) = resp.into_parts();
    let clean_hdr = clean_response_headers_for_client(&parts.headers, false);
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(8);
    tokio::spawn(async move {
        while let Some(frame_res) = incoming.frame().await {
            match frame_res {
                Ok(f) => {
                    if let Ok(d) = f.into_data() {
                        if tx.send(Ok(Frame::data(d))).await.is_err() {
                            break;
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(io::Error::other(e.to_string()))).await;
                    break;
                }
            }
        }
    });
    let mut builder = Response::builder().status(parts.status);
    *builder.headers_mut().unwrap() = clean_hdr;
    builder.body(BodyExt::boxed(MpscStreamBody { rx })).unwrap()
}

fn validate_custom_cache_root(abs: &Path) -> Option<String> {
    if abs.parent().is_none() {
        return Some(
            "缓存目录不能直接设为磁盘根目录，请新建独立子文件夹（例如 D:\\GBF-Dock-Cache）"
                .to_string(),
        );
    }
    let mut protected: Vec<PathBuf> = Vec::new();
    for var in ["USERPROFILE", "HOME"] {
        if let Some(v) = std::env::var_os(var) {
            let p = PathBuf::from(v);
            if !p.as_os_str().is_empty() {
                for sub in [
                    "Desktop",
                    "Downloads",
                    "Documents",
                    "Pictures",
                    "Music",
                    "Videos",
                ] {
                    protected.push(p.join(sub));
                }
                protected.push(p);
            }
        }
    }
    for var in ["SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(v) = std::env::var_os(var) {
            let p = PathBuf::from(v);
            if !p.as_os_str().is_empty() {
                protected.push(p);
            }
        }
    }
    for blocked in protected {
        if crate::config::canonical_path_cmp(abs, &blocked) {
            return Some(format!(
                "缓存目录不能直接设为系统或用户根目录（{}），请在其中新建专用子目录",
                abs.display()
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_coalesce_watch_no_lost_wakeup_when_leader_finishes_before_wait() {
        let dir = std::env::temp_dir().join(format!("gbf-dock-coalesce-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let logs = Arc::new(LogRing::new(false));
        let p = ProxyState::new(
            dir.clone(),
            dir.join("certs"),
            "127.0.0.1:0".to_string(),
            Duration::from_secs(60),
            logs,
            Vec::new(),
        )
        .unwrap();

        let key = dir.join("cache").join("aa").join("aa".repeat(32));
        let (tx, rx) = watch::channel(false);
        p.fetching.lock().unwrap().insert(key.clone(), rx);
        let guard = FetchingGuard {
            p: Arc::clone(&p),
            path: key.clone(),
            done_tx: Some(tx),
        };

        // Follower clones receiver BEFORE leader finishes, then leader finishes BEFORE follower awaits.
        let mut follower_rx = p.fetching.lock().unwrap().get(&key).unwrap().clone();
        drop(guard);

        tokio::time::timeout(Duration::from_millis(200), follower_rx.wait_for(|&done| done))
            .await
            .expect("must not lose wakeup")
            .expect("watch channel must reflect done=true");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_set_cache_root_rejects_drive_root() {
        let dir = std::env::temp_dir().join(format!("gbf-dock-rootguard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let logs = Arc::new(LogRing::new(false));
        let p = ProxyState::new(
            dir.clone(),
            dir.join("certs"),
            "127.0.0.1:0".to_string(),
            Duration::from_secs(60),
            logs,
            Vec::new(),
        )
        .unwrap();

        #[cfg(windows)]
        let root_path = r"C:\";
        #[cfg(not(windows))]
        let root_path = "/";
        let err = p.set_cache_root(root_path).unwrap_err();
        assert!(err.contains("根目录"), "unexpected err: {}", err);

        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            let desktop = PathBuf::from(home).join("Desktop");
            let err2 = p.set_cache_root(&desktop.to_string_lossy()).unwrap_err();
            assert!(err2.contains("系统或用户根目录"), "unexpected err2: {}", err2);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
