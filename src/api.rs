use crate::browser::{
    clear_browser_profiles, inspect_game_browser, normalize_browser_profile_mode, GameBrowserInfo,
    BROWSER_PROFILE_MODE_ISOLATED,
};
use crate::certs::is_old_ca_der;
use crate::cache_import::{
    detect_old_cache_dirs, merge_cache_from, preview_import_cache, ImportProgress,
};
use crate::config::{
    normalize_access_mode, split_host_port, AppConfig, APP_CONFIG_DIR_NAME, APP_VERSION,
    CA_NAME, CHECK_URL, CSRF_HEADER_NAME, GAME_URL, LEGACY_CA_NAME, PANEL_TITLE,
};
use crate::logging::LogRing;
use crate::platform::{
    ca_trusted, close_browser_processes_gracefully, close_panel_window,
    confirm_restart_browser_dialog, count_certs, detect_installed_browsers, detect_tun_adapter,
    disable_system_proxy, enable_system_proxy, get_auto_start, install_cert,
    is_browser_instance_running, launch_browser_process, launch_window, local_lan_ipv4s,
    open_folder, open_url, pick_browser_file_dialog, pick_folder_dialog, query_proxy_state,
    remove_certs, remove_tray, reset_system_proxy, set_auto_start, TrayAppActions,
    TrayFlyoutStats,
};
use crate::proxy::{
    empty_body, full_body, serve_data_connection, text_response, LocalHttpDispatcher, ProxyState,
    RespBody,
};
use crate::upstream::{
    detect_upstream, format_auto_detect_message, is_upstream_url_alive, pac_fallback,
    ping_cdn_latency, UpstreamDetection,
};
use crate::browser::upstream_to_pac_return;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinHandle;

pub const UI_HTML: &str = include_str!("../assets/ui.html");

const PAC_TEMPLATE: &str = r#"function FindProxyForURL(url, host) {
  if (shExpMatch(host, "prd-game-a*-granbluefantasy.akamaized.net") ||
      shExpMatch(host, "prd-game-a*-granbluefantasy-steam.akamaized.net") ||
      shExpMatch(host, "prd-game-a*-gbf.akamaized.net") ||
      host == "granbluefantasy.akamaized.net" || shExpMatch(host, "*.granbluefantasy.akamaized.net") ||
      host == "granbluefantasy-steam.akamaized.net" || shExpMatch(host, "*.granbluefantasy-steam.akamaized.net") ||
      host == "gbf.akamaized.net" || shExpMatch(host, "*.gbf.akamaized.net"))
    return "PROXY %PAC_HOST%; DIRECT";
  return "%FALLBACK%";
}
"#;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SysState {
    #[serde(rename = "certTrusted")]
    pub cert_trusted: bool,
    #[serde(rename = "oldCerts")]
    pub old_certs: usize,
    #[serde(rename = "proxyEnabled")]
    pub proxy_enabled: bool,
    #[serde(rename = "legacyPAC")]
    pub legacy_pac: bool,
    pub pac: String,
    #[serde(rename = "manualProxy")]
    pub manual_proxy: String,
    #[serde(rename = "savedUpstream")]
    pub saved_upstream: String,
    #[serde(rename = "autoStart")]
    pub auto_start: bool,
}

#[derive(Debug, Clone)]
pub struct LaunchOutcome {
    pub message: String,
    pub need_restart: bool,
    pub browser_label: String,
}

struct UpstreamRuntimeState {
    cfg: AppConfig,
    browser_info: GameBrowserInfo,
    cli_override: bool,
    upstream_source: String,
    tun_adapter: String,
    upstream_alive: bool,
    alive_checked_at: Option<Instant>,
    last_auto_detect: Option<Instant>,
}

struct CachedSys {
    sys: SysState,
    saved_pac: String,
    at: Option<Instant>,
}

struct ActiveDataListener {
    bound_addr: String,
    stop_tx: oneshot::Sender<()>,
    handle: JoinHandle<()>,
}

pub struct AppState {
    pub p: Arc<ProxyState>,
    pub pac_url: String,
    pub config_path: PathBuf,
    pub backup_path: PathBuf,
    pub logs: Arc<LogRing>,
    pub quit_notify: Notify,
    quit_once: Once,
    clean_once: Once,
    pub tray: AtomicBool,
    pub admin_addr: String,

    cfg_mu: Mutex<UpstreamRuntimeState>,
    sys_mu: Mutex<CachedSys>,
    detecting: AtomicBool,
    pub last_ping_ms: AtomicI64,
    pub last_ping_at: AtomicI64,
    sys_override: Mutex<Option<Box<dyn Fn() -> SysState + Send + Sync>>>,
    running_addr_file: Mutex<Option<PathBuf>>,
    data_listener: tokio::sync::Mutex<Option<ActiveDataListener>>,
    lan_ips_mu: Mutex<(Vec<String>, Option<Instant>)>,
    import_state: Mutex<ImportProgress>,
    import_cancel: Mutex<Option<Arc<AtomicBool>>>,
}

impl AppState {
    pub fn new(p: Arc<ProxyState>, logs: Arc<LogRing>, admin_addr: String) -> Arc<Self> {
        let cfg_dir = p
            .cert_dir
            .parent()
            .unwrap_or(&p.dir)
            .to_path_buf();
        let pac_url = format!("http://{}/proxy.pac", p.addr);
        p.set_admin_addr(&admin_addr);

        let a = Arc::new(Self {
            p,
            pac_url,
            config_path: cfg_dir.join("config.json"),
            backup_path: cfg_dir.join("proxy_backup.json"),
            logs,
            quit_notify: Notify::new(),
            quit_once: Once::new(),
            clean_once: Once::new(),
            tray: AtomicBool::new(false),
            admin_addr,
            cfg_mu: Mutex::new(UpstreamRuntimeState {
                cfg: AppConfig::with_defaults(),
                browser_info: GameBrowserInfo::default(),
                cli_override: false,
                upstream_source: String::new(),
                tun_adapter: String::new(),
                upstream_alive: false,
                alive_checked_at: None,
                last_auto_detect: None,
                }),
            sys_mu: Mutex::new(CachedSys {
                sys: SysState::default(),
                saved_pac: String::new(),
                at: None,
            }),
            detecting: AtomicBool::new(false),
            last_ping_ms: AtomicI64::new(0),
            last_ping_at: AtomicI64::new(0),
            sys_override: Mutex::new(None),
            running_addr_file: Mutex::new(None),
            data_listener: tokio::sync::Mutex::new(None),
            lan_ips_mu: Mutex::new((Vec::new(), None)),
            import_state: Mutex::new(ImportProgress::default()),
            import_cancel: Mutex::new(None),
        });
        let disp: Arc<dyn LocalHttpDispatcher> = a.clone();
        a.p.set_local_handler(disp);
        a
    }

    pub fn control_addr(&self) -> &str {
        if !self.admin_addr.is_empty() {
            &self.admin_addr
        } else {
            &self.p.addr
        }
    }

    pub fn is_dual_port(&self) -> bool {
        !self.admin_addr.is_empty()
            && !crate::config::is_self_host_port(&self.admin_addr, &self.p.addr)
    }

    pub fn config_base_dir(&self) -> PathBuf {
        self.config_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty() && d != &Path::new("."))
            .map(|d| d.to_path_buf())
            .unwrap_or_else(|| self.p.dir.clone())
    }

    pub fn local_proxy_host_port(&self) -> String {
        let Some((mut host, port)) = split_host_port(&self.p.addr) else {
            return self.p.addr.clone();
        };
        if host.is_empty() || host == "0.0.0.0" || host == "::" {
            host = "127.0.0.1".to_string();
        }
        crate::config::join_host_port(&host, &port)
    }

    pub fn local_pac_url(&self) -> String {
        format!("http://{}/proxy.pac", self.local_proxy_host_port())
    }

    fn save_config_locked(&self, cfg: &AppConfig) -> Result<(), String> {
        let b = serde_json::to_vec_pretty(cfg)
            .map_err(|e| format!("序列化配置文件失败：{}", e))?;
        crate::config::atomic_write_file(&self.config_path, &b)
            .map_err(|e| format!("保存配置文件失败（{}）：{}", self.config_path.display(), e))
    }

    fn refresh_browser_info_locked(&self, st: &mut UpstreamRuntimeState) -> GameBrowserInfo {
        let info = inspect_game_browser(
            &st.cfg.game_browser_path,
            &st.cfg.game_browser_label,
            &st.cfg.game_browser_profile_mode,
            &self.config_base_dir(),
            &self.local_pac_url(),
        );
        st.browser_info = info.clone();
        info
    }

    pub fn get_browser_info(&self) -> GameBrowserInfo {
        let g = self.cfg_mu.lock().expect("cfg_mu");
        let mut info = g.browser_info.clone();
        if info.pac_url.is_empty() {
            info.pac_url = self.local_pac_url();
        }
        if info.profile_mode.is_empty() {
            info.profile_mode = normalize_browser_profile_mode(&g.cfg.game_browser_profile_mode);
        }
        info
    }

    pub fn cached_lan_ipv4s(&self, force: bool) -> Vec<String> {
        let mut g = self.lan_ips_mu.lock().expect("lan_ips_mu");
        if !force
            && g.1
                .is_some_and(|at| at.elapsed() < Duration::from_secs(20))
        {
            return g.0.clone();
        }
        let ips = local_lan_ipv4s();
        *g = (ips.clone(), Some(Instant::now()));
        ips
    }

    pub fn get_allow_lan(&self) -> bool {
        self.cfg_mu.lock().expect("cfg_mu").cfg.allow_lan
    }

    fn spawn_data_accept_loop(
        p: Arc<ProxyState>,
        ln: tokio::net::TcpListener,
        bound_addr: String,
    ) -> ActiveDataListener {
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    res = ln.accept() => {
                        match res {
                            Ok((stream, remote)) => {
                                let p_c = Arc::clone(&p);
                                tokio::spawn(async move {
                                    serve_data_connection(p_c, stream, remote).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        ActiveDataListener {
            bound_addr,
            stop_tx,
            handle,
        }
    }

    pub async fn attach_data_listener(
        self: &Arc<Self>,
        ln: tokio::net::TcpListener,
        bound_addr: String,
    ) {
        let active = Self::spawn_data_accept_loop(Arc::clone(&self.p), ln, bound_addr);
        *self.data_listener.lock().await = Some(active);
    }

    pub async fn apply_allow_lan(self: &Arc<Self>, enable: bool) -> Result<String, String> {
        {
            let mut guard = self.data_listener.lock().await;
            if let Some(cur) = guard.take() {
                let next_bind = listen_addr_for(&self.p.addr, enable);
                if cur.bound_addr != next_bind {
                    let prev_bind = cur.bound_addr;
                    let _ = cur.stop_tx.send(());
                    let _ = cur.handle.await;

                    match tokio::net::TcpListener::bind(&next_bind).await {
                        Ok(new_ln) => {
                            *guard = Some(Self::spawn_data_accept_loop(
                                Arc::clone(&self.p),
                                new_ln,
                                next_bind,
                            ));
                        }
                        Err(e) => {
                            if let Ok(rb_ln) = tokio::net::TcpListener::bind(&prev_bind).await {
                                *guard = Some(Self::spawn_data_accept_loop(
                                    Arc::clone(&self.p),
                                    rb_ln,
                                    prev_bind,
                                ));
                            }
                            let prev_flag = self.get_allow_lan();
                            self.p.allow_lan.store(prev_flag, Ordering::Relaxed);
                            return Err(format!("切换监听地址 {} 失败：{}", next_bind, e));
                        }
                    }
                } else {
                    *guard = Some(cur);
                }
            }
        }

        self.p.allow_lan.store(enable, Ordering::Relaxed);
        let save_res = {
            let mut st = self.cfg_mu.lock().expect("cfg_mu");
            st.cfg.allow_lan = enable;
            let cfg_clone = st.cfg.clone();
            self.save_config_locked(&cfg_clone)
        };
        if let Err(e) = save_res {
            self.logs.log_line(&e);
            return Err(format!(
                "局域网共享已在本次运行中切换，但{}（重启后可能无法保留）",
                e
            ));
        }

        if enable {
            let ips = self.cached_lan_ipv4s(true);
            let port = split_host_port(&self.p.addr)
                .map(|(_, p)| p)
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| "8765".to_string());
            if let Some(ip) = ips.first() {
                return Ok(format!(
                    "已开启局域网共享：手机/iPad 可打开 http://{}:{} 进行配置（若无法连接请检查 Windows 防火墙放行）。",
                    ip, port
                ));
            }
            return Ok(format!(
                "已开启局域网共享（端口 {} 已绑定 0.0.0.0；本机控制面板仍仅限本机操作）。",
                port
            ));
        }
        Ok("已关闭局域网共享，仅限本机 127.0.0.1 访问。".to_string())
    }

    pub fn start_import_job(self: &Arc<Self>, path: String, strategy: String) -> Result<(), String> {
        {
            let mut st = self.import_state.lock().expect("import_state");
            if st.running {
                return Err("已有缓存并入任务正在进行中，请等待完成或先取消".to_string());
            }
            *st = ImportProgress {
                running: true,
                stage: "准备扫描旧缓存目录…".to_string(),
                ..Default::default()
            };
        }
        let cancel_flag = Arc::new(AtomicBool::new(false));
        *self.import_cancel.lock().expect("import_cancel") = Some(Arc::clone(&cancel_flag));

        let a = Arc::clone(self);
        std::thread::spawn(move || {
            let store = Arc::clone(&a.p.store);
            let res = merge_cache_from(
                &store,
                &cancel_flag,
                &path,
                &strategy,
                Some(|prog: &ImportProgress| {
                    *a.import_state.lock().expect("import_state") = prog.clone();
                }),
            );
            *a.import_cancel.lock().expect("import_cancel") = None;
            let mut st = a.import_state.lock().expect("import_state");
            match res {
                Err(e) => {
                    st.running = false;
                    st.done = true;
                    st.error = e.clone();
                    st.stage = "并入失败".to_string();
                    drop(st);
                    a.logs.log_line(format!("操作失败（cache-import-merge）：{}", e));
                }
                Ok(r) => {
                    st.running = false;
                    st.done = true;
                    st.cancelled = r.cancelled;
                    st.added = r.added;
                    st.updated = r.updated;
                    st.skipped = r.skipped;
                    st.invalid = r.invalid;
                    st.copied_bytes = r.copied_bytes;
                    st.stage = if r.cancelled {
                        "已取消".to_string()
                    } else {
                        "并入完成".to_string()
                    };
                    let msg = r.message.clone();
                    st.result = Some(r);
                    drop(st);
                    if !msg.is_empty() {
                        a.logs.log_line(&msg);
                    }
                }
            }
        });
        Ok(())
    }

    pub fn get_import_progress(&self) -> ImportProgress {
        self.import_state.lock().expect("import_state").clone()
    }

    pub fn cancel_import_job(&self) -> bool {
        let running = self.import_state.lock().expect("import_state").running;
        if !running {
            return false;
        }
        if let Some(ref flag) = *self.import_cancel.lock().expect("import_cancel") {
            flag.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    pub fn has_valid_game_browser(&self) -> bool {
        let info = self.get_browser_info();
        info.configured && info.error.is_empty() && !info.target_exe.is_empty()
    }

    pub fn get_access_mode(&self, sys: &SysState) -> &'static str {
        if sys.proxy_enabled {
            return "system";
        }
        let g = self.cfg_mu.lock().expect("cfg_mu");
        let m = normalize_access_mode(&g.cfg.access_mode);
        if m.is_empty() {
            "isolated"
        } else {
            m
        }
    }

    pub fn get_upstream_mode(&self) -> String {
        let g = self.cfg_mu.lock().expect("cfg_mu");
        if g.cfg.upstream_mode.is_empty() {
            "auto".to_string()
        } else {
            g.cfg.upstream_mode.clone()
        }
    }

    pub fn upstream_snapshot(&self) -> (String, String, String, bool) {
        let g = self.cfg_mu.lock().expect("cfg_mu");
        let mode = if g.cfg.upstream_mode.is_empty() {
            "auto".to_string()
        } else {
            g.cfg.upstream_mode.clone()
        };
        (
            mode,
            g.upstream_source.clone(),
            g.tun_adapter.clone(),
            g.upstream_alive,
        )
    }

    pub fn upstream_label(&self) -> String {
        let up = self.p.get_upstream();
        if !up.is_empty() {
            return up;
        }
        let (_, _, tun, _) = self.upstream_snapshot();
        if !tun.is_empty() {
            format!("TUN / 加速器透明通道 ({})", tun)
        } else {
            "直连回源（未检测到本地代理）".to_string()
        }
    }

    fn apply_detection_locked(&self, st: &mut UpstreamRuntimeState, det: UpstreamDetection) {
        let _ = self.p.set_upstream(&det.proxy);
        st.cfg.upstream_mode = "auto".to_string();
        st.cfg.upstream_proxy = det.proxy;
        st.upstream_source = det.source;
        st.upstream_alive = det.alive;
        st.tun_adapter = det.tun;
        let now = Instant::now();
        st.last_auto_detect = Some(now);
        st.alive_checked_at = Some(now);
    }

    pub fn finish_proxy_enable(&self) -> Result<String, String> {
        let save_res = {
            let mut st = self.cfg_mu.lock().expect("cfg_mu");
            st.cfg.access_mode = "system".to_string();
            let cfg = st.cfg.clone();
            self.save_config_locked(&cfg)
        };
        let up_label = self.upstream_label();
        if let Err(e) = save_res {
            let warn = format!(
                "已开启系统代理接管（{}），但{}（重启后可能无法保留模式设置）",
                self.p.addr, e
            );
            self.logs.log_line(&warn);
            return Err(warn);
        }
        Ok(format!(
            "已开启系统代理接管（{}）：静态资源本地缓存，游戏数据及其他软件走 {}。",
            self.p.addr, up_label
        ))
    }

    pub fn invalidate_system(&self) {
        let mut g = self.sys_mu.lock().expect("sys_mu");
        g.at = None;
    }

    pub fn set_sys_override<F>(&self, f: F)
    where
        F: Fn() -> SysState + Send + Sync + 'static,
    {
        *self.sys_override.lock().expect("sys_override") = Some(Box::new(f));
        self.invalidate_system();
    }

    fn read_sys_state_raw(&self) -> (SysState, String) {
        if let Some(ref f) = *self.sys_override.lock().expect("sys_override") {
            return (f(), String::new());
        }
        let (pac, manual_proxy, proxy_enabled, legacy_pac, saved_upstream, saved_pac) =
            query_proxy_state(&self.p.addr, &self.pac_url, &self.backup_path);
        let leaf_der = self
            .p
            .ca
            .leaf_for_host("prd-game-a-granbluefantasy.akamaized.net")
            .ok()
            .and_then(|ck| ck.cert.first().map(|c| c.as_ref().to_vec()));
        let cert_trusted = ca_trusted(&self.p.ca.ca_der, leaf_der.as_deref());
        let old_certs = count_certs(|der| is_old_ca_der(&self.p.ca.ca_der, der));
        let auto_start = get_auto_start();
        (
            SysState {
                cert_trusted,
                old_certs,
                proxy_enabled,
                legacy_pac,
                pac,
                manual_proxy,
                saved_upstream,
                auto_start,
            },
            saved_pac,
        )
    }

    pub fn system_state(&self) -> SysState {
        let mut g = self.sys_mu.lock().expect("sys_mu");
        let stale = g
            .at
            .map(|t| t.elapsed() > Duration::from_secs(3))
            .unwrap_or(true);
        if stale {
            let (sys, saved_pac) = self.read_sys_state_raw();
            g.sys = sys;
            g.saved_pac = saved_pac;
            g.at = Some(Instant::now());
        }
        g.sys.clone()
    }

    pub async fn init_upstream(&self, cli_set: bool, cli_val: &str) {
        let (mode, prev_proxy) = {
            let mut st = self.cfg_mu.lock().expect("cfg_mu");
            if let Ok(b) = fs::read(&self.config_path) {
                if let Ok(loaded) = serde_json::from_slice::<AppConfig>(&b) {
                    if !loaded.upstream_mode.is_empty() {
                        st.cfg.upstream_mode = loaded.upstream_mode;
                    }
                    if !loaded.upstream_proxy.is_empty() {
                        st.cfg.upstream_proxy = loaded.upstream_proxy;
                    }
                    st.cfg.allow_lan = loaded.allow_lan;
                    self.p.allow_lan.store(loaded.allow_lan, Ordering::Relaxed);
                    st.cfg.cache_dir = loaded.cache_dir.trim().to_string();
                    st.cfg.game_browser_path = loaded.game_browser_path.trim().to_string();
                    st.cfg.game_browser_label = loaded.game_browser_label.trim().to_string();
                    st.cfg.game_browser_profile_mode =
                        normalize_browser_profile_mode(&loaded.game_browser_profile_mode);
                    st.cfg.access_mode = normalize_access_mode(&loaded.access_mode).to_string();
                    if st.cfg.access_mode.is_empty() {
                        st.cfg.access_mode = "isolated".to_string();
                    }
                    if !st.cfg.cache_dir.is_empty() {
                        if let Err(e) = self.p.set_cache_root(&st.cfg.cache_dir) {
                            self.logs.log_line(format!(
                                "加载自定义缓存目录 {} 失败，回退默认目录：{}",
                                st.cfg.cache_dir, e
                            ));
                            st.cfg.cache_dir.clear();
                        }
                    }
                }
            }
            self.refresh_browser_info_locked(&mut st);

            if cli_set {
                st.cli_override = true;
                if let Err(e) = self.p.set_upstream(cli_val) {
                    self.logs
                        .log_line(format!("命令行上游代理参数无效（{}），回退到直连", e));
                    let _ = self.p.set_upstream("");
                    st.cfg.upstream_mode = "direct".to_string();
                    st.cfg.upstream_proxy.clear();
                    st.upstream_source = "手动直连".to_string();
                    st.upstream_alive = false;
                } else if self.p.get_upstream().is_empty() {
                    st.cfg.upstream_mode = "direct".to_string();
                    st.cfg.upstream_proxy.clear();
                    st.upstream_source = "命令行直连".to_string();
                    st.upstream_alive = false;
                } else {
                    st.cfg.upstream_mode = "custom".to_string();
                    st.cfg.upstream_proxy = self.p.get_upstream();
                    st.upstream_source = "命令行参数".to_string();
                    st.upstream_alive = true;
                }
                st.tun_adapter = detect_tun_adapter();
                st.alive_checked_at = Some(Instant::now());
                return;
            }

            let m = if st.cfg.upstream_mode.is_empty() {
                st.cfg.upstream_mode = "auto".to_string();
                "auto".to_string()
            } else {
                st.cfg.upstream_mode.clone()
            };
            (m, st.cfg.upstream_proxy.clone())
        };

        let (sys, saved_pac) = self.read_sys_state_raw();

        match mode.as_str() {
            "direct" => {
                let _ = self.p.set_upstream("");
                let tun = detect_tun_adapter();
                let mut st = self.cfg_mu.lock().expect("cfg_mu");
                st.upstream_source = "手动直连".to_string();
                st.upstream_alive = false;
                st.tun_adapter = tun;
                st.alive_checked_at = Some(Instant::now());
            }
            "custom" => {
                let valid = {
                    let st = self.cfg_mu.lock().expect("cfg_mu");
                    self.p.set_upstream(&st.cfg.upstream_proxy).is_ok()
                        && !self.p.get_upstream().is_empty()
                };
                if !valid {
                    let det = detect_upstream(
                        &self.p.addr,
                        &self.pac_url,
                        &sys.manual_proxy,
                        sys.proxy_enabled,
                        &sys.pac,
                        &sys.saved_upstream,
                        &saved_pac,
                        &prev_proxy,
                        &[],
                    )
                    .await;
                    let mut st = self.cfg_mu.lock().expect("cfg_mu");
                    self.apply_detection_locked(&mut st, det);
                    let cfg_clone = st.cfg.clone();
                    if let Err(e) = self.save_config_locked(&cfg_clone) {
                        self.logs.log_line(format!("警告：{}", e));
                    }
                } else {
                    let up = self.p.get_upstream();
                    let alive = is_upstream_url_alive(&up, Duration::from_millis(150)).await;
                    let tun = detect_tun_adapter();
                    let mut st = self.cfg_mu.lock().expect("cfg_mu");
                    st.cfg.upstream_proxy = up;
                    st.upstream_source = "手动指定".to_string();
                    st.upstream_alive = alive;
                    st.tun_adapter = tun;
                    st.alive_checked_at = Some(Instant::now());
                }
            }
            _ => {
                let det = detect_upstream(
                    &self.p.addr,
                    &self.pac_url,
                    &sys.manual_proxy,
                    sys.proxy_enabled,
                    &sys.pac,
                    &sys.saved_upstream,
                    &saved_pac,
                    &prev_proxy,
                    &[],
                )
                .await;
                let mut st = self.cfg_mu.lock().expect("cfg_mu");
                self.apply_detection_locked(&mut st, det);
                let cfg_clone = st.cfg.clone();
                if let Err(e) = self.save_config_locked(&cfg_clone) {
                    self.logs.log_line(format!("警告：{}", e));
                }
            }
        }

        if cfg!(windows) && sys.legacy_pac {
            self.logs.log_line(format!(
                "检测到旧版系统 PAC 残留，正在迁移为手动代理串联模式（{} -> {}）",
                self.p.addr,
                self.upstream_label()
            ));
            if let Err(e) = enable_system_proxy(&self.p.addr, &self.pac_url, &self.backup_path) {
                self.logs.log_line(format!("迁移旧版 PAC 失败：{}", e));
            }
        }
    }

    pub async fn run_auto_detect_with_hint(&self, raw_hint: &str) -> String {
        match self.run_auto_detect_with_hint_checked(raw_hint).await {
            Ok(msg) => msg,
            Err(e) => e,
        }
    }

    async fn run_auto_detect_with_hint_checked(&self, raw_hint: &str) -> Result<String, String> {
        self.invalidate_system();
        let (sys, saved_pac) = self.read_sys_state_raw();
        let mut prev = { self.cfg_mu.lock().expect("cfg_mu").cfg.upstream_proxy.clone() };
        if !raw_hint.trim().is_empty() {
            if let Ok(Some(u)) = crate::upstream::normalize_upstream_url(raw_hint) {
                if !crate::config::is_self_host_port(&u.host_port, &self.p.addr) {
                    prev = u.raw;
                }
            }
        }
        let det = detect_upstream(
            &self.p.addr,
            &self.pac_url,
            &sys.manual_proxy,
            sys.proxy_enabled,
            &sys.pac,
            &sys.saved_upstream,
            &saved_pac,
            &prev,
            &[],
        )
        .await;
        let msg = format_auto_detect_message(&det);
        let save_res = {
            let mut st = self.cfg_mu.lock().expect("cfg_mu");
            st.cli_override = false;
            self.apply_detection_locked(&mut st, det);
            let cfg_clone = st.cfg.clone();
            self.save_config_locked(&cfg_clone)
        };
        if let Err(e) = save_res {
            self.logs.log_line(&e);
            return Err(format!(
                "{}（注意：{}，重启后可能恢复旧配置）",
                msg, e
            ));
        }
        Ok(msg)
    }

    fn auto_sync_upstream(self: &Arc<Self>, sys: SysState) {
        let (cli, mode, cur_proxy, last_auto, last_alive) = {
            let st = self.cfg_mu.lock().expect("cfg_mu");
            let m = if st.cfg.upstream_mode.is_empty() {
                "auto".to_string()
            } else {
                st.cfg.upstream_mode.clone()
            };
            (
                st.cli_override,
                m,
                st.cfg.upstream_proxy.clone(),
                st.last_auto_detect,
                st.alive_checked_at,
            )
        };
        if cli {
            return;
        }
        if mode != "auto" {
            if mode == "custom"
                && !cur_proxy.is_empty()
                && last_alive.is_none_or(|t| t.elapsed() > Duration::from_secs(4))
                && self
                    .detecting
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                let a = Arc::clone(self);
                tokio::spawn(async move {
                    let alive = is_upstream_url_alive(&cur_proxy, Duration::from_millis(120)).await;
                    let tun = detect_tun_adapter();
                    let mut st = a.cfg_mu.lock().expect("cfg_mu");
                    if st.cfg.upstream_mode == "custom" && st.cfg.upstream_proxy == cur_proxy {
                        st.upstream_alive = alive;
                        st.tun_adapter = tun;
                        st.alive_checked_at = Some(Instant::now());
                    }
                    a.detecting.store(false, Ordering::Release);
                });
            }
            return;
        }

        if last_auto.is_some_and(|t| t.elapsed() <= Duration::from_secs(8)) {
            return;
        }
        if self
            .detecting
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let a = Arc::clone(self);
        tokio::spawn(async move {
            let cur = a.p.get_upstream();
            if !cur.is_empty() && is_upstream_url_alive(&cur, Duration::from_millis(120)).await {
                let tun = detect_tun_adapter();
                let mut st = a.cfg_mu.lock().expect("cfg_mu");
                if st.cfg.upstream_mode == "auto" && !st.cli_override && a.p.get_upstream() == cur {
                    let now = Instant::now();
                    st.upstream_alive = true;
                    st.alive_checked_at = Some(now);
                    st.last_auto_detect = Some(now);
                    st.tun_adapter = tun;
                }
                a.detecting.store(false, Ordering::Release);
                return;
            }

            let saved_pac = a.sys_mu.lock().expect("sys_mu").saved_pac.clone();
            let det = detect_upstream(
                &a.p.addr,
                &a.pac_url,
                &sys.manual_proxy,
                sys.proxy_enabled,
                &sys.pac,
                &sys.saved_upstream,
                &saved_pac,
                "",
                &[],
            )
            .await;
            let mut st = a.cfg_mu.lock().expect("cfg_mu");
            if st.cfg.upstream_mode == "auto" && !st.cli_override {
                let prev_tun = st.tun_adapter.clone();
                let prev_proxy = st.cfg.upstream_proxy.clone();
                let new_proxy = det.proxy.clone();
                let new_src = det.source.clone();
                let new_tun = det.tun.clone();
                a.apply_detection_locked(&mut st, det);
                let cfg_clone = st.cfg.clone();
                if let Err(e) = a.save_config_locked(&cfg_clone) {
                    a.logs.log_line(format!("警告：{}", e));
                }
                if new_proxy != prev_proxy || new_tun != prev_tun {
                    if !new_proxy.is_empty() {
                        a.logs.log_line(format!("已自动切换上游代理通道：{}（{}）", new_proxy, new_src));
                    } else if !new_tun.is_empty() {
                        a.logs.log_line(format!("已自动切换为 TUN / 加速器直连通道：{}", new_tun));
                    } else if !prev_proxy.is_empty() {
                        a.logs.log_line(format!("原上游代理 {} 已关闭，已自动切回直连模式", prev_proxy));
                    }
                }
            }
            a.detecting.store(false, Ordering::Release);
        });
    }

    pub fn pac_fallback_addr(&self) -> String {
        let up = self.p.get_upstream();
        if !up.is_empty() {
            return upstream_to_pac_return(&up);
        }
        if self.get_upstream_mode() == "direct" {
            return "DIRECT".to_string();
        }
        let (_, mut manual, _, _, _, _) =
            query_proxy_state(&self.p.addr, &self.pac_url, &self.backup_path);
        if crate::platform::is_proxy_server_self(&manual, &self.p.addr) {
            manual = crate::platform::saved_backup_server(&self.backup_path, &self.p.addr);
        }
        if !manual.is_empty() && !crate::platform::is_proxy_server_self(&manual, &self.p.addr) {
            return pac_fallback(&manual);
        }
        "DIRECT".to_string()
    }

    pub async fn apply_upstream_config(&self, mode: &str, raw_proxy: &str) -> Result<String, String> {
        let m = mode.trim().to_ascii_lowercase();
        let m = if m.is_empty() { "custom" } else { m.as_str() };
        match m {
            "direct" => {
                self.p.set_upstream("")?;
                let tun = detect_tun_adapter();
                let save_res = {
                    let mut st = self.cfg_mu.lock().expect("cfg_mu");
                    st.cli_override = false;
                    st.cfg.upstream_mode = "direct".to_string();
                    st.upstream_source = "手动直连".to_string();
                    st.upstream_alive = false;
                    st.tun_adapter = tun;
                    st.alive_checked_at = Some(Instant::now());
                    let cfg = st.cfg.clone();
                    self.save_config_locked(&cfg)
                };
                if let Err(e) = save_res {
                    self.logs.log_line(&e);
                    return Err(format!(
                        "上游回源已在本次运行中切换为直连，但{}（重启后将恢复旧配置）",
                        e
                    ));
                }
                Ok("已切换为直连回源模式（不再走代理节点）。".to_string())
            }
            "custom" => {
                if raw_proxy.trim().is_empty() {
                    return Err("请输入上游代理地址（例如 127.0.0.1:7890 或 socks5://127.0.0.1:10808）".to_string());
                }
                self.p.set_upstream(raw_proxy)?;
                let up = self.p.get_upstream();
                if up.is_empty() {
                    return Err("自定义模式请填写有效的代理端口（如需直连请选择直连模式）".to_string());
                }
                let alive = is_upstream_url_alive(&up, Duration::from_millis(150)).await;
                let tun = detect_tun_adapter();
                let save_res = {
                    let mut st = self.cfg_mu.lock().expect("cfg_mu");
                    st.cli_override = false;
                    st.cfg.upstream_mode = "custom".to_string();
                    st.cfg.upstream_proxy = up.clone();
                    st.upstream_source = "手动指定".to_string();
                    st.upstream_alive = alive;
                    st.tun_adapter = tun;
                    st.alive_checked_at = Some(Instant::now());
                    let cfg = st.cfg.clone();
                    self.save_config_locked(&cfg)
                };
                if let Err(e) = save_res {
                    self.logs.log_line(&e);
                    return Err(format!(
                        "上游回源已在本次运行中切换为 {}，但{}（重启后将恢复旧配置）",
                        up, e
                    ));
                }
                if !alive {
                    Ok(format!(
                        "已设定上游代理节点：{}（注意：该端口当前未响应，请确认代理软件已启动）",
                        up
                    ))
                } else {
                    Ok(format!("已设定上游代理节点：{}", up))
                }
            }
            "auto" => self.run_auto_detect_with_hint_checked(raw_proxy).await,
            other => Err(format!("未知上游模式：{}", other)),
        }
    }

    pub fn apply_game_browser(
        &self,
        raw_path: &str,
        raw_label: &str,
        raw_profile_mode: &str,
        keep_path: bool,
    ) -> Result<(GameBrowserInfo, String), (GameBrowserInfo, String)> {
        let (cur_path, cur_label, cur_mode) = {
            let st = self.cfg_mu.lock().expect("cfg_mu");
            (
                st.cfg.game_browser_path.clone(),
                st.cfg.game_browser_label.clone(),
                normalize_browser_profile_mode(&st.cfg.game_browser_profile_mode),
            )
        };
        let path_to_use = if keep_path { cur_path } else { raw_path.to_string() };
        let label_to_use = if keep_path { cur_label } else { raw_label.to_string() };
        let next_mode = if raw_profile_mode.trim().is_empty() {
            cur_mode
        } else {
            normalize_browser_profile_mode(raw_profile_mode)
        };

        let trimmed = path_to_use.trim();
        if trimmed.is_empty() {
            let (info, save_res) = {
                let mut st = self.cfg_mu.lock().expect("cfg_mu");
                st.cfg.game_browser_path.clear();
                st.cfg.game_browser_label.clear();
                st.cfg.game_browser_profile_mode = next_mode.clone();
                let info = self.refresh_browser_info_locked(&mut st);
                let cfg = st.cfg.clone();
                let save_res = self.save_config_locked(&cfg);
                (info, save_res)
            };
            if let Err(e) = save_res {
                self.logs.log_line(&e);
                return Err((
                    info,
                    format!("本次运行已更新浏览器选择，但{}（重启后将恢复旧配置）", e),
                ));
            }
            let msg = if keep_path {
                let mode_txt = if next_mode == BROWSER_PROFILE_MODE_ISOLATED {
                    "独立空白配置（可与主浏览器双开）"
                } else {
                    "保留原浏览器配置（登录态/扩展）"
                };
                format!("已切换默认启动策略为「{}」（尚未选定具体浏览器）", mode_txt)
            } else {
                "已恢复使用系统默认浏览器启动游戏".to_string()
            };
            return Ok((info, msg));
        }

        let info = inspect_game_browser(
            trimmed,
            &label_to_use,
            &next_mode,
            &self.config_base_dir(),
            &self.local_pac_url(),
        );
        if !info.error.is_empty() {
            let err_str = info.error.clone();
            return Err((info, err_str));
        }

        let mut disabled_proxy = false;
        if self.system_state().proxy_enabled
            && disable_system_proxy(
                &self.p.addr,
                &self.pac_url,
                &self.backup_path,
                &self.p.get_upstream(),
            )
            .is_ok()
        {
            disabled_proxy = true;
        }

        let save_res = {
            let mut st = self.cfg_mu.lock().expect("cfg_mu");
            st.cfg.game_browser_path = info.path.clone();
            st.cfg.game_browser_label = info.label.clone();
            st.cfg.game_browser_profile_mode = info.profile_mode.clone();
            st.cfg.access_mode = "isolated".to_string();
            st.browser_info = info.clone();
            let cfg = st.cfg.clone();
            self.save_config_locked(&cfg)
        };
        if let Err(e) = save_res {
            self.logs.log_line(&e);
            return Err((
                info,
                format!("本次运行已更新浏览器选择，但{}（重启后将恢复旧配置）", e),
            ));
        }

        let mut mode_desc = "保留原浏览器配置与登录态，关闭浏览器后自动清除加速参数".to_string();
        if info.has_custom_dir {
            mode_desc = "沿用快捷方式自带 --user-data-dir 与登录态，关闭后自动清除加速参数".to_string();
        } else if info.profile_mode == BROWSER_PROFILE_MODE_ISOLATED {
            mode_desc = "独立空白配置目录（不冲突可双开），可在浏览器页随时清理".to_string();
        }
        if disabled_proxy {
            mode_desc.push_str("；已自动关闭系统代理接管");
        }
        let msg = format!("已选定独立加速浏览器：{}（{}）", info.label, mode_desc);
        Ok((info, msg))
    }

    pub fn launch_game_browser(
        &self,
        target_url: &str,
        force_target_url: bool,
        restart_browser: bool,
    ) -> Result<LaunchOutcome, String> {
        let (raw_path, raw_label, prof_mode) = {
            let st = self.cfg_mu.lock().expect("cfg_mu");
            (
                st.cfg.game_browser_path.clone(),
                st.cfg.game_browser_label.clone(),
                normalize_browser_profile_mode(&st.cfg.game_browser_profile_mode),
            )
        };
        if raw_path.trim().is_empty() {
            return Err("未配置独立加速浏览器".to_string());
        }
        let pac_url = self.local_pac_url();
        let info = inspect_game_browser(
            &raw_path,
            &raw_label,
            &prof_mode,
            &self.config_base_dir(),
            &pac_url,
        );
        {
            let mut st = self.cfg_mu.lock().expect("cfg_mu");
            if st.cfg.game_browser_path.eq_ignore_ascii_case(&raw_path) {
                st.browser_info = info.clone();
            }
        }
        if !info.error.is_empty() {
            return Err(info.error);
        }

        let (explicit_dir, check_conflict) = if info.has_custom_dir {
            (
                crate::browser::extract_user_data_dir_from_args(&info.raw_args),
                true,
            )
        } else if info.profile_mode == crate::browser::BROWSER_PROFILE_MODE_ORIGINAL {
            (String::new(), true)
        } else {
            (String::new(), false)
        };

        if check_conflict && is_browser_instance_running(&info.target_exe, &explicit_dir) {
            if !restart_browser {
                return Ok(LaunchOutcome {
                    need_restart: true,
                    browser_label: info.label.clone(),
                    message: format!(
                        "检测到「{}」当前正在运行（含后台进程）。保留原配置加速启动需先关闭它的旧进程，这样 --proxy-pac-url 才会生效；关闭浏览器后该参数会自动清除。",
                        info.label
                    ),
                });
            }
            close_browser_processes_gracefully(&info.target_exe, &explicit_dir)?;
        }

        let (args, has_custom_profile) = crate::browser::build_browser_launch_args(
            &info.target_exe,
            &info.raw_args,
            &pac_url,
            &info.profile_dir,
            target_url,
            force_target_url,
            &info.profile_mode,
        )?;
        if !has_custom_profile
            && info.profile_mode == BROWSER_PROFILE_MODE_ISOLATED
            && !info.profile_dir.is_empty()
        {
            fs::create_dir_all(&info.profile_dir)
                .map_err(|e| format!("创建浏览器独立配置目录失败：{}", e))?;
        }
        launch_browser_process(&info.target_exe, &args, &info.work_dir)?;

        let prof_tag = if has_custom_profile {
            "快捷方式原配置目录"
        } else if info.profile_mode == BROWSER_PROFILE_MODE_ISOLATED {
            "独立空白配置目录"
        } else {
            "保留原浏览器配置/登录态"
        };
        let action_desc = if force_target_url {
            "已在独立加速浏览器中打开连通检测页"
        } else {
            "已在独立加速浏览器中打开游戏"
        };
        Ok(LaunchOutcome {
            need_restart: false,
            browser_label: info.label.clone(),
            message: format!("{}：{}（{} · 参数随窗口关闭自动失效）", action_desc, info.label, prof_tag),
        })
    }

    pub fn launch_game(&self, restart_browser: bool) -> Result<LaunchOutcome, String> {
        let sys = self.system_state();
        let mode = self.get_access_mode(&sys);
        if mode == "isolated" {
            if !self.has_valid_game_browser() {
                return Err("当前为独立浏览器模式，但尚未选定浏览器；请前往「浏览器」页选择浏览器或快捷方式".to_string());
            }
            return self.launch_game_browser(GAME_URL, false, restart_browser);
        }
        open_url(GAME_URL)?;
        Ok(LaunchOutcome {
            need_restart: false,
            browser_label: String::new(),
            message: "已在系统默认浏览器打开碧蓝幻想（系统代理模式）。".to_string(),
        })
    }

    pub fn show_window(&self) {
        let url = format!("http://{}/", self.control_addr());
        if let Err(e) = launch_window(&url) {
            self.logs.log_line(format!("无法打开窗口：{}", e));
        }
    }

    pub fn exit(&self) {
        self.quit_once.call_once(|| {
            self.quit_notify.notify_waiters();
        });
    }

    pub fn set_running_addr_file(&self, path: PathBuf) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&path, self.control_addr().as_bytes());
        *self.running_addr_file.lock().expect("running_addr_file") = Some(path);
    }

    pub fn cleanup_on_exit(&self) {
        self.clean_once.call_once(|| {
            if let Some(path) = self.running_addr_file.lock().ok().and_then(|mut g| g.take()) {
                if let Ok(cur) = fs::read_to_string(&path) {
                    if cur.trim() == self.control_addr() {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
            self.p.store.flush_meta_index();
            close_panel_window(PANEL_TITLE);
            if let Err(e) = disable_system_proxy(
                &self.p.addr,
                &self.pac_url,
                &self.backup_path,
                &self.p.get_upstream(),
            ) {
                self.logs.log_line(format!("退出还原系统代理失败：{}", e));
            }
            remove_tray();
        });
    }

    pub fn trusted_for(&self, req: &Request<Incoming>, expect_addr: &str) -> bool {
        let Some((_, port)) = split_host_port(expect_addr) else {
            return false;
        };
        let host = req
            .headers()
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let valid_host = host == expect_addr
            || host == format!("127.0.0.1:{}", port)
            || host == format!("localhost:{}", port);
        if !valid_host {
            return false;
        }
        if *req.method() == Method::GET {
            return true;
        }
        req.headers()
            .get(CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            == Some("1")
    }

    pub fn status_json(&self) -> serde_json::Value {
        let sys = self.system_state();
        let (mode, up_src, tun, up_alive) = self.upstream_snapshot();
        let (ram_items, ram_bytes, ram_max_bytes) = self.p.store.ram.stats();
        let access_mode = self.get_access_mode(&sys);
        let browser = self.get_browser_info();
        let cert_path = self.p.cert_dir.join("ca.crt").to_string_lossy().into_owned();
        let cache_dir = self.p.store.get_cache_root().to_string_lossy().into_owned();
        let def_cache = self.p.store.default_root.to_string_lossy().into_owned();

        #[derive(Serialize)]
        struct StatusPayload<'a> {
            version: &'a str,
            addr: &'a str,
            #[serde(rename = "adminAddr")]
            admin_addr: &'a str,
            #[serde(rename = "dualPort")]
            dual_port: bool,
            #[serde(rename = "tlsSessionCache")]
            tls_session_cache: bool,
            #[serde(rename = "pacURL")]
            pac_url: &'a str,
            windows: bool,
            #[serde(rename = "certPath")]
            cert_path: String,
            #[serde(rename = "cacheDir")]
            cache_dir: String,
            #[serde(rename = "defaultCacheDir")]
            default_cache_dir: String,
            #[serde(rename = "autoStart")]
            auto_start: bool,
            tray: bool,
            #[serde(rename = "checkURL")]
            check_url: &'a str,
            #[serde(rename = "checkedAt")]
            checked_at: i64,
            hits: i64,
            #[serde(rename = "hits304")]
            hits_304: i64,
            #[serde(rename = "ramHits")]
            ram_hits: i64,
            #[serde(rename = "ramItems")]
            ram_items: usize,
            #[serde(rename = "ramBytes")]
            ram_bytes: i64,
            #[serde(rename = "ramMaxBytes")]
            ram_max_bytes: i64,
            #[serde(rename = "metaIndexReady")]
            meta_index_ready: bool,
            misses: i64,
            merged: i64,
            revalidated: i64,
            errors: i64,
            passthrough: i64,
            #[serde(rename = "servedBytes")]
            served_bytes: i64,
            #[serde(rename = "cachedFiles")]
            cached_files: i64,
            #[serde(rename = "cachedBytes")]
            cached_bytes: i64,
            #[serde(rename = "upstreamMode")]
            upstream_mode: String,
            #[serde(rename = "upstreamProxy")]
            upstream_proxy: String,
            #[serde(rename = "upstreamSource")]
            upstream_source: String,
            #[serde(rename = "upstreamAlive")]
            upstream_alive: bool,
            #[serde(rename = "tunAdapter")]
            tun_adapter: String,
            #[serde(rename = "allowLAN")]
            allow_lan: bool,
            #[serde(rename = "lanIPs")]
            lan_ips: Vec<String>,
            #[serde(rename = "lastPingMs")]
            last_ping_ms: i64,
            #[serde(rename = "accessMode")]
            access_mode: &'a str,
            #[serde(rename = "gameBrowser")]
            game_browser: GameBrowserInfo,
            system: SysState,
            events: Vec<crate::cache::AssetEvent>,
            logs: Vec<String>,
        }

        serde_json::to_value(StatusPayload {
            version: APP_VERSION,
            addr: &self.p.addr,
            admin_addr: self.control_addr(),
            dual_port: self.is_dual_port(),
            tls_session_cache: true,
            pac_url: &self.pac_url,
            windows: cfg!(windows),
            cert_path,
            cache_dir,
            default_cache_dir: def_cache,
            auto_start: sys.auto_start,
            tray: self.tray.load(Ordering::Relaxed),
            check_url: CHECK_URL,
            checked_at: self.p.checked_at.load(Ordering::Relaxed),
            hits: self.p.hits.load(Ordering::Relaxed),
            hits_304: self.p.hits_304.load(Ordering::Relaxed),
            ram_hits: self.p.ram_hits.load(Ordering::Relaxed),
            ram_items,
            ram_bytes,
            ram_max_bytes,
            meta_index_ready: self.p.store.meta_idx_ready.load(Ordering::Relaxed),
            misses: self.p.misses.load(Ordering::Relaxed),
            merged: self.p.merged.load(Ordering::Relaxed),
            revalidated: self.p.revalidated.load(Ordering::Relaxed),
            errors: self.p.errors.load(Ordering::Relaxed),
            passthrough: self.p.passthrough.load(Ordering::Relaxed),
            served_bytes: self.p.served_bytes.load(Ordering::Relaxed),
            cached_files: self.p.store.cached_files.load(Ordering::Relaxed),
            cached_bytes: self.p.store.cached_bytes.load(Ordering::Relaxed),
            upstream_mode: mode,
            upstream_proxy: self.p.get_upstream(),
            upstream_source: up_src,
            upstream_alive: up_alive,
            tun_adapter: tun,
            allow_lan: self.p.allow_lan.load(Ordering::Relaxed),
            lan_ips: self.cached_lan_ipv4s(false),
            last_ping_ms: self.last_ping_ms.load(Ordering::Relaxed),
            access_mode,
            game_browser: browser,
            system: sys,
            events: self.p.events.snapshot(),
            logs: self.logs.snapshot(),
        })
        .unwrap_or_default()
    }

    pub async fn handle_admin_request(
        self: &Arc<Self>,
        req: Request<Incoming>,
        remote: SocketAddr,
    ) -> Response<RespBody> {
        let (loopback, _) = crate::config::classify_socket_addr(remote);
        if !loopback || !self.trusted_for(&req, self.control_addr()) {
            return text_response(StatusCode::FORBIDDEN, "forbidden");
        }
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or("").to_string();
        let method = req.method().clone();

        if method == Method::GET {
            match path.as_str() {
                "/" => {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("Content-Type", "text/html; charset=utf-8")
                        .header("Cache-Control", "no-store")
                        .header("X-Frame-Options", "DENY")
                        .body(full_body(UI_HTML))
                        .unwrap();
                }
                "/api/status" => {
                    let sys = self.system_state();
                    self.auto_sync_upstream(sys);
                    return json_response(&self.status_json());
                }
                "/api/browsers" => {
                    return json_response(&serde_json::json!({
                        "detected": detect_installed_browsers(),
                        "selected": self.get_browser_info(),
                    }));
                }
                "/api/usage" => {
                    if self.p.store.meta_idx_ready.load(Ordering::Relaxed) && !query.contains("rescan=1") {
                        return json_response(&serde_json::json!({
                            "files": self.p.store.cached_files.load(Ordering::Relaxed),
                            "bytes": self.p.store.cached_bytes.load(Ordering::Relaxed),
                        }));
                    }
                    let store = Arc::clone(&self.p.store);
                    let (files, bytes) =
                        tokio::task::spawn_blocking(move || store.scan_cache_usage())
                            .await
                            .unwrap_or((0, 0));
                    return json_response(&serde_json::json!({ "files": files, "bytes": bytes }));
                }
                "/api/cache-breakdown" => {
                    let store = Arc::clone(&self.p.store);
                    let rep = tokio::task::spawn_blocking(move || store.cache_breakdown())
                        .await
                        .unwrap();
                    return json_response(&rep);
                }
                "/api/cache-detect-old" => {
                    let store = Arc::clone(&self.p.store);
                    let app_dir = self.p.dir.clone();
                    let list = tokio::task::spawn_blocking(move || {
                        detect_old_cache_dirs(&store, &app_dir)
                    })
                    .await
                    .unwrap_or_default();
                    return json_response(&serde_json::json!({ "candidates": list }));
                }
                "/api/cache-import-progress" => {
                    return json_response(&self.get_import_progress());
                }
                _ => return text_response(StatusCode::NOT_FOUND, "not found"),
            }
        }

        if method == Method::POST {
            if let Some(action) = path.strip_prefix("/api/") {
                let body_bytes = match req.into_body().collect().await {
                    Ok(c) => c.to_bytes(),
                    Err(_) => Bytes::new(),
                };
                return self.handle_action(action, &body_bytes).await;
            }
        }

        text_response(StatusCode::NOT_FOUND, "not found")
    }

    async fn handle_action(self: &Arc<Self>, action: &str, body: &Bytes) -> Response<RespBody> {
        let mut msg = String::new();
        let mut err: Option<String> = None;

        match action {
            "cert-install" => {
                msg = "根证书已安装。请彻底关闭所有浏览器窗口后再重新打开。".to_string();
                if let Err(e) = install_cert(&self.p.ca.ca_der) {
                    err = Some(e);
                }
            }
            "cert-uninstall" => {
                msg = "根证书已移除。".to_string();
                let cur_der = self.p.ca.ca_der.clone();
                if let Err(e) = remove_certs(|d| d == cur_der.as_slice()) {
                    err = Some(e);
                }
            }
            "cert-cleanup" => {
                let cur_der = self.p.ca.ca_der.clone();
                match remove_certs(|d| is_old_ca_der(&cur_der, d)) {
                    Ok(n) => msg = format!("已清理 {} 张旧证书。", n),
                    Err(e) => err = Some(e),
                }
            }
            "proxy-on" | "pac-on" => {
                self.invalidate_system();
                self.auto_sync_upstream(self.system_state());
                let can_auto = {
                    let st = self.cfg_mu.lock().expect("cfg_mu");
                    !st.cli_override
                        && (st.cfg.upstream_mode.is_empty() || st.cfg.upstream_mode == "auto")
                };
                let up = self.p.get_upstream();
                if can_auto && !is_upstream_url_alive(&up, Duration::from_millis(120)).await {
                    let _ = self.run_auto_detect_with_hint("").await;
                }
                match enable_system_proxy(&self.p.addr, &self.pac_url, &self.backup_path) {
                    Ok(()) => match self.finish_proxy_enable() {
                        Ok(m) => msg = m,
                        Err(e) => err = Some(e),
                    },
                    Err(e) => err = Some(e),
                }
            }
            "proxy-off" | "pac-off" => {
                match disable_system_proxy(
                    &self.p.addr,
                    &self.pac_url,
                    &self.backup_path,
                    &self.p.get_upstream(),
                ) {
                    Ok(()) => msg = "已关闭系统代理接管并恢复原系统代理。".to_string(),
                    Err(e) => err = Some(e),
                }
            }
            "set-access-mode" => {
                #[derive(Deserialize)]
                struct ReqBody {
                    #[serde(default)]
                    mode: String,
                }
                let Ok(b) = serde_json::from_slice::<ReqBody>(body) else {
                    return json_error("参数格式错误");
                };
                let target_mode = normalize_access_mode(&b.mode);
                if target_mode.is_empty() {
                    return json_error(&format!("无效的接入模式：{}", b.mode));
                }
                let was_proxy_on = self.system_state().proxy_enabled;
                if target_mode == "isolated" && was_proxy_on {
                    if let Err(e) = disable_system_proxy(
                        &self.p.addr,
                        &self.pac_url,
                        &self.backup_path,
                        &self.p.get_upstream(),
                    ) {
                        return json_error(&e);
                    }
                }
                let save_res = {
                    let mut st = self.cfg_mu.lock().expect("cfg_mu");
                    st.cfg.access_mode = target_mode.to_string();
                    let cfg = st.cfg.clone();
                    self.save_config_locked(&cfg)
                };
                self.invalidate_system();
                if let Err(e) = save_res {
                    self.logs.log_line(&e);
                    return json_error(&format!(
                        "本次运行已切换模式，但{}（重启后将恢复旧配置）",
                        e
                    ));
                }
                let out_msg = if target_mode == "isolated" {
                    if was_proxy_on {
                        "已切换为独立浏览器模式（已自动关闭系统代理接管）。"
                    } else {
                        "已切换为独立浏览器模式（免接管系统代理）。"
                    }
                } else {
                    "已切换为系统代理接管模式。"
                };
                self.logs.log_line(out_msg);
                return json_response(&serde_json::json!({
                    "message": out_msg,
                    "accessMode": target_mode,
                }));
            }
            "proxy-reset" => {
                match reset_system_proxy(
                    &self.p.addr,
                    &self.pac_url,
                    &self.backup_path,
                    &self.p.get_upstream(),
                ) {
                    Ok(()) => msg = "已重置并恢复系统代理设置。".to_string(),
                    Err(e) => err = Some(e),
                }
            }
            "detect-upstream" => {
                msg = self.run_auto_detect_with_hint("").await;
            }
            "set-upstream" => {
                #[derive(Deserialize)]
                struct ReqBody {
                    #[serde(default)]
                    mode: String,
                    #[serde(default)]
                    proxy: String,
                }
                match serde_json::from_slice::<ReqBody>(body) {
                    Ok(b) => match self.apply_upstream_config(&b.mode, &b.proxy).await {
                        Ok(m) => msg = m,
                        Err(e) => err = Some(e),
                    },
                    Err(e) => err = Some(format!("参数格式错误：{}", e)),
                }
            }
            "ping-upstream" => {
                let up_lbl = self.upstream_label();
                match ping_cdn_latency(
                    &self.p.tr,
                    &self.logs,
                    "https://prd-game-a-granbluefantasy.akamaized.net/",
                    &up_lbl,
                )
                .await
                {
                    Ok((ms, m)) => {
                        self.last_ping_ms.store(ms, Ordering::Relaxed);
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        self.last_ping_at.store(now, Ordering::Relaxed);
                        msg = m;
                    }
                    Err(e) => err = Some(e),
                }
            }
            "open-game" | "launch-game" => {
                #[derive(Deserialize, Default)]
                #[serde(default)]
                struct ReqBody {
                    #[serde(rename = "restartBrowser")]
                    restart_browser: bool,
                }
                let b: ReqBody = serde_json::from_slice(body).unwrap_or_default();
                match self.launch_game(b.restart_browser) {
                    Ok(out) => {
                        if out.need_restart {
                            return json_response(&serde_json::json!({
                                "needRestart": true,
                                "browserLabel": out.browser_label,
                                "message": out.message,
                            }));
                        }
                        msg = out.message;
                    }
                    Err(e) => err = Some(e),
                }
            }
            "check-browser" => {
                #[derive(Deserialize, Default)]
                #[serde(default)]
                struct ReqBody {
                    mode: String,
                    #[serde(rename = "restartBrowser")]
                    restart_browser: bool,
                }
                let b: ReqBody = serde_json::from_slice(body).unwrap_or_default();
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let target = format!("{}?t={}", CHECK_URL, ts);
                let m = b.mode.trim().to_ascii_lowercase();
                if m == "isolated" {
                    if !self.has_valid_game_browser() {
                        err = Some("请先在控制面板选择一个用于独立加速启动的浏览器或快捷方式".to_string());
                    } else {
                        match self.launch_game_browser(&target, true, b.restart_browser) {
                            Ok(out) => {
                                if out.need_restart {
                                    return json_response(&serde_json::json!({
                                        "needRestart": true,
                                        "browserLabel": out.browser_label,
                                        "message": out.message,
                                    }));
                                }
                                msg = out.message;
                            }
                            Err(e) => err = Some(e),
                        }
                    }
                } else if m.is_empty()
                    && self.get_access_mode(&self.system_state()) == "isolated"
                    && self.has_valid_game_browser()
                {
                    match self.launch_game_browser(&target, true, b.restart_browser) {
                        Ok(out) => {
                            if out.need_restart {
                                return json_response(&serde_json::json!({
                                    "needRestart": true,
                                    "browserLabel": out.browser_label,
                                    "message": out.message,
                                }));
                            }
                            msg = out.message;
                        }
                        Err(e) => err = Some(e),
                    }
                } else {
                    msg = "已在默认浏览器打开检测页。".to_string();
                    if let Err(e) = open_url(&target) {
                        err = Some(e);
                    }
                }
            }
            "browser-pick" => {
                #[derive(Deserialize, Default)]
                #[serde(default)]
                struct ReqBody {
                    title: String,
                }
                let b: ReqBody = serde_json::from_slice(body).unwrap_or_default();
                let title = if b.title.trim().is_empty() {
                    "选择用于独立加速启动 GBF 的浏览器 (.exe) 或快捷方式 (.lnk)".to_string()
                } else {
                    b.title.trim().to_string()
                };
                match pick_browser_file_dialog(&title) {
                    Err(e) => return json_error(&e),
                    Ok((_, true)) => return json_response(&serde_json::json!({ "cancelled": true })),
                    Ok((picked, false)) => {
                        if picked.trim().is_empty() {
                            return json_response(&serde_json::json!({ "cancelled": true }));
                        }
                        let cur_prof_mode = self
                            .cfg_mu
                            .lock()
                            .expect("cfg_mu")
                            .cfg
                            .game_browser_profile_mode
                            .clone();
                        match self.apply_game_browser(&picked, "", &cur_prof_mode, false) {
                            Ok((info, apply_msg)) => {
                                self.invalidate_system();
                                self.logs.log_line(&apply_msg);
                                return json_response(&serde_json::json!({
                                    "message": apply_msg,
                                    "browser": info,
                                }));
                            }
                            Err((info, e)) => {
                                return json_response(&serde_json::json!({
                                    "error": e,
                                    "browser": info,
                                }));
                            }
                        }
                    }
                }
            }
            "browser-set" => {
                #[derive(Deserialize)]
                struct ReqBody {
                    #[serde(default)]
                    path: String,
                    #[serde(default)]
                    label: String,
                    #[serde(rename = "profileMode", default)]
                    profile_mode: String,
                    #[serde(rename = "keepPath", default)]
                    keep_path: bool,
                }
                let Ok(b) = serde_json::from_slice::<ReqBody>(body) else {
                    return json_error("参数格式错误");
                };
                match self.apply_game_browser(&b.path, &b.label, &b.profile_mode, b.keep_path) {
                    Ok((info, apply_msg)) => {
                        self.invalidate_system();
                        self.logs.log_line(&apply_msg);
                        return json_response(&serde_json::json!({
                            "message": apply_msg,
                            "browser": info,
                        }));
                    }
                    Err((info, e)) => {
                        return json_response(&serde_json::json!({
                            "error": e,
                            "browser": info,
                        }));
                    }
                }
            }
            "browser-profile-clear" => {
                let (removed_dirs, freed_bytes, rm_err) =
                    clear_browser_profiles(&self.config_base_dir());
                let info = {
                    let mut st = self.cfg_mu.lock().expect("cfg_mu");
                    self.refresh_browser_info_locked(&mut st)
                };
                if let Some(e) = rm_err {
                    return json_response(&serde_json::json!({
                        "error": e,
                        "removedDirs": removed_dirs,
                        "freedBytes": freed_bytes,
                        "browser": info,
                    }));
                }
                let out_msg = if removed_dirs == 0 && freed_bytes == 0 {
                    "独立浏览器配置目录当前为空，无需清理。".to_string()
                } else {
                    format!(
                        "已清理 {} 个独立浏览器配置目录，释放 {:.1} MB 磁盘空间。",
                        removed_dirs,
                        freed_bytes as f64 / (1024.0 * 1024.0)
                    )
                };
                self.invalidate_system();
                self.logs.log_line(&out_msg);
                return json_response(&serde_json::json!({
                    "message": out_msg,
                    "removedDirs": removed_dirs,
                    "freedBytes": freed_bytes,
                    "browser": info,
                }));
            }
            "open-folder" => {
                let dir = self.p.store.get_cache_root();
                if let Err(e) = fs::create_dir_all(&dir) {
                    err = Some(e.to_string());
                } else if let Err(e) = open_folder(&dir.to_string_lossy()) {
                    err = Some(e);
                }
            }
            "cache-clear" => {
                msg = "缓存已清空。".to_string();
                if let Err(e) = self.p.store.clear_cache() {
                    err = Some(e);
                }
            }
            "cache-inspect" => {
                let store = Arc::clone(&self.p.store);
                match tokio::task::spawn_blocking(move || store.inspect_cache()).await {
                    Ok(Ok((checked, removed, reclaimed))) => {
                        if removed == 0 {
                            msg = format!(
                                "缓存体检完成：共扫描 {} 个文件，全部健康（未发现损坏或异常缓存）。",
                                checked
                            );
                        } else {
                            msg = format!(
                                "缓存体检完成：共扫描 {} 个文件，清理损坏/异常文件 {} 个（释放 {:.1} KB）。",
                                checked,
                                removed,
                                reclaimed as f64 / 1024.0
                            );
                        }
                    }
                    Ok(Err(e)) => err = Some(e),
                    Err(e) => err = Some(e.to_string()),
                }
            }
            "cache-prune" => {
                #[derive(Deserialize, Default)]
                #[serde(default)]
                struct ReqBody {
                    days: i64,
                }
                let b: ReqBody = serde_json::from_slice(body).unwrap_or_default();
                let days = if b.days >= 1 { b.days as u64 } else { 60 };
                let store = Arc::clone(&self.p.store);
                match tokio::task::spawn_blocking(move || {
                    store.prune_cold_cache(Duration::from_secs(days * 86400))
                })
                .await
                {
                    Ok(Ok((removed, reclaimed))) => {
                        msg = format!(
                            "已清理超过 {} 天未访问的冷门缓存 {} 个，释放 {:.1} MB。",
                            days,
                            removed,
                            reclaimed as f64 / (1024.0 * 1024.0)
                        );
                    }
                    Ok(Err(e)) => err = Some(e),
                    Err(e) => err = Some(e.to_string()),
                }
            }
            "cache-clear-category" => {
                #[derive(Deserialize)]
                struct ReqBody {
                    #[serde(default)]
                    category: String,
                }
                match serde_json::from_slice::<ReqBody>(body) {
                    Ok(b) if !b.category.trim().is_empty() => {
                        let cat = b.category.trim().to_string();
                        let store = Arc::clone(&self.p.store);
                        match tokio::task::spawn_blocking(move || store.clear_cache_category(&cat)).await {
                            Ok(Ok((removed, reclaimed, label))) => {
                                msg = format!(
                                    "已清理「{}」分类缓存 {} 个文件，释放 {:.1} MB。",
                                    label,
                                    removed,
                                    reclaimed as f64 / (1024.0 * 1024.0)
                                );
                            }
                            Ok(Err(e)) => err = Some(e),
                            Err(e) => err = Some(e.to_string()),
                        }
                    }
                    _ => err = Some("请指定要清理的资源分类".to_string()),
                }
            }
            "cache-pick-folder" => {
                #[derive(Deserialize, Default)]
                #[serde(default)]
                struct ReqBody {
                    title: String,
                }
                let b: ReqBody = serde_json::from_slice(body).unwrap_or_default();
                let title = if b.title.trim().is_empty() {
                    "选择 GBF 静态资源缓存目录".to_string()
                } else {
                    b.title.trim().to_string()
                };
                match pick_folder_dialog(&title) {
                    Ok((path, cancelled)) => {
                        return json_response(&serde_json::json!({
                            "path": path,
                            "cancelled": cancelled,
                        }));
                    }
                    Err(e) => return json_error(&e),
                }
            }
            "set-cache-dir" => {
                if self.get_import_progress().running {
                    return json_error("正在并入旧缓存，请等待完成或先取消后再更改存储目录");
                }
                #[derive(Deserialize)]
                struct ReqBody {
                    #[serde(default)]
                    path: String,
                }
                let Ok(b) = serde_json::from_slice::<ReqBody>(body) else {
                    return json_error("参数格式错误");
                };
                let prev_cache_dir = { self.cfg_mu.lock().expect("cfg_mu").cfg.cache_dir.clone() };
                match self.p.set_cache_root(&b.path) {
                    Ok(applied) => {
                        let save_res = {
                            let mut st = self.cfg_mu.lock().expect("cfg_mu");
                            st.cfg.cache_dir = if b.path.trim().is_empty() {
                                String::new()
                            } else {
                                applied.clone()
                            };
                            let cfg = st.cfg.clone();
                            self.save_config_locked(&cfg)
                        };
                        if let Err(e) = save_res {
                            {
                                let mut st = self.cfg_mu.lock().expect("cfg_mu");
                                st.cfg.cache_dir = prev_cache_dir.clone();
                            }
                            let _ = self.p.set_cache_root(&prev_cache_dir);
                            self.invalidate_system();
                            let err_msg = format!("缓存目录配置保存失败，已恢复原目录：{}", e);
                            self.logs.log_line(&err_msg);
                            return json_error(&err_msg);
                        }
                        let out_msg = if b.path.trim().is_empty() {
                            format!("已恢复默认缓存目录：{}", applied)
                        } else {
                            format!(
                                "已切换缓存存储目录：{}（现有缓存文件：{} 个）",
                                applied,
                                self.p.store.cached_files.load(Ordering::Relaxed)
                            )
                        };
                        self.invalidate_system();
                        self.logs.log_line(&out_msg);
                        return json_response(&serde_json::json!({
                            "message": out_msg,
                            "cacheDir": self.p.store.get_cache_root().to_string_lossy().into_owned(),
                            "defaultCacheDir": self.p.store.default_root.to_string_lossy().into_owned(),
                        }));
                    }
                    Err(e) => err = Some(e),
                }
            }
            "autostart-on" => {
                match set_auto_start(true) {
                    Ok(()) => msg = "已开启开机静默自启（随系统登录自动驻留托盘）。".to_string(),
                    Err(e) => err = Some(e),
                }
            }
            "autostart-off" => {
                match set_auto_start(false) {
                    Ok(()) => msg = "已关闭开机自启。".to_string(),
                    Err(e) => err = Some(e),
                }
            }
            "health-check" => {
                let rep = crate::health::run_health_check(self).await;
                self.invalidate_system();
                return json_response(&rep);
            }
            "lan-on" => match self.apply_allow_lan(true).await {
                Ok(m) => msg = m,
                Err(e) => err = Some(e),
            },
            "lan-off" => match self.apply_allow_lan(false).await {
                Ok(m) => msg = m,
                Err(e) => err = Some(e),
            },
            "cache-import-preview" => {
                #[derive(Deserialize)]
                struct ReqBody {
                    #[serde(default)]
                    path: String,
                    #[serde(default)]
                    strategy: String,
                }
                match serde_json::from_slice::<ReqBody>(body) {
                    Ok(b) => {
                        let store = Arc::clone(&self.p.store);
                        match tokio::task::spawn_blocking(move || {
                            preview_import_cache(&store, &b.path, &b.strategy)
                        })
                        .await
                        {
                            Ok(Ok(prev)) => {
                                self.invalidate_system();
                                return json_response(&prev);
                            }
                            Ok(Err(e)) => err = Some(e),
                            Err(e) => err = Some(e.to_string()),
                        }
                    }
                    Err(_) => err = Some("参数格式错误".to_string()),
                }
            }
            "cache-import-merge" => {
                #[derive(Deserialize)]
                struct ReqBody {
                    #[serde(default)]
                    path: String,
                    #[serde(default)]
                    strategy: String,
                    #[serde(default, rename = "async")]
                    async_mode: bool,
                }
                match serde_json::from_slice::<ReqBody>(body) {
                    Ok(b) if b.async_mode => {
                        if let Err(e) = self.start_import_job(b.path, b.strategy) {
                            err = Some(e);
                        } else {
                            return json_response(&serde_json::json!({
                                "started": true,
                                "progress": self.get_import_progress(),
                            }));
                        }
                    }
                    Ok(b) => {
                        let store = Arc::clone(&self.p.store);
                        let cancel = AtomicBool::new(false);
                        match tokio::task::spawn_blocking(move || {
                            merge_cache_from::<fn(&ImportProgress)>(
                                &store,
                                &cancel,
                                &b.path,
                                &b.strategy,
                                None,
                            )
                        })
                        .await
                        {
                            Ok(Ok(res)) => {
                                if !res.message.is_empty() {
                                    self.logs.log_line(&res.message);
                                }
                                self.invalidate_system();
                                return json_response(&res);
                            }
                            Ok(Err(e)) => err = Some(e),
                            Err(e) => err = Some(e.to_string()),
                        }
                    }
                    Err(_) => err = Some("参数格式错误".to_string()),
                }
            }
            "cache-import-cancel" => {
                let cancelled = self.cancel_import_job();
                let m = if cancelled {
                    "已发送取消指令，正在安全收尾当前并入任务。"
                } else {
                    "当前没有正在进行的并入任务。"
                };
                return json_response(&serde_json::json!({
                    "cancelled": cancelled,
                    "message": m,
                }));
            }
            "show" => {
                let a = Arc::clone(self);
                std::thread::spawn(move || a.show_window());
            }
            "quit" => {
                msg = "程序已退出。".to_string();
                let a = Arc::clone(self);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    a.exit();
                });
            }
            _ => return text_response(StatusCode::NOT_FOUND, "not found"),
        }

        self.invalidate_system();
        if let Some(e) = err {
            self.logs.log_line(format!("操作失败（{}）：{}", action, e));
            return json_error(&e);
        }
        if !msg.is_empty() {
            self.logs.log_line(&msg);
        }
        json_response(&serde_json::json!({ "message": msg }))
    }
}

fn listen_addr_for(base_addr: &str, allow_lan: bool) -> String {
    let port = split_host_port(base_addr)
        .map(|(_, p)| p)
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "8765".to_string());
    if allow_lan {
        format!("0.0.0.0:{}", port)
    } else {
        base_addr.to_string()
    }
}

fn lan_pac_host_port(req_host: &str, listen_addr: &str, lan_ips: &[String]) -> String {
    let def_port = split_host_port(listen_addr)
        .map(|(_, p)| p)
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "8765".to_string());
    let rh = req_host.trim();
    if let Some((h, p)) = split_host_port(rh) {
        if !h.is_empty() {
            let port = if p.is_empty() { def_port } else { p };
            return crate::config::join_host_port(&h, &port);
        }
    }
    if !rh.is_empty() && !rh.contains(':') {
        return crate::config::join_host_port(rh, &def_port);
    }
    if let Some(ip) = lan_ips.first() {
        return crate::config::join_host_port(ip, &def_port);
    }
    listen_addr.to_string()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn mobile_guide_html(req_host: &str, listen_addr: &str, lan_ips: &[String]) -> String {
    let host_port = lan_pac_host_port(req_host, listen_addr, lan_ips);
    let (host, port) = split_host_port(&host_port).unwrap_or_else(|| (host_port.clone(), "8765".to_string()));
    let pac_url = format!("http://{}/proxy.pac", host_port);
    let ca_url = format!("http://{}/ca.crt", host_port);

    let safe_hp = html_escape(&host_port);
    let safe_host = html_escape(&host);
    let safe_port = html_escape(&port);
    let safe_pac = html_escape(&pac_url);
    let safe_ca = html_escape(&ca_url);
    let safe_check = html_escape(CHECK_URL);

    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GBF-Dock 移动端局域网向导</title>
<style>
  body{{margin:0;padding:18px;font-family:-apple-system,"Segoe UI","Microsoft YaHei UI",sans-serif;background:#111317;color:#eef2fa;line-height:1.6}}
  .wrap{{max-width:560px;margin:0 auto;display:grid;gap:14px}}
  .card{{background:#1b1f27;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:16px}}
  h1{{margin:0 0 6px;font-size:19px}}
  .sub{{margin:0;color:#9aa6bc;font-size:13px}}
  .step{{display:flex;align-items:center;gap:8px;font-weight:700;margin-bottom:8px;font-size:15px}}
  .num{{width:22px;height:22px;border-radius:50%;background:#22c55e;color:#fff;font-size:12px;display:inline-flex;align-items:center;justify-content:center;flex:none}}
  code{{display:block;padding:10px 12px;border-radius:8px;background:#242936;color:#86efac;font-size:13px;word-break:break-all;margin:8px 0}}
  .btn{{display:inline-block;padding:9px 14px;border-radius:8px;background:#22c55e;color:#fff;text-decoration:none;font-weight:600;font-size:13px;border:none;cursor:pointer}}
  .btn.alt{{background:#242936;color:#eef2fa;border:1px solid rgba(255,255,255,.12)}}
  .warn{{font-size:12px;color:#eab308;margin-top:6px}}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>GBF-Dock 移动端接入向导</h1>
    <p class="sub">当前电脑服务地址：{safe_hp}（仅限本地/局域网访问；控制面板仅在本机可用）</p>
  </div>
  <div class="card">
    <div class="step"><span class="num">1</span>下载并信任本机根证书</div>
    <p class="sub">仅用于解密 <code>*.akamaized.net</code> 游戏静态资源，不碰账号与游戏主站流量。</p>
    <a class="btn" href="{safe_ca}">下载根证书 ca.crt</a>
    <p class="warn">iOS / iPadOS 安装后请前往：设置 → 通用 → 关于本机 → 证书信任设置，开启对「{ca_name}」（若由旧版迁移则为「{legacy_ca}」）的完全信任。</p>
  </div>
  <div class="card">
    <div class="step"><span class="num">2</span>在当前 Wi-Fi 配置代理（二选一）</div>
    <p class="sub"><b>方式 A · 推荐自动代理 (PAC)</b>（仅分流游戏静态资源，不影响手机其他软件）：</p>
    <code id="pac">{safe_pac}</code>
    <button class="btn alt" type="button" onclick="copyText('{safe_pac}')">复制 PAC 地址</button>
    <p class="sub" style="margin-top:12px"><b>方式 B · 手动 HTTP 代理</b>（当游戏或代理软件需要全走电脑转发时）：</p>
    <code>服务器：{safe_host} &nbsp;&nbsp; 端口：{safe_port}</code>
  </div>
  <div class="card">
    <div class="step"><span class="num">3</span>验证缓存连通性</div>
    <p class="sub">完成后重启游戏浏览器（Safari / SkyLeap / Chrome），点击下方测试页看到「✓ 检测通过」即可畅玩：</p>
    <a class="btn" href="{safe_check}" target="_blank">打开连通检测页</a>
  </div>
</div>
<script>
function copyText(txt){{
  if(navigator.clipboard){{navigator.clipboard.writeText(txt).then(()=>alert('已复制：'+txt),()=>prompt('请手动复制：',txt));}}
  else{{prompt('请手动复制：',txt);}}
}}
</script>
</body>
</html>"#,
        safe_hp = safe_hp,
        safe_ca = safe_ca,
        ca_name = CA_NAME,
        legacy_ca = LEGACY_CA_NAME,
        safe_pac = safe_pac,
        safe_host = safe_host,
        safe_port = safe_port,
        safe_check = safe_check,
    )
}

impl AppState {
    pub fn dispatch_local_http(
        &self,
        method: &Method,
        path: &str,
        req_host: &str,
        remote: SocketAddr,
    ) -> Response<RespBody> {
        let (loopback, _) = crate::config::classify_socket_addr(remote);
        if path.starts_with("/api/") {
            return text_response(StatusCode::FORBIDDEN, "forbidden");
        }

        if *method == Method::GET && path == "/proxy.pac" {
            let body = if !loopback {
                let lan_ips = self.cached_lan_ipv4s(false);
                PAC_TEMPLATE
                    .replace(
                        "%PAC_HOST%",
                        &lan_pac_host_port(req_host, &self.p.addr, &lan_ips),
                    )
                    .replace("%FALLBACK%", "DIRECT")
            } else {
                PAC_TEMPLATE
                    .replace("%PAC_HOST%", &self.local_proxy_host_port())
                    .replace("%FALLBACK%", &self.pac_fallback_addr())
            };
            return Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/x-ns-proxy-autoconfig")
                .header("Cache-Control", "no-store")
                .body(full_body(body))
                .unwrap();
        }

        if *method == Method::GET && path == "/ca.crt" {
            return Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/x-x509-ca-cert")
                .body(full_body(self.p.ca.ca_pem.clone()))
                .unwrap();
        }

        if *method == Method::GET && path == "/" {
            if !loopback {
                let lan_ips = self.cached_lan_ipv4s(false);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Type", "text/html; charset=utf-8")
                    .header("Cache-Control", "no-store")
                    .body(full_body(mobile_guide_html(
                        req_host,
                        &self.p.addr,
                        &lan_ips,
                    )))
                    .unwrap();
            }
            if self.is_dual_port() {
                return Response::builder()
                    .status(StatusCode::FOUND)
                    .header("Location", format!("http://{}/", self.control_addr()))
                    .body(empty_body())
                    .unwrap();
            }
        }

        text_response(StatusCode::FORBIDDEN, "forbidden")
    }
}

impl LocalHttpDispatcher for AppState {
    fn handle_local<'a>(
        &'a self,
        req: Request<Incoming>,
        remote: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Response<RespBody>> + Send + 'a>> {
        Box::pin(async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let req_host = req
                .headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            self.dispatch_local_http(&method, &path, &req_host, remote)
        })
    }
}

impl TrayAppActions for AppState {
    fn show_window_blocking(&self) {
        self.show_window();
    }

    fn launch_game_from_tray(&self) {
        match self.launch_game(false) {
            Ok(out) => {
                if out.need_restart {
                    if !confirm_restart_browser_dialog(&out.browser_label) {
                        return;
                    }
                    match self.launch_game(true) {
                        Ok(out2) if !out2.message.is_empty() => self.logs.log_line(&out2.message),
                        Err(e) => self.logs.log_line(format!("托盘启动游戏失败：{}", e)),
                        _ => {}
                    }
                } else if !out.message.is_empty() {
                    self.logs.log_line(&out.message);
                }
            }
            Err(e) => {
                self.logs.log_line(format!("托盘启动游戏失败：{}", e));
            }
        }
    }

    fn request_exit(&self) {
        self.exit();
    }

    fn flyout_stats(&self) -> TrayFlyoutStats {
        let sys = self.system_state();
        let acc_mode = self.get_access_mode(&sys);
        let isolated_ready = acc_mode == "isolated" && self.has_valid_game_browser();
        TrayFlyoutStats {
            hits: self.p.hits.load(Ordering::Relaxed),
            merged: self.p.merged.load(Ordering::Relaxed),
            misses: self.p.misses.load(Ordering::Relaxed),
            cached_files: self.p.store.cached_files.load(Ordering::Relaxed),
            cached_bytes: self.p.store.cached_bytes.load(Ordering::Relaxed),
            proxy_active: sys.proxy_enabled,
            isolated_ready,
        }
    }
}

pub async fn serve_admin_connection(
    app: Arc<AppState>,
    stream: tokio::net::TcpStream,
    remote: SocketAddr,
) {
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let a = Arc::clone(&app);
        async move { Ok::<_, hyper::Error>(a.handle_admin_request(req, remote).await) }
    });
    let _ = http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(io, svc)
        .await;
}

fn json_response<T: Serialize>(val: &T) -> Response<RespBody> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("Cache-Control", "no-store")
        .body(full_body(body))
        .unwrap()
}

fn json_error(msg: &str) -> Response<RespBody> {
    json_response(&serde_json::json!({ "error": msg }))
}

pub fn user_config_root_for_log() -> String {
    crate::config::user_config_dir()
        .map(|d| d.join(APP_CONFIG_DIR_NAME).to_string_lossy().into_owned())
        .unwrap_or_default()
}
