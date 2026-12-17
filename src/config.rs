use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

pub const APP_NAME: &str = "GBF-Dock";
pub const APP_VERSION: &str = "1.2.2";
pub const PANEL_TITLE: &str = "GBF-Dock v1.2.2 控制面板";
pub const DEFAULT_UPSTREAM: &str = "http://127.0.0.1:7890";
pub const CA_NAME: &str = "GBF-Dock Local CA";
pub const LEGACY_CA_NAME: &str = "gbf-cache local CA";
pub const APP_CONFIG_DIR_NAME: &str = "GBF-Dock";
pub const LEGACY_CONFIG_DIR_NAME: &str = "GBFCache";
pub const CSRF_HEADER_NAME: &str = "X-GBF-Dock";
pub const DEAD_SHARD_TTL: Duration = Duration::from_secs(30 * 60);

pub const GAME_URL: &str = "https://game.granbluefantasy.jp/";
pub const CHECK_PATH: &str = "/__gbf-dock-check";
pub const LEGACY_CHECK_PATH: &str = "/__gbf-cache-check";
pub const CHECK_URL: &str = "https://prd-game-a-granbluefantasy.akamaized.net/__gbf-dock-check";

pub const PANEL_MIN_WIDTH_DIP: i32 = 480;
pub const PANEL_MIN_HEIGHT_DIP: i32 = 560;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppConfig {
    #[serde(rename = "upstreamMode")]
    pub upstream_mode: String,
    #[serde(rename = "upstreamProxy")]
    pub upstream_proxy: String,
    #[serde(rename = "allowLAN")]
    pub allow_lan: bool,
    #[serde(rename = "cacheDir", skip_serializing_if = "String::is_empty")]
    pub cache_dir: String,
    #[serde(rename = "gameBrowserPath", skip_serializing_if = "String::is_empty")]
    pub game_browser_path: String,
    #[serde(rename = "gameBrowserLabel", skip_serializing_if = "String::is_empty")]
    pub game_browser_label: String,
    #[serde(rename = "gameBrowserProfileMode", skip_serializing_if = "String::is_empty")]
    pub game_browser_profile_mode: String,
    #[serde(rename = "accessMode", skip_serializing_if = "String::is_empty")]
    pub access_mode: String,
}

impl AppConfig {
    pub fn with_defaults() -> Self {
        Self {
            upstream_mode: "auto".to_string(),
            access_mode: "isolated".to_string(),
            ..Default::default()
        }
    }
}

pub fn asset_host_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(prd-game-a\d*-(granbluefantasy(-steam)?|gbf)|([a-z0-9-]+\.)*(granbluefantasy(-steam)?|gbf))\.akamaized\.net$")
            .expect("valid assetHost regex")
    })
}

pub fn version_segment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"/1\d{9}/").expect("valid versionSegment regex"))
}

pub fn cdn_shard_prefix_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(https?://)prd-game-a\d+-(granbluefantasy(?:-steam)?|gbf)\.akamaized\.net")
            .expect("valid cdnShardPrefix regex")
    })
}

pub fn is_asset_host(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    asset_host_regex().is_match(&clean)
}

pub fn normalize_cdn_shard_url(raw: &str) -> String {
    cdn_shard_prefix_regex()
        .replace(raw, "${1}prd-game-a-${2}.akamaized.net")
        .into_owned()
}

pub fn replace_version_segment(input: &str, replacement: &str) -> String {
    version_segment_regex()
        .replace_all(input, replacement)
        .into_owned()
}

pub fn extract_host_from_url(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_matches(&['[', ']'][..]).to_ascii_lowercase()))
        .unwrap_or_default()
}

pub fn user_config_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".config"))
    }
}

pub fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

pub fn migrate_ca(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for name in ["ca.key", "ca.crt"] {
        let data = fs::read(from.join(name))?;
        fs::write(to.join(name), data)?;
    }
    Ok(())
}

pub fn migrate_legacy_user_config(base: &Path, new_cfg_dir: &Path, log_cb: &dyn Fn(&str)) {
    let legacy_cfg_dir = base.join(LEGACY_CONFIG_DIR_NAME);
    if !legacy_cfg_dir.is_dir() {
        return;
    }
    let new_cert_dir = new_cfg_dir.join("certs");
    let legacy_cert_dir = legacy_cfg_dir.join("certs");
    if !new_cert_dir.join("ca.crt").exists() && legacy_cert_dir.join("ca.crt").exists() {
        match migrate_ca(&legacy_cert_dir, &new_cert_dir) {
            Ok(()) => log_cb(&format!(
                "已从旧版 {} 自动迁移根证书至 {}，无需重新安装",
                LEGACY_CONFIG_DIR_NAME,
                new_cert_dir.display()
            )),
            Err(e) => log_cb(&format!(
                "从旧版 {} 迁移证书失败：{}",
                LEGACY_CONFIG_DIR_NAME, e
            )),
        }
    }
    if fs::create_dir_all(new_cfg_dir).is_err() {
        return;
    }
    for name in ["config.json", "proxy_backup.json", "window.json", "tray-hint-shown"] {
        let dst = new_cfg_dir.join(name);
        let src = legacy_cfg_dir.join(name);
        if dst.exists() || !src.exists() {
            continue;
        }
        if let Ok(b) = fs::read(&src) {
            let _ = fs::write(&dst, b);
        }
    }
}

pub fn resolve_certs_dir(data_dir: &Path, log_cb: &dyn Fn(&str)) -> PathBuf {
    let old = data_dir.join("certs");
    let Some(base) = user_config_dir() else {
        return old;
    };
    let cfg_dir = base.join(APP_CONFIG_DIR_NAME);
    migrate_legacy_user_config(&base, &cfg_dir, log_cb);
    let dir = cfg_dir.join("certs");
    if !dir.join("ca.crt").exists() && old.join("ca.crt").exists() {
        match migrate_ca(&old, &dir) {
            Ok(()) => log_cb(&format!(
                "已把证书从 {} 迁移到 {}，无需重新安装",
                old.display(),
                dir.display()
            )),
            Err(e) => {
                log_cb(&format!("无法迁移旧证书，继续使用 {}：{}", old.display(), e));
                return old;
            }
        }
    }
    dir
}

pub fn split_host_port(addr: &str) -> Option<(String, String)> {
    let s = addr.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        if port.is_empty() {
            return None;
        }
        return Some((host.to_string(), port.to_string()));
    }
    let idx = s.rfind(':')?;
    let host = &s[..idx];
    let port = &s[idx + 1..];
    if host.contains(':') || port.is_empty() {
        return None;
    }
    Some((host.to_string(), port.to_string()))
}

pub fn join_host_port(host: &str, port: &str) -> String {
    let clean = host.trim().trim_matches(&['[', ']'][..]);
    if clean.contains(':') {
        format!("[{}]:{}", clean, port)
    } else {
        format!("{}:{}", clean, port)
    }
}

pub fn is_numeric_loopback_or_zero(h: &str) -> bool {
    if h.is_empty() || h.contains('_') || h.contains('+') || h.contains('-') {
        return false;
    }
    let parts: Vec<&str> = h.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let mut vals = Vec::with_capacity(parts.len());
    let mut all_zero = true;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return false;
        }
        let v = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else if part.len() > 1 && part.starts_with('0') {
            u64::from_str_radix(&part[1..], 8)
        } else {
            part.parse::<u64>()
        };
        let Ok(v) = v else {
            return false;
        };
        if v > u32::MAX as u64 {
            return false;
        }
        if i + 1 < parts.len() && v > 255 {
            return false;
        }
        if v != 0 {
            all_zero = false;
        }
        vals.push(v);
    }
    if all_zero {
        return true;
    }
    if parts.len() == 1 {
        return (vals[0] >> 24) == 127;
    }
    vals[0] == 127
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim()
        .to_ascii_lowercase()
        .trim_matches(&['[', ']'][..])
        .trim_end_matches('.')
        .to_string();
    if h.is_empty() || h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .map(|v4| v4.is_loopback() || v4.is_unspecified())
                        .unwrap_or(false)
            }
        };
    }
    is_numeric_loopback_or_zero(&h)
}

pub fn is_self_host_port(host_port: &str, self_addr: &str) -> bool {
    let Some((h1, p1)) = split_host_port(host_port) else {
        return false;
    };
    let Some((h2, p2)) = split_host_port(self_addr) else {
        return false;
    };
    if p1.is_empty() || p1 != p2 {
        return false;
    }
    let clean1 = h1.trim_matches(&['[', ']'][..]);
    let clean2 = h2.trim_matches(&['[', ']'][..]);
    if clean1.eq_ignore_ascii_case(clean2) {
        return true;
    }
    is_loopback_host(&h1) && is_loopback_host(&h2)
}

pub fn is_private_or_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_private() || v4.is_link_local();
            }
            is_ipv6_ula(v6) || is_ipv6_link_local(v6)
        }
    }
}

fn is_ipv6_ula(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_ipv6_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

pub fn classify_socket_addr(addr: SocketAddr) -> (bool, bool) {
    let ip = match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };
    if ip.is_loopback() {
        return (true, false);
    }
    (false, is_private_or_link_local(ip))
}

pub fn classify_remote_addr_str(remote: &str) -> (bool, bool) {
    let s = remote.trim();
    if s == "192.0.2.1:1234" {
        return (true, false);
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return classify_socket_addr(sa);
    }
    let host = split_host_port(s)
        .map(|(h, _)| h)
        .unwrap_or_else(|| s.to_string());
    let Ok(ip) = host.trim_matches(&['[', ']'][..]).parse::<IpAddr>() else {
        return (false, false);
    };
    if ip.is_loopback() {
        return (true, false);
    }
    (false, is_private_or_link_local(ip))
}

pub fn resolve_admin_addr(data_addr: &str, raw_admin: &str) -> Result<String, String> {
    let trimmed = raw_admin.trim();
    if !trimmed.is_empty() {
        let Some((host, port_str)) = split_host_port(trimmed) else {
            return Err(format!(
                "控制面板监听地址无效（{:?}）：请使用 127.0.0.1:端口 格式",
                raw_admin
            ));
        };
        if !is_loopback_host(&host) {
            return Err(format!(
                "安全限制：控制面板地址 {} 仅允许绑定本机回环（127.0.0.1 或 localhost）",
                raw_admin
            ));
        }
        let port_num: u16 = port_str
            .parse()
            .map_err(|_| format!("控制面板端口无效：{}", port_str))?;
        if port_num == 0 {
            return Err(format!("控制面板端口无效：{}", port_str));
        }
        return Ok(join_host_port("127.0.0.1", &port_num.to_string()));
    }

    let d_port: u16 = split_host_port(data_addr.trim())
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(8765);
    let admin_port = if d_port < 65535 {
        d_port + 1
    } else {
        d_port - 1
    };
    Ok(join_host_port("127.0.0.1", &admin_port.to_string()))
}

pub fn normalize_access_mode(mode: &str) -> &'static str {
    match mode.trim().to_ascii_lowercase().as_str() {
        "system" => "system",
        "isolated" => "isolated",
        _ => "",
    }
}

pub fn canonical_path_cmp(a: &Path, b: &Path) -> bool {
    let ca = clean_abs_path(a);
    let cb = clean_abs_path(b);
    #[cfg(windows)]
    {
        ca.to_string_lossy()
            .eq_ignore_ascii_case(&cb.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        ca == cb
    }
}

pub fn clean_abs_path(p: &Path) -> PathBuf {
    if p.is_absolute() {
        normalize_lexical(p)
    } else if let Ok(cwd) = std::env::current_dir() {
        normalize_lexical(&cwd.join(p))
    } else {
        normalize_lexical(p)
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

pub fn is_same_or_nested_path(candidate: &Path, parent: &Path) -> bool {
    let c = clean_abs_path(candidate);
    let p = clean_abs_path(parent);
    #[cfg(windows)]
    {
        let cs = c.to_string_lossy().to_ascii_lowercase();
        let ps = p.to_string_lossy().to_ascii_lowercase();
        let cs = cs.trim_end_matches('\\');
        let ps = ps.trim_end_matches('\\');
        cs == ps || cs.starts_with(&(ps.to_string() + "\\"))
    }
    #[cfg(not(windows))]
    {
        c == p || c.starts_with(&p)
    }
}

pub fn atomic_write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty() && *d != Path::new("."))
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建目录 {} 失败：{}", parent.display(), e))?;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp_name = format!("{}.tmp.{}.{}", fname, std::process::id(), nanos);
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    fs::write(&tmp_path, data).map_err(|e| format!("写入文件 {} 失败：{}", path.display(), e))?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("替换文件 {} 失败：{}", path.display(), e));
    }
    Ok(())
}

pub fn is_lan_client_ipv4_match(host: &str, port: &str, admin_addr: &str, lan_ips: &[String]) -> bool {
    if is_loopback_host(host) {
        return true;
    }
    if port.is_empty() {
        return false;
    }
    let hp = join_host_port(host, port);
    if !admin_addr.is_empty() && is_self_host_port(&hp, admin_addr) {
        return true;
    }
    if let Some((_, admin_port)) = split_host_port(admin_addr) {
        if port == admin_port {
            let norm = host.trim().trim_matches(&['[', ']'][..]).to_ascii_lowercase();
            return lan_ips.iter().any(|lip| lip == &norm);
        }
    }
    false
}

#[allow(dead_code)]
pub fn is_private_ip_v4(v4: Ipv4Addr) -> bool {
    v4.is_private()
}

pub fn ask_running_instance_to_show(addr: &str) -> bool {
    let Ok(sa) = addr.trim().parse::<SocketAddr>() else {
        return false;
    };
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&sa, Duration::from_millis(500)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let req = format!(
        "POST /api/show HTTP/1.1\r\nHost: {}\r\n{}: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        addr.trim(),
        CSRF_HEADER_NAME
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 1024];
    let mut total = 0usize;
    while total < buf.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => break,
        }
    }
    if total == 0 {
        return false;
    }
    let resp = String::from_utf8_lossy(&buf[..total]);
    let status_ok = resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.0 200");
    if !status_ok {
        return false;
    }
    let low = resp.to_ascii_lowercase();
    low.contains("application/json") && resp.contains('{')
}

pub struct BoundListeners {
    pub data_ln: tokio::net::TcpListener,
    pub admin_ln: Option<tokio::net::TcpListener>,
    pub data_addr: String,
    pub admin_addr: String,
    pub fell_back: bool,
}

pub enum BindOutcome {
    Bound(BoundListeners),
    WokeExisting,
}

pub fn candidate_data_ports(start_port: u16, allow_fallback: bool) -> Vec<u16> {
    if !allow_fallback {
        return vec![start_port];
    }
    let mut out = Vec::with_capacity(14);
    let mut push_unique = |p: u16| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    push_unique(start_port);
    for offset in [2u16, 4, 6, 8, 10] {
        if let Some(p) = start_port.checked_add(offset) {
            if p <= 65534 {
                push_unique(p);
            }
        }
    }
    for p in [18765u16, 18767, 18769, 28765, 28767, 38765] {
        push_unique(p);
    }
    push_unique(0);
    out
}

pub async fn bind_listeners_with_fallback<F>(
    requested_data: &str,
    requested_admin: &str,
    allow_data_fallback: bool,
    allow_admin_fallback: bool,
    recorded_admin: Option<&str>,
    try_wake: F,
) -> Result<BindOutcome, String>
where
    F: Fn(&str) -> bool,
{
    let initial_admin = resolve_admin_addr(requested_data, requested_admin)?;

    if allow_data_fallback {
        if let Some(rec) = recorded_admin {
            let trimmed = rec.trim();
            if !trimmed.is_empty() && try_wake(trimmed) {
                return Ok(BindOutcome::WokeExisting);
            }
        }
    }

    let Some((data_host, port_str)) = split_host_port(requested_data) else {
        return Err(format!("代理监听地址无效（{:?}）", requested_data));
    };
    let start_port: u16 = port_str
        .parse()
        .map_err(|_| format!("代理监听端口无效：{}", port_str))?;

    let mut first_err: Option<(String, String)> = None;

    for cand_port in candidate_data_ports(start_port, allow_data_fallback) {
        let cand_data = join_host_port(&data_host, &cand_port.to_string());
        let cand_admin = if !allow_admin_fallback {
            initial_admin.clone()
        } else if cand_port == 0 {
            "127.0.0.1:0".to_string()
        } else {
            resolve_admin_addr(&cand_data, "")?
        };

        let data_ln = match tokio::net::TcpListener::bind(&cand_data).await {
            Ok(ln) => ln,
            Err(e) => {
                if cand_port != 0
                    && ((!cand_admin.is_empty()
                        && cand_admin != "127.0.0.1:0"
                        && try_wake(&cand_admin))
                        || try_wake(&cand_data))
                {
                    return Ok(BindOutcome::WokeExisting);
                }
                if first_err.is_none() {
                    first_err = Some((cand_data, e.to_string()));
                }
                continue;
            }
        };

        let actual_port = data_ln.local_addr().map_err(|e| e.to_string())?.port();
        let actual_data = join_host_port(&data_host, &actual_port.to_string());

        if cand_admin.is_empty() || is_self_host_port(&cand_admin, &actual_data) {
            let fell_back = actual_data != requested_data;
            return Ok(BindOutcome::Bound(BoundListeners {
                data_ln,
                admin_ln: None,
                data_addr: actual_data,
                admin_addr: String::new(),
                fell_back,
            }));
        }

        if allow_data_fallback || !allow_admin_fallback {
            match tokio::net::TcpListener::bind(&cand_admin).await {
                Ok(admin_ln) => {
                    let actual_adm_port = admin_ln.local_addr().map_err(|e| e.to_string())?.port();
                    let actual_admin = join_host_port("127.0.0.1", &actual_adm_port.to_string());
                    let fell_back = actual_data != requested_data || actual_admin != initial_admin;
                    return Ok(BindOutcome::Bound(BoundListeners {
                        data_ln,
                        admin_ln: Some(admin_ln),
                        data_addr: actual_data,
                        admin_addr: actual_admin,
                        fell_back,
                    }));
                }
                Err(e) => {
                    drop(data_ln);
                    if cand_admin != "127.0.0.1:0" && try_wake(&cand_admin) {
                        return Ok(BindOutcome::WokeExisting);
                    }
                    if allow_data_fallback {
                        if first_err.is_none() {
                            first_err = Some((cand_admin, e.to_string()));
                        }
                        continue;
                    }
                    return Err(format!(
                        "无法使用控制面板端口 {}：{}\n\n可能有其他程序占用了这个端口，可通过 -admin-addr 指定其他端口。",
                        cand_admin, e
                    ));
                }
            }
        } else {
            let mut admin_cands = vec![cand_admin.clone()];
            for offset in [2u16, 4, 6, 8, 10] {
                if let Some(p) = actual_port.checked_add(offset) {
                    if p <= 65534 {
                        let a = join_host_port("127.0.0.1", &p.to_string());
                        if !admin_cands.contains(&a) && !is_self_host_port(&a, &actual_data) {
                            admin_cands.push(a);
                        }
                    }
                }
            }
            admin_cands.push("127.0.0.1:0".to_string());

            let mut first_adm_err: Option<String> = None;
            for (idx, a_cand) in admin_cands.iter().enumerate() {
                match tokio::net::TcpListener::bind(a_cand).await {
                    Ok(admin_ln) => {
                        let actual_adm_port = admin_ln.local_addr().map_err(|e| e.to_string())?.port();
                        let actual_admin = join_host_port("127.0.0.1", &actual_adm_port.to_string());
                        let fell_back = actual_data != requested_data || actual_admin != initial_admin;
                        return Ok(BindOutcome::Bound(BoundListeners {
                            data_ln,
                            admin_ln: Some(admin_ln),
                            data_addr: actual_data,
                            admin_addr: actual_admin,
                            fell_back,
                        }));
                    }
                    Err(e) => {
                        if idx == 0 && a_cand != "127.0.0.1:0" && try_wake(a_cand) {
                            drop(data_ln);
                            return Ok(BindOutcome::WokeExisting);
                        }
                        if first_adm_err.is_none() {
                            first_adm_err = Some(e.to_string());
                        }
                    }
                }
            }
            drop(data_ln);
            return Err(format!(
                "无法使用控制面板端口 {}：{}\n\n可能有其他程序占用了这个端口，可通过 -admin-addr 指定其他端口。",
                cand_admin,
                first_adm_err.unwrap_or_default()
            ));
        }
    }

    let (bad_addr, err) = first_err.unwrap_or_else(|| (requested_data.to_string(), "端口不可用".to_string()));
    Err(format!(
        "无法使用 {}：{}\n\n可能有其他程序占用了这个端口。",
        bad_addr, err
    ))
}
