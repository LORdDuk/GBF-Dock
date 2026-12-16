use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::fs;
use std::path::{Path, PathBuf};

pub const BROWSER_PROFILE_MODE_ORIGINAL: &str = "original";
pub const BROWSER_PROFILE_MODE_ISOLATED: &str = "isolated";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserCandidate {
    pub name: String,
    pub path: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GameBrowserInfo {
    pub configured: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(rename = "targetExe", skip_serializing_if = "String::is_empty")]
    pub target_exe: String,
    #[serde(rename = "rawArgs", skip_serializing_if = "String::is_empty")]
    pub raw_args: String,
    #[serde(rename = "workDir", skip_serializing_if = "String::is_empty")]
    pub work_dir: String,
    #[serde(rename = "hasCustomDir")]
    pub has_custom_dir: bool,
    #[serde(rename = "profileMode", skip_serializing_if = "String::is_empty")]
    pub profile_mode: String,
    #[serde(rename = "profileDir", skip_serializing_if = "String::is_empty")]
    pub profile_dir: String,
    #[serde(rename = "profileDiskBytes")]
    pub profile_disk_bytes: i64,
    #[serde(rename = "profileDiskDirs")]
    pub profile_disk_dirs: usize,
    #[serde(rename = "pacUrl", skip_serializing_if = "String::is_empty")]
    pub pac_url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

pub fn normalize_browser_profile_mode(mode: &str) -> String {
    if mode.trim().eq_ignore_ascii_case(BROWSER_PROFILE_MODE_ISOLATED) {
        BROWSER_PROFILE_MODE_ISOLATED.to_string()
    } else {
        BROWSER_PROFILE_MODE_ORIGINAL.to_string()
    }
}

pub fn upstream_to_pac_return(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return "DIRECT".to_string();
    }
    if !s.contains("://") {
        s = format!("http://{}", s);
    }
    let Ok(u) = url::Url::parse(&s) else {
        return "DIRECT".to_string();
    };
    let Some(host) = u.host_str() else {
        return "DIRECT".to_string();
    };
    let hp = match u.port() {
        Some(p) => format!("{}:{}", host, p),
        None => return "DIRECT".to_string(),
    };
    match u.scheme().to_ascii_lowercase().as_str() {
        "socks5" | "socks5h" | "socks" => format!("SOCKS5 {}; DIRECT", hp),
        "http" | "https" => format!("PROXY {}; DIRECT", hp),
        _ => "DIRECT".to_string(),
    }
}

pub fn split_windows_command_line(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_quotes = false;
    let mut backslashes = 0usize;

    let bytes = cmd.as_bytes();
    let mut i = 0;
    while i < cmd.len() {
        let ch = cmd[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if ch == '\\' {
            backslashes += 1;
            in_token = true;
            i += ch_len;
            continue;
        }
        if ch == '"' {
            in_token = true;
            if backslashes > 0 {
                for _ in 0..(backslashes / 2) {
                    cur.push('\\');
                }
                if backslashes % 2 == 1 {
                    cur.push('"');
                    backslashes = 0;
                    i += ch_len;
                    continue;
                }
                backslashes = 0;
            }
            in_quotes = !in_quotes;
            i += ch_len;
            continue;
        }
        if backslashes > 0 {
            for _ in 0..backslashes {
                cur.push('\\');
            }
            backslashes = 0;
        }
        if !in_quotes && matches!(ch, ' ' | '\t' | '\r' | '\n') {
            if in_token {
                args.push(std::mem::take(&mut cur));
                in_token = false;
            }
            i += ch_len;
            continue;
        }
        let _ = bytes;
        in_token = true;
        cur.push(ch);
        i += ch_len;
    }
    if backslashes > 0 {
        for _ in 0..backslashes {
            cur.push('\\');
        }
    }
    if in_token {
        args.push(cur);
    }
    args
}

pub fn extract_user_data_dir_from_args(raw_args: &str) -> String {
    let tokens = split_windows_command_line(raw_args);
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        let low = tok.to_ascii_lowercase();
        if low == "--user-data-dir" && i + 1 < tokens.len() && !tokens[i + 1].starts_with('-') {
            return tokens[i + 1].trim().to_string();
        }
        if low.starts_with("--user-data-dir=") {
            return tok["--user-data-dir=".len()..].trim().to_string();
        }
        i += 1;
    }
    String::new()
}

pub fn is_unsupported_browser_exe(exe_path: &str) -> Option<String> {
    let base = Path::new(exe_path)
        .file_name()
        .map(|s| s.to_string_lossy().trim().to_ascii_lowercase())
        .unwrap_or_default();
    match base.as_str() {
        "firefox.exe" | "firefox" | "librewolf.exe" | "waterfox.exe" | "zen.exe" | "floorp.exe" => {
            Some(format!(
                "{} 属于 Firefox / Gecko 内核，不支持 Chromium 的 --proxy-pac-url 启动参数；请选择 Chrome、Edge、Brave、Vivaldi、百分浏览器等 Chromium 系浏览器",
                base
            ))
        }
        _ => None,
    }
}

pub fn friendly_browser_label(source_path: &str, target_exe: &str) -> String {
    let sp = Path::new(source_path);
    if sp
        .extension()
        .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("lnk"))
    {
        if let Some(stem) = sp.file_stem() {
            let s = stem.to_string_lossy().into_owned();
            if !s.is_empty() {
                return s;
            }
        }
    }
    let low_path = target_exe.to_ascii_lowercase();
    let base = Path::new(target_exe)
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if low_path.contains("centbrowser") {
        "Cent Browser (百分浏览器)".to_string()
    } else if low_path.contains("360chrome") {
        "360 极速浏览器".to_string()
    } else if base == "msedge.exe" || base == "microsoft-edge" {
        "Microsoft Edge".to_string()
    } else if base == "chrome.exe" || base == "google-chrome" {
        if low_path.contains("chromium") {
            "Chromium".to_string()
        } else {
            "Google Chrome".to_string()
        }
    } else if base == "brave.exe" || base == "brave-browser" {
        "Brave".to_string()
    } else if base == "vivaldi.exe" || base == "vivaldi" {
        "Vivaldi".to_string()
    } else if base == "opera.exe" || (base == "launcher.exe" && low_path.contains("opera")) {
        "Opera".to_string()
    } else {
        sp.file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| target_exe.to_string())
    }
}

fn sanitize_profile_slug(name: &str) -> String {
    let mut b = String::new();
    for r in name.to_ascii_lowercase().chars() {
        if r.is_ascii_alphanumeric() || r == '-' || r == '_' {
            b.push(r);
        } else if r == ' ' || r == '.' {
            b.push('-');
        }
    }
    let s = b.trim_matches(&['-', '_'][..]).to_string();
    if s.is_empty() {
        "browser".to_string()
    } else if s.len() > 28 {
        s[..28].to_string()
    } else {
        s
    }
}

pub fn browser_profiles_root(base_dir: &Path) -> PathBuf {
    if base_dir.as_os_str().is_empty() {
        PathBuf::new()
    } else {
        base_dir.join("browser-profile")
    }
}

pub fn browser_profile_dir(base_dir: &Path, source_path: &str, target_exe: &str) -> String {
    let root = browser_profiles_root(base_dir);
    if root.as_os_str().is_empty() {
        return String::new();
    }
    let ref_path = if source_path.trim().is_empty() {
        target_exe
    } else {
        source_path
    };
    let stem = Path::new(ref_path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let slug = sanitize_profile_slug(&stem);
    let cleaned = crate::config::clean_abs_path(Path::new(ref_path))
        .to_string_lossy()
        .to_ascii_lowercase();
    let sum = Sha1::digest(cleaned.as_bytes());
    root.join(format!("{}-{}", slug, hex::encode(&sum[..4])))
        .to_string_lossy()
        .into_owned()
}

fn dir_total_bytes(root: &Path) -> i64 {
    let mut total = 0i64;
    let Ok(rd) = fs::read_dir(root) else {
        return 0;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if ent.file_type().is_ok_and(|t| t.is_dir()) {
            total += dir_total_bytes(&p);
        } else if let Ok(md) = ent.metadata() {
            total += md.len() as i64;
        }
    }
    total
}

pub fn scan_browser_profiles_usage(base_dir: &Path) -> (usize, i64) {
    let root = browser_profiles_root(base_dir);
    if root.as_os_str().is_empty() {
        return (0, 0);
    }
    let Ok(rd) = fs::read_dir(&root) else {
        return (0, 0);
    };
    let mut dirs = 0usize;
    let mut bytes = 0i64;
    for ent in rd.flatten() {
        let p = ent.path();
        if ent.file_type().is_ok_and(|t| t.is_dir()) {
            dirs += 1;
            bytes += dir_total_bytes(&p);
        } else if let Ok(md) = ent.metadata() {
            bytes += md.len() as i64;
        }
    }
    (dirs, bytes)
}

pub fn clear_browser_profiles(base_dir: &Path) -> (usize, i64, Option<String>) {
    let root = browser_profiles_root(base_dir);
    if root.as_os_str().is_empty() {
        return (0, 0, None);
    }
    let rd = match fs::read_dir(&root) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (0, 0, None),
        Err(e) => return (0, 0, Some(e.to_string())),
    };
    let mut removed_dirs = 0usize;
    let mut freed_bytes = 0i64;
    let mut first_err = None;
    for ent in rd.flatten() {
        let p = ent.path();
        let is_dir = ent.file_type().is_ok_and(|t| t.is_dir());
        let sz = if is_dir {
            dir_total_bytes(&p)
        } else {
            ent.metadata().map(|m| m.len() as i64).unwrap_or(0)
        };
        let rm_res = if is_dir {
            fs::remove_dir_all(&p)
        } else {
            fs::remove_file(&p)
        };
        if let Err(e) = rm_res {
            if first_err.is_none() {
                first_err = Some(format!(
                    "部分配置目录正在被打开的浏览器占用，请先关闭通过「独立空白配置」启动的游戏窗口后再清理（{}）",
                    e
                ));
            }
            continue;
        }
        if is_dir {
            removed_dirs += 1;
        }
        freed_bytes += sz;
    }
    if fs::read_dir(&root).is_ok_and(|mut d| d.next().is_none()) {
        let _ = fs::remove_dir(&root);
    }
    (removed_dirs, freed_bytes, first_err)
}

fn is_http_url(s: &str) -> bool {
    let low = s.trim().to_ascii_lowercase();
    low.starts_with("https://") || low.starts_with("http://")
}

pub fn build_browser_launch_args(
    target_exe: &str,
    raw_args: &str,
    pac_url: &str,
    default_profile_dir: &str,
    target_url: &str,
    force_target_url: bool,
    profile_mode: &str,
) -> Result<(Vec<String>, bool), String> {
    if let Some(reason) = is_unsupported_browser_exe(target_exe) {
        return Err(reason);
    }
    if pac_url.trim().is_empty() {
        return Err("PAC 地址不能为空".to_string());
    }
    let mode = normalize_browser_profile_mode(profile_mode);
    let tokens = split_windows_command_line(raw_args);
    let mut out = Vec::with_capacity(tokens.len() + 4);
    let mut has_custom_profile = false;
    let mut has_url = false;

    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        let low = tok.to_ascii_lowercase();
        if low == "--proxy-pac-url" || low == "--proxy-server" || low == "--proxy-bypass-list" {
            if i + 1 < tokens.len() && !tokens[i + 1].starts_with('-') {
                i += 1;
            }
            i += 1;
            continue;
        }
        if low.starts_with("--proxy-pac-url=")
            || low.starts_with("--proxy-server=")
            || low.starts_with("--proxy-bypass-list=")
            || low == "--no-proxy-server"
            || low == "--proxy-auto-detect"
        {
            i += 1;
            continue;
        }
        if low == "--user-data-dir" && i + 1 < tokens.len() && !tokens[i + 1].starts_with('-') {
            has_custom_profile = true;
            out.push(tok.clone());
            out.push(tokens[i + 1].clone());
            i += 2;
            continue;
        }
        if low.starts_with("--user-data-dir=") {
            if !tok["--user-data-dir=".len()..].trim().is_empty() {
                has_custom_profile = true;
            }
            out.push(tok.clone());
            i += 1;
            continue;
        }
        if low.starts_with("--app=") {
            let app_val = tok["--app=".len()..].trim();
            if force_target_url && is_http_url(app_val) {
                i += 1;
                continue;
            }
            if is_http_url(app_val) {
                has_url = true;
            }
            out.push(tok.clone());
            i += 1;
            continue;
        }
        if !tok.starts_with('-') && is_http_url(tok) {
            if force_target_url {
                i += 1;
                continue;
            }
            has_url = true;
            out.push(tok.clone());
            i += 1;
            continue;
        }
        out.push(tok.clone());
        i += 1;
    }

    if !has_custom_profile
        && mode == BROWSER_PROFILE_MODE_ISOLATED
        && !default_profile_dir.trim().is_empty()
    {
        out.push(format!("--user-data-dir={}", default_profile_dir));
    }
    out.push(format!("--proxy-pac-url={}", pac_url));
    if !target_url.trim().is_empty() && (force_target_url || !has_url) {
        out.push(target_url.to_string());
    }
    Ok((out, has_custom_profile))
}

pub fn inspect_game_browser(
    raw_path: &str,
    raw_label: &str,
    raw_profile_mode: &str,
    base_dir: &Path,
    pac_url: &str,
) -> GameBrowserInfo {
    let mode = normalize_browser_profile_mode(raw_profile_mode);
    let (dirs, total_bytes) = scan_browser_profiles_usage(base_dir);
    let trimmed = raw_path.trim();
    let mut info = GameBrowserInfo {
        profile_mode: mode.clone(),
        profile_disk_dirs: dirs,
        profile_disk_bytes: total_bytes,
        pac_url: pac_url.to_string(),
        ..Default::default()
    };
    if trimmed.is_empty() {
        return info;
    }

    let p = PathBuf::from(trimmed);
    let p_str = p.to_string_lossy().into_owned();
    info.configured = true;
    info.path = p_str.clone();
    info.label = raw_label.trim().to_string();

    let Ok(md) = fs::metadata(&p) else {
        info.error = "所选浏览器或快捷方式文件不存在".to_string();
        return info;
    };
    if md.is_dir() {
        info.error = "请选择浏览器可执行文件（.exe）或快捷方式（.lnk），不要选择文件夹".to_string();
        return info;
    }

    let ext = p
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();

    if ext == ".lnk" {
        info.kind = "lnk".to_string();
        match crate::platform::resolve_shortcut_lnk(&p_str) {
            Err(e) => {
                info.error = e;
                return info;
            }
            Ok((target, args, wd)) => {
                let target = target.trim().to_string();
                if target.is_empty() {
                    info.error = "快捷方式未指向有效的程序路径".to_string();
                    return info;
                }
                let t_path = Path::new(&target);
                let Ok(t_md) = fs::metadata(t_path) else {
                    info.error = format!("快捷方式指向的目标程序不存在：{}", target);
                    return info;
                };
                if t_md.is_dir() {
                    info.error = format!("快捷方式指向的目标程序不存在：{}", target);
                    return info;
                }
                #[cfg(windows)]
                if !t_path
                    .extension()
                    .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("exe"))
                {
                    let name = t_path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    info.error = format!("快捷方式目标不是 .exe 程序：{}", name);
                    return info;
                }
                info.target_exe = target.clone();
                info.raw_args = args.trim().to_string();
                info.work_dir = wd.trim().to_string();
                if info.work_dir.is_empty() {
                    info.work_dir = t_path
                        .parent()
                        .map(|d| d.to_string_lossy().into_owned())
                        .unwrap_or_default();
                }
            }
        }
    } else {
        #[cfg(windows)]
        if ext != ".exe" {
            info.error = "仅支持选择浏览器程序（.exe）或快捷方式（.lnk）".to_string();
            return info;
        }
        info.kind = "exe".to_string();
        info.target_exe = p_str.clone();
        info.work_dir = p
            .parent()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_default();
    }

    if info.label.is_empty() {
        info.label = friendly_browser_label(&p_str, &info.target_exe);
    }
    let def_prof = browser_profile_dir(base_dir, &p_str, &info.target_exe);
    match build_browser_launch_args(
        &info.target_exe,
        &info.raw_args,
        pac_url,
        &def_prof,
        crate::config::GAME_URL,
        false,
        &mode,
    ) {
        Ok((_, has_custom)) => {
            info.has_custom_dir = has_custom;
            if !has_custom && mode == BROWSER_PROFILE_MODE_ISOLATED {
                info.profile_dir = def_prof;
            }
        }
        Err(e) => {
            info.error = e;
        }
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CHECK_URL, GAME_URL};

    #[test]
    fn test_upstream_to_pac_return() {
        assert_eq!(upstream_to_pac_return(""), "DIRECT");
        assert_eq!(upstream_to_pac_return("   "), "DIRECT");
        assert_eq!(upstream_to_pac_return("http://127.0.0.1:7890"), "PROXY 127.0.0.1:7890; DIRECT");
        assert_eq!(upstream_to_pac_return("https://127.0.0.1:8443"), "PROXY 127.0.0.1:8443; DIRECT");
        assert_eq!(upstream_to_pac_return("127.0.0.1:7897"), "PROXY 127.0.0.1:7897; DIRECT");
        assert_eq!(upstream_to_pac_return("socks5://127.0.0.1:10808"), "SOCKS5 127.0.0.1:10808; DIRECT");
        assert_eq!(upstream_to_pac_return("socks5h://127.0.0.1:2080"), "SOCKS5 127.0.0.1:2080; DIRECT");
        assert_eq!(upstream_to_pac_return("ftp://127.0.0.1:21"), "DIRECT");
    }

    #[test]
    fn test_split_windows_command_line() {
        let input = r#"--user-data-dir="D:\游戏 目录\GBF Profile" --app="https://game.granbluefantasy.jp/" --proxy-server=127.0.0.1:7890 --no-first-run"#;
        let got = split_windows_command_line(input);
        assert_eq!(
            got,
            vec![
                r"--user-data-dir=D:\游戏 目录\GBF Profile",
                r"--app=https://game.granbluefantasy.jp/",
                "--proxy-server=127.0.0.1:7890",
                "--no-first-run",
            ]
        );
    }

    #[test]
    fn test_build_browser_launch_args() {
        let pac = "http://127.0.0.1:8765/proxy.pac";
        let def_prof = r"C:\Users\test\AppData\Roaming\GBF-Dock\browser-profile\chrome-1234";

        let (args, has_custom) = build_browser_launch_args(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r#"--profile-directory="Profile 2""#,
            pac,
            def_prof,
            GAME_URL,
            false,
            BROWSER_PROFILE_MODE_ORIGINAL,
        )
        .unwrap();
        assert!(!has_custom);
        assert_eq!(
            args,
            vec![
                "--profile-directory=Profile 2",
                "http://127.0.0.1:8765/proxy.pac".replacen("http", "--proxy-pac-url=http", 1).as_str(),
                GAME_URL
            ]
        );

        let (args_iso, has_custom_iso) = build_browser_launch_args(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "",
            pac,
            def_prof,
            GAME_URL,
            false,
            BROWSER_PROFILE_MODE_ISOLATED,
        )
        .unwrap();
        assert!(!has_custom_iso);
        assert_eq!(
            args_iso,
            vec![
                format!("--user-data-dir={}", def_prof),
                format!("--proxy-pac-url={}", pac),
                GAME_URL.to_string(),
            ]
        );

        let check_target = format!("{}?t=999", CHECK_URL);
        let (args_chk, _) = build_browser_launch_args(
            r"C:\Program Files\Brave\brave.exe",
            r#"--app="https://game.granbluefantasy.jp/" --start-maximized"#,
            pac,
            def_prof,
            &check_target,
            true,
            BROWSER_PROFILE_MODE_ORIGINAL,
        )
        .unwrap();
        assert_eq!(
            args_chk,
            vec![
                "--start-maximized".to_string(),
                format!("--proxy-pac-url={}", pac),
                check_target,
            ]
        );

        assert!(build_browser_launch_args(
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            "",
            pac,
            def_prof,
            GAME_URL,
            false,
            BROWSER_PROFILE_MODE_ORIGINAL
        )
        .is_err());
    }
}
