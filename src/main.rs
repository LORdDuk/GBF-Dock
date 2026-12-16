#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use gbf_dock::api::{serve_admin_connection, AppState};
use gbf_dock::config::{
    ask_running_instance_to_show, bind_listeners_with_fallback, resolve_certs_dir, user_config_dir,
    BindOutcome, APP_CONFIG_DIR_NAME, APP_VERSION,
};
use gbf_dock::logging::LogRing;
use gbf_dock::platform::{fatal_message_box, init_process_dpi_awareness, start_tray, tray_notify};
use gbf_dock::proxy::ProxyState;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

struct CliArgs {
    addr: String,
    addr_explicit: bool,
    admin_addr: String,
    admin_addr_explicit: bool,
    dir: PathBuf,
    ttl: Duration,
    upstream_set: bool,
    upstream_proxy: String,
    minimized: bool,
}

fn parse_go_duration(s: &str) -> Option<Duration> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let mut total_ns: u128 = 0;
    let mut i = 0;
    let bytes = trimmed.as_bytes();
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start {
            return None;
        }
        let num: f64 = trimmed[num_start..i].parse().ok()?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let mult_ns: f64 = match &trimmed[unit_start..i] {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            _ => return None,
        };
        total_ns += (num * mult_ns) as u128;
    }
    Some(Duration::from_nanos(total_ns.min(u64::MAX as u128) as u64))
}

fn parse_cli_args() -> CliArgs {
    let exe = std::env::current_exe().unwrap_or_default();
    let default_dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let mut out = CliArgs {
        addr: "127.0.0.1:8765".to_string(),
        addr_explicit: false,
        admin_addr: String::new(),
        admin_addr_explicit: false,
        dir: default_dir,
        ttl: Duration::from_secs(24 * 3600),
        upstream_set: false,
        upstream_proxy: String::new(),
        minimized: false,
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let (key, val_opt) = if let Some(rest) = a.strip_prefix("--").or_else(|| a.strip_prefix('-')) {
            if let Some((k, v)) = rest.split_once('=') {
                (k, Some(v.to_string()))
            } else {
                (rest, None)
            }
        } else {
            i += 1;
            continue;
        };

        let next_val = |idx: &mut usize, inline: Option<String>| -> Option<String> {
            if let Some(v) = inline {
                Some(v)
            } else if *idx + 1 < args.len() {
                *idx += 1;
                Some(args[*idx].clone())
            } else {
                None
            }
        };

        match key {
            "addr" => {
                if let Some(v) = next_val(&mut i, val_opt) {
                    out.addr = v;
                    out.addr_explicit = true;
                }
            }
            "admin-addr" => {
                if let Some(v) = next_val(&mut i, val_opt) {
                    out.admin_addr = v;
                    out.admin_addr_explicit = true;
                }
            }
            "dir" => {
                if let Some(v) = next_val(&mut i, val_opt) {
                    out.dir = PathBuf::from(v);
                }
            }
            "ttl" => {
                if let Some(v) = next_val(&mut i, val_opt) {
                    if let Some(d) = parse_go_duration(&v) {
                        out.ttl = d;
                    }
                }
            }
            "upstream-proxy" => {
                out.upstream_set = true;
                out.upstream_proxy = next_val(&mut i, val_opt).unwrap_or_default();
            }
            "minimized" => {
                if let Some(v) = val_opt {
                    out.minimized = !matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "no");
                } else {
                    out.minimized = true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

#[tokio::main]
async fn main() {
    init_process_dpi_awareness();
    let cli = parse_cli_args();
    let echo_stderr = cfg!(debug_assertions);
    let logs = Arc::new(LogRing::new(echo_stderr));

    let recorded_admin = if !cli.addr_explicit {
        user_config_dir()
            .map(|d| d.join(APP_CONFIG_DIR_NAME).join("running-admin.addr"))
            .and_then(|p| std::fs::read_to_string(p).ok())
    } else {
        None
    };

    let bound = match bind_listeners_with_fallback(
        &cli.addr,
        &cli.admin_addr,
        !cli.addr_explicit,
        !cli.admin_addr_explicit,
        recorded_admin.as_deref(),
        ask_running_instance_to_show,
    )
    .await
    {
        Ok(BindOutcome::WokeExisting) => return,
        Ok(BindOutcome::Bound(b)) => b,
        Err(e) => fatal_message_box(&e),
    };

    let data_ln = bound.data_ln;
    let admin_ln = bound.admin_ln;
    let data_addr = bound.data_addr;
    let admin_addr = bound.admin_addr;

    let log_ref = Arc::clone(&logs);
    let cert_dir = resolve_certs_dir(&cli.dir, &|m| log_ref.log_line(m));
    let p = match ProxyState::new(
        cli.dir.clone(),
        cert_dir,
        data_addr.clone(),
        cli.ttl,
        Arc::clone(&logs),
        Vec::new(),
    ) {
        Ok(p) => p,
        Err(e) => fatal_message_box(&format!("无法初始化代理核心：{}", e)),
    };

    let app = AppState::new(Arc::clone(&p), Arc::clone(&logs), admin_addr.clone());
    if bound.fell_back {
        logs.log_line(format!(
            "默认端口 {} 已被其他程序占用，已自动顺延至 数据 {} · 控制 {}",
            cli.addr, data_addr, app.control_addr()
        ));
    }
    if !cli.addr_explicit {
        app.set_running_addr_file(app.config_base_dir().join("running-admin.addr"));
    }
    app.init_upstream(cli.upstream_set, &cli.upstream_proxy).await;

    // Periodic meta index flusher & 10-min stats logger
    {
        let p_flush = Arc::clone(&p);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.tick().await;
            loop {
                interval.tick().await;
                if p_flush.store.meta_idx_dirty.load(Ordering::Relaxed) {
                    let p2 = Arc::clone(&p_flush);
                    let _ = tokio::task::spawn_blocking(move || p2.store.save_meta_index()).await;
                }
            }
        });
    }
    {
        let p_stat = Arc::clone(&p);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(600));
            interval.tick().await;
            let mut last = String::new();
            loop {
                interval.tick().await;
                let s = p_stat.stats_summary();
                if s != last {
                    p_stat.logs.log_line(&s);
                    last = s;
                }
            }
        });
    }

    // Spawn data proxy listener (hot-swappable via /api/lan-on & /api/lan-off)
    app.attach_data_listener(data_ln, data_addr.clone()).await;

    // Spawn admin listener
    if let Some(adm_ln) = admin_ln {
        let app_srv = Arc::clone(&app);
        tokio::spawn(async move {
            while let Ok((stream, remote)) = adm_ln.accept().await {
                let a_c = Arc::clone(&app_srv);
                tokio::spawn(async move {
                    serve_admin_connection(a_c, stream, remote).await;
                });
            }
        });
    }

    if app.get_allow_lan() {
        match app.apply_allow_lan(true).await {
            Ok(m) => logs.log_line(m),
            Err(e) => logs.log_line(format!("启动开启局域网共享失败（已保持仅本机监听）：{}", e)),
        }
    }

    // Signal handler
    {
        let app_sig = Arc::clone(&app);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            app_sig.exit();
        });
    }

    let tray_ok = start_tray(Arc::clone(&app));
    app.tray.store(tray_ok, Ordering::Relaxed);
    if tray_ok && !cli.minimized {
        if let Some(cfg_dir) = p.cert_dir.parent() {
            let hint = cfg_dir.join("tray-hint-shown");
            if !hint.exists() {
                tray_notify(
                    "GBF-Dock 在托盘里运行",
                    "单击图标可快速查看命中率与缓存大小，双击打开控制面板，右键彻底退出。",
                );
                let _ = std::fs::write(&hint, b"");
            }
        }
    }

    logs.log_line(format!(
        "GBF-Dock v{} 已启动 数据 {} · 控制 {}，缓存目录：{}，上游代理：{}",
        APP_VERSION,
        data_addr,
        app.control_addr(),
        p.store.get_cache_root().display(),
        app.upstream_label()
    ));

    if !cli.minimized || !tray_ok {
        let app_win = Arc::clone(&app);
        std::thread::spawn(move || app_win.show_window());
    }

    app.quit_notify.notified().await;
    app.cleanup_on_exit();
}
