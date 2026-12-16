use crate::api::AppState;
use crate::upstream::ping_cdn_latency;
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthItem {
    pub key: String,
    pub name: String,
    pub status: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthReport {
    pub overall: String,
    #[serde(rename = "checkedAt")]
    pub checked_at: i64,
    pub summary: String,
    #[serde(rename = "badCache")]
    pub bad_cache: i64,
    pub items: Vec<HealthItem>,
}

pub async fn run_health_check(app: &AppState) -> HealthReport {
    app.invalidate_system();
    let sys = app.system_state();
    let checked_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut overall = "ok".to_string();
    let mut raise_overall = |st: &str| match st {
        "fail" => overall = "fail".to_string(),
        "warn" if overall == "ok" => overall = "warn".to_string(),
        _ => {}
    };

    let mut items = Vec::with_capacity(6);

    // 1. 双端口物理隔离
    let port_item = if app.is_dual_port() {
        let lan_txt = if app.p.allow_lan.load(Ordering::Relaxed) {
            "局域网已开放（API 仍锁定本机）"
        } else {
            "仅本机回环"
        };
        HealthItem {
            key: "ports".to_string(),
            name: "双端口物理隔离".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "数据代理 {} 与控制面板 {} 已物理分离（{}）",
                app.p.addr,
                app.control_addr(),
                lan_txt
            ),
            hint: String::new(),
        }
    } else {
        HealthItem {
            key: "ports".to_string(),
            name: "双端口物理隔离".to_string(),
            status: "warn".to_string(),
            detail: format!("当前运行在单端口兼容模式（{}）", app.p.addr),
            hint: "建议不要传相同的 -admin-addr，保留自动双端口隔离。".to_string(),
        }
    };
    raise_overall(&port_item.status);
    items.push(port_item);

    // 2. 本机 HTTPS 根证书
    let cert_item = if !cfg!(windows) {
        HealthItem {
            key: "cert".to_string(),
            name: "本机 HTTPS 根证书".to_string(),
            status: "ok".to_string(),
            detail: "非 Windows 环境：请确认已在系统或浏览器信任 ca.crt".to_string(),
            hint: String::new(),
        }
    } else if sys.cert_trusted && sys.old_certs > 0 {
        HealthItem {
            key: "cert".to_string(),
            name: "本机 HTTPS 根证书".to_string(),
            status: "warn".to_string(),
            detail: format!("当前根证书已受信任，但检测到 {} 张旧版本残留证书", sys.old_certs),
            hint: "建议在「本机证书」中清理旧证书，保持证书库整洁。".to_string(),
        }
    } else if sys.cert_trusted {
        HealthItem {
            key: "cert".to_string(),
            name: "本机 HTTPS 根证书".to_string(),
            status: "ok".to_string(),
            detail: "根证书已安装并受系统信任（仅限 *.akamaized.net，绝不触碰其他站点）".to_string(),
            hint: String::new(),
        }
    } else {
        HealthItem {
            key: "cert".to_string(),
            name: "本机 HTTPS 根证书".to_string(),
            status: "fail".to_string(),
            detail: "尚未安装或未信任 GBF-Dock 根证书".to_string(),
            hint: "点击「网络与安全 -> 安装证书」，弹窗选“是”，随后重启浏览器。".to_string(),
        }
    };
    raise_overall(&cert_item.status);
    items.push(cert_item);

    // 3. 系统代理接管 / 独立启动接入
    let bi = app.get_browser_info();
    let acc_mode = app.get_access_mode(&sys);
    let proxy_item = if !cfg!(windows) {
        HealthItem {
            key: "proxy".to_string(),
            name: "加速接入方式".to_string(),
            status: "ok".to_string(),
            detail: format!("请将浏览器代理指向 {}，或通过独立加速浏览器启动", app.p.addr),
            hint: String::new(),
        }
    } else if sys.legacy_pac {
        HealthItem {
            key: "proxy".to_string(),
            name: "加速接入方式".to_string(),
            status: "warn".to_string(),
            detail: "检测到旧版 PAC 设置残留".to_string(),
            hint: "重新开关一次「系统代理接管」即可自动迁移为手动 HTTP 串联模式。".to_string(),
        }
    } else if sys.proxy_enabled {
        HealthItem {
            key: "proxy".to_string(),
            name: "加速接入方式".to_string(),
            status: "ok".to_string(),
            detail: format!("已启用系统代理接管（{}），未修改系统 PAC", app.p.addr),
            hint: String::new(),
        }
    } else if acc_mode == "isolated" && bi.configured && bi.error.is_empty() {
        HealthItem {
            key: "proxy".to_string(),
            name: "加速接入方式".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "独立浏览器模式就绪（{}），免接管系统代理，一键启动即自动生效",
                bi.label
            ),
            hint: String::new(),
        }
    } else if acc_mode == "isolated" {
        HealthItem {
            key: "proxy".to_string(),
            name: "加速接入方式".to_string(),
            status: "warn".to_string(),
            detail: "当前为独立浏览器模式，但尚未选定浏览器".to_string(),
            hint: "请前往「浏览器」页选择 Chromium 浏览器或 .lnk 快捷方式，或在仪表盘切换为「系统代理」模式。".to_string(),
        }
    } else {
        HealthItem {
            key: "proxy".to_string(),
            name: "加速接入方式".to_string(),
            status: "warn".to_string(),
            detail: "当前为系统代理模式，但接管开关未开启".to_string(),
            hint: "请在仪表盘开启「系统代理接管」开关，或切换为「独立浏览器」模式。".to_string(),
        }
    };
    raise_overall(&proxy_item.status);
    items.push(proxy_item);

    // 4. 上游回源通道
    let (mode, up_src, tun, up_alive) = app.upstream_snapshot();
    let up_proxy = app.p.get_upstream();
    let up_item = if !up_proxy.is_empty() && up_alive {
        HealthItem {
            key: "upstream".to_string(),
            name: "上游回源通道".to_string(),
            status: "ok".to_string(),
            detail: format!("模式 {} · 已连通 {}（{}）", mode, up_proxy, up_src),
            hint: String::new(),
        }
    } else if !up_proxy.is_empty() && !up_alive {
        HealthItem {
            key: "upstream".to_string(),
            name: "上游回源通道".to_string(),
            status: "fail".to_string(),
            detail: format!("上游节点 {} 当前无 TCP 响应（{}）", up_proxy, up_src),
            hint: "请确认代理/加速器已启动，或点击「自动检测节点」切换可用端口。".to_string(),
        }
    } else if !tun.is_empty() {
        HealthItem {
            key: "upstream".to_string(),
            name: "上游回源通道".to_string(),
            status: "ok".to_string(),
            detail: format!("已识别加速器 / TUN 虚拟网卡（{}），走直连透明转发", tun),
            hint: String::new(),
        }
    } else {
        HealthItem {
            key: "upstream".to_string(),
            name: "上游回源通道".to_string(),
            status: "warn".to_string(),
            detail: format!("当前为直连回源（{}）", up_src),
            hint: "若平时使用 Clash / v2rayN / 岛风GO，请先启动它们再点击「自动检测节点」。".to_string(),
        }
    };
    raise_overall(&up_item.status);
    items.push(up_item);

    // 5. GBF CDN 连通与延迟
    let up_label = app.upstream_label();
    let cdn_item = match ping_cdn_latency(
        &app.p.tr,
        &app.logs,
        "https://prd-game-a-granbluefantasy.akamaized.net/",
        &up_label,
    )
    .await
    {
        Ok((ms, msg)) => {
            app.last_ping_ms.store(ms, Ordering::Relaxed);
            app.last_ping_at.store(checked_at, Ordering::Relaxed);
            let mut item = HealthItem {
                key: "cdn".to_string(),
                name: "GBF CDN 连通与延迟".to_string(),
                status: "ok".to_string(),
                detail: msg,
                hint: String::new(),
            };
            if ms > 2500 {
                item.status = "warn".to_string();
                item.hint = "CDN 首包延迟较高，建议更换更稳定的游戏加速器节点。".to_string();
            }
            item
        }
        Err(e) => HealthItem {
            key: "cdn".to_string(),
            name: "GBF CDN 连通与延迟".to_string(),
            status: "fail".to_string(),
            detail: e,
            hint: "请检查上游节点或本机网络连接后再测速。".to_string(),
        },
    };
    raise_overall(&cdn_item.status);
    items.push(cdn_item);

    // 6. 本地缓存目录与文件完整性
    let store = Arc::clone(&app.p.store);
    let (checked, bad, bad_bytes) =
        tokio::task::spawn_blocking(move || store.scan_cache_health(true))
            .await
            .unwrap_or((0, 0, 0));
    let (ram_items, ram_used, _) = app.p.store.ram.stats();
    let idx_state = if app.p.store.meta_idx_ready.load(Ordering::Relaxed) {
        "索引已就绪"
    } else {
        "索引建立中"
    };
    let cache_item = if bad > 0 {
        HealthItem {
            key: "cache".to_string(),
            name: "本地缓存完整性".to_string(),
            status: "warn".to_string(),
            detail: format!(
                "共扫描 {} 个缓存文件（RAM 热缓存 {} 个，{}），发现 {} 个异常/损坏件（约 {:.1} KB）",
                checked,
                ram_items,
                idx_state,
                bad,
                bad_bytes as f64 / 1024.0
            ),
            hint: "点击下方「立即清理坏档」可无痛剔除损坏文件，不影响正常缓存。".to_string(),
        }
    } else {
        HealthItem {
            key: "cache".to_string(),
            name: "本地缓存完整性".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "共扫描 {} 个缓存文件（目录：{} · RAM 热缓存 {} 个 / {:.1} MB · {}），全部健康",
                checked,
                app.p.store.get_cache_root().display(),
                ram_items,
                ram_used as f64 / (1024.0 * 1024.0),
                idx_state
            ),
            hint: String::new(),
        }
    };
    raise_overall(&cache_item.status);
    items.push(cache_item);

    let summary = match overall.as_str() {
        "ok" => "全部 6 项指标健康，当前可直接启动游戏畅享缓存加速。",
        "warn" => "基础功能可用，但存在需要留意或可一键优化的提示项。",
        _ => "发现影响正常加速的异常项，请优先按下方建议修复。",
    }
    .to_string();

    HealthReport {
        overall,
        checked_at,
        summary,
        bad_cache: bad,
        items,
    }
}
