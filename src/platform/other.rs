use crate::browser::BrowserCandidate;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct WindowBounds {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub maximized: bool,
}

pub fn install_cert(_der: &[u8]) -> Result<(), String> {
    Err("非 Windows 平台暂不支持自动安装根证书".to_string())
}

pub fn remove_certs<F: Fn(&[u8]) -> bool>(_matcher: F) -> Result<usize, String> {
    Ok(0)
}

pub fn count_certs<F: Fn(&[u8]) -> bool>(_matcher: F) -> usize {
    0
}

pub fn ca_trusted(_ca_der: &[u8], _leaf_der: Option<&[u8]>) -> bool {
    false
}

pub fn open_url(_u: &str) -> Result<(), String> {
    Err("非 Windows 平台暂不支持打开浏览器".to_string())
}

pub fn open_folder(_dir: &str) -> Result<(), String> {
    Err("非 Windows 平台暂不支持打开目录".to_string())
}

pub fn close_panel_window(_title_prefix: &str) {}
pub fn close_native_panel() {}
pub fn focus_native_panel() -> bool {
    false
}
pub fn init_process_dpi_awareness() {}
pub fn launch_native_panel(_url: &str, _wb: WindowBounds) -> Result<(), String> {
    Err("仅 Windows 支持 WebView2 控制面板".to_string())
}
pub fn launch_window(_url: &str) -> Result<(), String> {
    Err("非 Windows 平台暂不支持自动打开窗口".to_string())
}

pub fn query_proxy_state(
    _listen_addr: &str,
    _pac_url: &str,
    _backup_path: &std::path::Path,
) -> (String, String, bool, bool, String, String) {
    (String::new(), String::new(), false, false, String::new(), String::new())
}

pub fn enable_system_proxy(
    _listen_addr: &str,
    _pac_url: &str,
    _backup_path: &std::path::Path,
) -> Result<(), String> {
    Err("非 Windows 平台暂不支持自动设置系统代理".to_string())
}

pub fn disable_system_proxy(
    _listen_addr: &str,
    _pac_url: &str,
    _backup_path: &std::path::Path,
    _fallback_upstream: &str,
) -> Result<(), String> {
    Ok(())
}

pub fn reset_system_proxy(
    _listen_addr: &str,
    _pac_url: &str,
    _backup_path: &std::path::Path,
    _fallback_upstream: &str,
) -> Result<(), String> {
    Ok(())
}

pub fn is_proxy_server_self(_server: &str, _listen_addr: &str) -> bool {
    false
}

pub fn saved_backup_pac(
    _backup_path: &std::path::Path,
    _listen_addr: &str,
    _own_pac: &str,
) -> String {
    String::new()
}

pub fn saved_backup_server(_backup_path: &std::path::Path, _listen_addr: &str) -> String {
    String::new()
}

pub fn get_auto_start() -> bool {
    false
}

pub fn set_auto_start(_enable: bool) -> Result<(), String> {
    Err("仅 Windows 支持开机自启".to_string())
}

pub fn detect_installed_browsers() -> Vec<BrowserCandidate> {
    Vec::new()
}

pub fn pick_folder_dialog(_title: &str) -> Result<(String, bool), String> {
    Err("仅 Windows 支持原生文件夹选择框".to_string())
}

pub fn pick_browser_file_dialog(_title: &str) -> Result<(String, bool), String> {
    Err("仅 Windows 支持原生文件选择框".to_string())
}

pub fn resolve_shortcut_lnk(_lnk_path: &str) -> Result<(String, String, String), String> {
    Err("仅 Windows 支持 .lnk 快捷方式解析".to_string())
}

pub fn is_browser_instance_running(_target_exe: &str, _explicit_dir: &str) -> bool {
    false
}

pub fn close_browser_processes_gracefully(
    _target_exe: &str,
    _explicit_dir: &str,
) -> Result<(), String> {
    Ok(())
}

pub fn launch_browser_process(
    _exe_path: &str,
    _args: &[String],
    _work_dir: &str,
) -> Result<(), String> {
    Err("仅 Windows 支持拉起独立浏览器".to_string())
}

pub fn confirm_restart_browser_dialog(_label: &str) -> bool {
    false
}

pub fn fatal_message_box(msg: &str) -> ! {
    eprintln!("{}", msg);
    std::process::exit(1);
}

pub fn detect_tun_adapter() -> String {
    String::new()
}

pub fn local_lan_ipv4s() -> Vec<String> {
    Vec::new()
}

pub fn start_tray<T: TrayAppActions + Send + Sync + 'static>(_app: Arc<T>) -> bool {
    false
}

pub fn tray_notify(_title: &str, _text: &str) {}
pub fn remove_tray() {}

#[derive(Debug, Clone, Default)]
pub struct TrayFlyoutStats {
    pub hits: i64,
    pub merged: i64,
    pub misses: i64,
    pub cached_files: i64,
    pub cached_bytes: i64,
    pub proxy_active: bool,
    pub isolated_ready: bool,
}

pub trait TrayAppActions: Send + Sync {
    fn show_window_blocking(&self);
    fn launch_game_from_tray(&self);
    fn request_exit(&self);
    fn flyout_stats(&self) -> TrayFlyoutStats;
}
