use crate::browser::BrowserCandidate;
use crate::config::{
    is_loopback_host, is_self_host_port, user_config_dir, APP_CONFIG_DIR_NAME, APP_NAME,
    APP_VERSION, PANEL_MIN_HEIGHT_DIP, PANEL_MIN_WIDTH_DIP, PANEL_TITLE,
};
use crate::upstream::extract_upstream_url;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, OsStr};
use std::fs;
use std::net::{IpAddr, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use url::Url;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_SHARING_VIOLATION, HWND, POINT, RECT,
};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinInet::{
    InternetQueryOptionW, InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION,
    INTERNET_OPTION_PROXY_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH, INTERNET_PER_CONN_AUTOCONFIG_URL,
    INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTION_LISTW,
    INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_PROXY_SERVER, PROXY_TYPE_AUTO_PROXY_URL,
    PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
};
use windows_sys::Win32::Networking::WinSock::{AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};
use windows_sys::Win32::Security::Cryptography::{
    CertAddCertificateContextToStore, CertCloseStore, CertCreateCertificateContext,
    CertDeleteCertificateFromStore, CertDuplicateCertificateContext, CertEnumCertificatesInStore,
    CertFreeCertificateChain, CertFreeCertificateContext, CertGetCertificateChain,
    CertOpenSystemStoreW, CertVerifyCertificateChainPolicy, CERT_CHAIN_PARA,
    CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_SSL, CERT_CHAIN_POLICY_STATUS,
    CERT_STORE_ADD_USE_EXISTING, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, OPEN_EXISTING,
};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumWindows, GetCursorPos, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindow,
    IsWindowVisible, IsZoomed, MessageBoxW, PostMessageW, SetForegroundWindow, SetWindowPos,
    ShowWindow, SystemParametersInfoW, IDYES, MB_ICONERROR, MB_ICONQUESTION, MB_TOPMOST, MB_YESNO,
    SPI_GETWORKAREA, SWP_NOACTIVATE, SWP_NOZORDER, SW_MAXIMIZE, SW_RESTORE, SW_SHOWNORMAL,
    WM_CLOSE,
};

#[link(name = "kernel32")]
extern "system" {
    fn GlobalFree(hmem: *mut c_void) -> *mut c_void;
}

pub const DEFAULT_PROXY_BYPASS: &str = "localhost;127.*;10.*;172.16.*;192.168.*;<local>";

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

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct WindowBounds {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub maximized: bool,
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub unsafe fn wide_ptr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

#[allow(dead_code)]
pub fn wide_buf_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

pub unsafe fn get_proc(dll: &str, name: &str) -> Option<*const c_void> {
    let dll_w = to_wide_null(dll);
    let mut hmod = GetModuleHandleW(dll_w.as_ptr());
    if hmod.is_null() {
        hmod = LoadLibraryW(dll_w.as_ptr());
    }
    if hmod.is_null() {
        return None;
    }
    let mut c_name = name.as_bytes().to_vec();
    c_name.push(0);
    GetProcAddress(hmod, c_name.as_ptr()).map(|f| f as *const c_void)
}

pub fn system_dpi_scale() -> f64 {
    unsafe {
        if let Some(p) = get_proc("user32.dll", "GetDpiForSystem") {
            let f: extern "system" fn() -> u32 = std::mem::transmute(p);
            let dpi = f();
            if dpi >= 96 {
                return dpi as f64 / 96.0;
            }
        }
    }
    1.0
}

pub fn window_dpi_scale(hwnd: HWND) -> f64 {
    if !hwnd.is_null() {
        unsafe {
            if let Some(p) = get_proc("user32.dll", "GetDpiForWindow") {
                let f: extern "system" fn(HWND) -> u32 = std::mem::transmute(p);
                let dpi = f(hwnd);
                if dpi >= 96 {
                    return dpi as f64 / 96.0;
                }
            }
        }
    }
    system_dpi_scale()
}

pub fn work_area_for_point(pt: POINT) -> RECT {
    unsafe {
        let hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
        if !hmon.is_null() {
            let mut mi: MONITORINFO = std::mem::zeroed();
            mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
            if GetMonitorInfoW(hmon, &mut mi) != 0 {
                return mi.rcWork;
            }
        }
        let mut rc: RECT = std::mem::zeroed();
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut rc as *mut _ as *mut c_void, 0);
        rc
    }
}

pub fn is_windows_light_theme() -> bool {
    unsafe {
        let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        let mut hk = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return false;
        }
        let val_name = to_wide_null("AppsUseLightTheme");
        let mut typ = 0u32;
        let mut data = 0u32;
        let mut size = 4u32;
        let rc = RegQueryValueExW(
            hk,
            val_name.as_ptr(),
            null(),
            &mut typ,
            &mut data as *mut u32 as *mut u8,
            &mut size,
        );
        RegCloseKey(hk);
        rc == 0 && typ == REG_DWORD && data == 1
    }
}

pub fn window_bounds_path() -> PathBuf {
    if let Some(base) = user_config_dir() {
        return base.join(APP_CONFIG_DIR_NAME).join("window.json");
    }
    let exe = std::env::current_exe().unwrap_or_default();
    exe.parent()
        .unwrap_or_else(|| Path::new("."))
        .join("window.json")
}

pub fn load_window_bounds() -> Option<WindowBounds> {
    let b = fs::read(window_bounds_path()).ok()?;
    let wb: WindowBounds = serde_json::from_slice(&b).ok()?;
    if wb.width < 320 || wb.height < 240 {
        return None;
    }
    Some(wb)
}

pub fn save_window_bounds(wb: &WindowBounds) {
    if wb.width < 400 || wb.height < 320 {
        return;
    }
    let p = window_bounds_path();
    if let Some(parent) = p.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    if let Ok(data) = serde_json::to_vec_pretty(wb) {
        let _ = fs::write(&p, data);
    }
}

pub fn clamp_bounds_to_work_area(saved: Option<WindowBounds>) -> WindowBounds {
    let scale = system_dpi_scale();
    let calc_min = |work_w: i32, work_h: i32| -> (i32, i32) {
        let mut min_w = (PANEL_MIN_WIDTH_DIP as f64 * scale) as i32;
        let mut min_h = (PANEL_MIN_HEIGHT_DIP as f64 * scale) as i32;
        if work_w > 0 && min_w > work_w {
            min_w = work_w;
        }
        if work_h > 0 && min_h > work_h {
            min_h = work_h;
        }
        (min_w, min_h)
    };

    let Some(mut wb) = saved else {
        let mut pt = POINT { x: 0, y: 0 };
        unsafe {
            GetCursorPos(&mut pt);
        }
        let work = work_area_for_point(pt);
        let work_w = work.right - work.left;
        let work_h = work.bottom - work.top;
        let mut w = (1160.0 * scale) as i32;
        let mut h = (760.0 * scale) as i32;
        if work_w > 0 && w > work_w * 9 / 10 {
            w = work_w * 9 / 10;
        }
        if work_h > 0 && h > work_h * 9 / 10 {
            h = work_h * 9 / 10;
        }
        let (min_w, min_h) = calc_min(work_w, work_h);
        w = w.max(min_w);
        h = h.max(min_h);
        return WindowBounds {
            x: work.left + (work_w - w) / 2,
            y: work.top + (work_h - h) / 2,
            width: w,
            height: h,
            maximized: false,
        };
    };

    let center = POINT {
        x: wb.x + wb.width / 2,
        y: wb.y + wb.height / 2,
    };
    let work = work_area_for_point(center);
    let work_w = work.right - work.left;
    let work_h = work.bottom - work.top;
    let (min_w, min_h) = calc_min(work_w, work_h);
    wb.width = wb.width.max(min_w);
    wb.height = wb.height.max(min_h);
    if work_w > 0 && wb.width > work_w {
        wb.width = work_w;
    }
    if work_h > 0 && wb.height > work_h {
        wb.height = work_h;
    }
    if wb.x < work.left {
        wb.x = work.left;
    }
    if wb.y < work.top {
        wb.y = work.top;
    }
    if wb.x + wb.width > work.right {
        wb.x = work.right - wb.width;
    }
    if wb.y + wb.height > work.bottom {
        wb.y = work.bottom - wb.height;
    }
    wb
}

// =========================================================================
// Certificate Store (CurrentUser\ROOT)
// =========================================================================

pub fn install_cert(der: &[u8]) -> Result<(), String> {
    if der.is_empty() {
        return Err("证书为空".to_string());
    }
    unsafe {
        let root_w = to_wide_null("ROOT");
        let store = CertOpenSystemStoreW(0, root_w.as_ptr());
        if store.is_null() {
            return Err(format!("打开系统根证书库失败（错误码 {}）", GetLastError()));
        }
        let ctx = CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
        );
        if ctx.is_null() {
            CertCloseStore(store, 0);
            return Err(format!("解析根证书上下文失败（错误码 {}）", GetLastError()));
        }
        let ok = CertAddCertificateContextToStore(
            store,
            ctx,
            CERT_STORE_ADD_USE_EXISTING,
            null_mut(),
        );
        let err_code = GetLastError();
        CertFreeCertificateContext(ctx);
        CertCloseStore(store, 0);
        if ok == 0 {
            return Err(format!("证书没有安装（错误码 {}），弹出确认窗口时请选择“是”", err_code));
        }
        Ok(())
    }
}

pub fn count_certs<F: Fn(&[u8]) -> bool>(matcher: F) -> usize {
    let mut n = 0usize;
    unsafe {
        let root_w = to_wide_null("ROOT");
        let store = CertOpenSystemStoreW(0, root_w.as_ptr());
        if store.is_null() {
            return 0;
        }
        let mut ctx = null();
        loop {
            ctx = CertEnumCertificatesInStore(store, ctx);
            if ctx.is_null() {
                break;
            }
            let c = &*ctx;
            if !c.pbCertEncoded.is_null() && c.cbCertEncoded > 0 {
                let slice = std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize);
                if matcher(slice) {
                    n += 1;
                }
            }
        }
        CertCloseStore(store, 0);
    }
    n
}

pub fn remove_certs<F: Fn(&[u8]) -> bool>(matcher: F) -> Result<usize, String> {
    let mut n = 0usize;
    unsafe {
        let root_w = to_wide_null("ROOT");
        let store = CertOpenSystemStoreW(0, root_w.as_ptr());
        if store.is_null() {
            return Err(format!("打开系统根证书库失败（错误码 {}）", GetLastError()));
        }
        let mut ctx = null();
        let mut err_out: Option<String> = None;
        loop {
            ctx = CertEnumCertificatesInStore(store, ctx);
            if ctx.is_null() {
                break;
            }
            let c = &*ctx;
            let matches = if !c.pbCertEncoded.is_null() && c.cbCertEncoded > 0 {
                let slice = std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize);
                matcher(slice)
            } else {
                false
            };
            if !matches {
                continue;
            }
            let dup = CertDuplicateCertificateContext(ctx);
            if CertDeleteCertificateFromStore(dup) == 0 {
                err_out = Some(format!(
                    "证书没有删除（错误码 {}），弹出确认窗口时请选择“是”",
                    GetLastError()
                ));
                CertFreeCertificateContext(ctx);
                break;
            }
            n += 1;
        }
        CertCloseStore(store, 0);
        if let Some(e) = err_out {
            return Err(e);
        }
    }
    Ok(n)
}

#[repr(C)]
struct SslExtraPolicyPara {
    cb_size: u32,
    dw_auth_type: u32,
    fdw_checks: u32,
    pwsz_server_name: *mut u16,
}

pub fn ca_trusted(_ca_der: &[u8], leaf_der: Option<&[u8]>) -> bool {
    let Some(der) = leaf_der else {
        return false;
    };
    if der.is_empty() {
        return false;
    }
    unsafe {
        let ctx = CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
        );
        if ctx.is_null() {
            return false;
        }
        let mut chain_para: CERT_CHAIN_PARA = std::mem::zeroed();
        chain_para.cbSize = std::mem::size_of::<CERT_CHAIN_PARA>() as u32;
        let mut chain_ctx = null_mut();
        let got_chain = CertGetCertificateChain(
            0, // HCCE_CURRENT_USER
            ctx,
            null(),
            null_mut(),
            &chain_para,
            0,
            null_mut(),
            &mut chain_ctx,
        );
        if got_chain == 0 || chain_ctx.is_null() {
            CertFreeCertificateContext(ctx);
            return false;
        }
        let mut srv_w = to_wide_null("prd-game-a-granbluefantasy.akamaized.net");
        let mut extra = SslExtraPolicyPara {
            cb_size: std::mem::size_of::<SslExtraPolicyPara>() as u32,
            dw_auth_type: 2, // AUTHTYPE_SERVER
            fdw_checks: 0,
            pwsz_server_name: srv_w.as_mut_ptr(),
        };
        let mut pol_para: CERT_CHAIN_POLICY_PARA = std::mem::zeroed();
        pol_para.cbSize = std::mem::size_of::<CERT_CHAIN_POLICY_PARA>() as u32;
        pol_para.pvExtraPolicyPara = &mut extra as *mut _ as *mut c_void;
        let mut pol_status: CERT_CHAIN_POLICY_STATUS = std::mem::zeroed();
        pol_status.cbSize = std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>() as u32;
        let ok = CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_SSL,
            chain_ctx,
            &pol_para,
            &mut pol_status,
        );
        CertFreeCertificateChain(chain_ctx);
        CertFreeCertificateContext(ctx);
        ok != 0 && pol_status.dwError == 0
    }
}

// =========================================================================
// Shell Open / Find Window / Focus / Launch
// =========================================================================

pub fn shell_open(file: &str, args: &str) -> Result<(), String> {
    let file_s = file.to_string();
    let args_s = args.to_string();
    std::thread::spawn(move || unsafe {
        let hr = CoInitializeEx(null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
        let verb = to_wide_null("open");
        let f_w = to_wide_null(&file_s);
        let a_w = if args_s.is_empty() {
            None
        } else {
            Some(to_wide_null(&args_s))
        };
        let r = ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            f_w.as_ptr(),
            a_w.as_ref().map(|v| v.as_ptr()).unwrap_or(null()),
            null(),
            SW_SHOWNORMAL,
        ) as isize;
        if hr >= 0 {
            CoUninitialize();
        }
        if r <= 32 {
            Err(format!("无法打开 {}（错误码 {}）", file_s, r))
        } else {
            Ok(())
        }
    })
    .join()
    .map_err(|_| "shell_open 线程异常".to_string())?
}

pub fn open_url(u: &str) -> Result<(), String> {
    shell_open(u, "")
}

pub fn open_folder(dir: &str) -> Result<(), String> {
    shell_open(dir, "")
}

struct EnumFindState {
    prefix: String,
    found: HWND,
}

unsafe extern "system" fn enum_find_cb(hwnd: HWND, lparam: isize) -> i32 {
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 || len > 512 {
        return 1;
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
    let title = wide_buf_to_string(&buf);
    let st = &mut *(lparam as *mut EnumFindState);
    if title.contains(&st.prefix) {
        st.found = hwnd;
        return 0;
    }
    1
}

pub fn find_panel_window(title_prefix: &str) -> HWND {
    if title_prefix.is_empty() {
        return null_mut();
    }
    let mut st = EnumFindState {
        prefix: title_prefix.to_string(),
        found: null_mut(),
    };
    unsafe {
        EnumWindows(Some(enum_find_cb), &mut st as *mut EnumFindState as isize);
    }
    st.found
}

pub fn close_panel_window(title_prefix: &str) {
    crate::platform::close_native_panel();
    if title_prefix.is_empty() {
        return;
    }
    let mut closed = HashSet::new();
    for _ in 0..8 {
        let hwnd = find_panel_window(title_prefix);
        if hwnd.is_null() {
            break;
        }
        let key = hwnd as usize;
        if closed.insert(key) {
            unsafe {
                if IsIconic(hwnd) == 0 {
                    if IsZoomed(hwnd) != 0 {
                        if let Some(mut wb) = load_window_bounds() {
                            if !wb.maximized {
                                wb.maximized = true;
                                save_window_bounds(&wb);
                            }
                        }
                    } else {
                        let mut rc: RECT = std::mem::zeroed();
                        if GetWindowRect(hwnd, &mut rc) != 0 {
                            let w = rc.right - rc.left;
                            let h = rc.bottom - rc.top;
                            if w >= 400 && h >= 320 {
                                save_window_bounds(&WindowBounds {
                                    x: rc.left,
                                    y: rc.top,
                                    width: w,
                                    height: h,
                                    maximized: false,
                                });
                            }
                        }
                    }
                }
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn focus_existing_window(title_prefix: &str) -> bool {
    if crate::platform::focus_native_panel() {
        return true;
    }
    let hwnd = find_panel_window(title_prefix);
    if hwnd.is_null() {
        return false;
    }
    unsafe {
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        BringWindowToTop(hwnd);
        SetForegroundWindow(hwnd);
    }
    true
}

fn launch_lock() -> &'static Mutex<Option<Instant>> {
    static LOCK: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(None))
}

pub fn launch_window(url: &str) -> Result<(), String> {
    let mut last = launch_lock().lock().expect("launch lock");
    let saved = load_window_bounds();
    let wb = clamp_bounds_to_work_area(saved);

    if focus_existing_window(PANEL_TITLE) {
        return Ok(());
    }
    if let Some(prev) = *last {
        if prev.elapsed() < Duration::from_millis(1500) {
            return Ok(());
        }
    }
    *last = Some(Instant::now());
    drop(last);

    if crate::platform::launch_native_panel(url, wb.clone()).is_ok() {
        return Ok(());
    }

    let scale = system_dpi_scale();
    let dip_x = (wb.x as f64 / scale) as i32;
    let dip_y = (wb.y as f64 / scale) as i32;
    let dip_w = (wb.width as f64 / scale) as i32;
    let dip_h = (wb.height as f64 / scale) as i32;
    let panel_dir = window_bounds_path()
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("panel-profile");
    let _ = fs::create_dir_all(&panel_dir);
    let args = format!(
        r#"--user-data-dir="{}" --no-first-run --no-default-browser-check --app={} --window-position={},{} --window-size={},{}"#,
        panel_dir.display(),
        url,
        dip_x,
        dip_y,
        dip_w,
        dip_h
    );

    if shell_open("msedge", &args).is_ok() || shell_open("chrome", &args).is_ok() {
        return Ok(());
    }
    open_url(url)
}

// =========================================================================
// WinINet System Proxy
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProxyBackup {
    pub flags: u32,
    #[serde(rename = "proxyServer")]
    pub proxy_server: String,
    #[serde(rename = "proxyBypass")]
    pub proxy_bypass: String,
    #[serde(rename = "autoConfig")]
    pub auto_config: String,
}

unsafe fn take_wininet_string(p: *mut u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = wide_ptr_to_string(p);
    GlobalFree(p as *mut c_void);
    s
}

pub fn query_full_proxy() -> Result<(u32, String, String, String), String> {
    unsafe {
        let mut opts: [INTERNET_PER_CONN_OPTIONW; 4] = std::mem::zeroed();
        opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
        opts[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
        opts[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
        opts[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;

        let mut list: INTERNET_PER_CONN_OPTION_LISTW = std::mem::zeroed();
        list.dwSize = std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
        list.dwOptionCount = 4;
        list.pOptions = opts.as_mut_ptr();
        let mut size = list.dwSize;
        if InternetQueryOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            &mut list as *mut _ as *mut c_void,
            &mut size,
        ) == 0
        {
            return Err(format!("读取系统代理设置失败（错误码 {}）", GetLastError()));
        }
        let flags = opts[0].Value.dwValue;
        let server = take_wininet_string(opts[1].Value.pszValue);
        let bypass = take_wininet_string(opts[2].Value.pszValue);
        let pac = take_wininet_string(opts[3].Value.pszValue);
        Ok((flags, server, bypass, pac))
    }
}

pub fn set_full_proxy(flags: u32, server: &str, bypass: &str, pac: &str) -> Result<(), String> {
    unsafe {
        let mut srv_w = to_wide_null(server);
        let mut byp_w = to_wide_null(bypass);
        let mut pac_w = to_wide_null(pac);

        let mut opts: [INTERNET_PER_CONN_OPTIONW; 4] = std::mem::zeroed();
        opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
        opts[0].Value.dwValue = flags;
        opts[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
        opts[1].Value.pszValue = srv_w.as_mut_ptr();
        opts[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
        opts[2].Value.pszValue = byp_w.as_mut_ptr();
        opts[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
        opts[3].Value.pszValue = pac_w.as_mut_ptr();

        let mut list: INTERNET_PER_CONN_OPTION_LISTW = std::mem::zeroed();
        list.dwSize = std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
        list.dwOptionCount = 4;
        list.pOptions = opts.as_mut_ptr();

        if InternetSetOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            &mut list as *mut _ as *mut c_void,
            list.dwSize,
        ) == 0
        {
            return Err(format!("修改系统代理设置失败（错误码 {}）", GetLastError()));
        }
        InternetSetOptionW(null(), INTERNET_OPTION_PROXY_SETTINGS_CHANGED, null(), 0);
        InternetSetOptionW(null(), INTERNET_OPTION_REFRESH, null(), 0);
        Ok(())
    }
}

pub fn is_proxy_server_self(server: &str, listen_addr: &str) -> bool {
    let s = server.trim();
    if s.is_empty() || listen_addr.is_empty() {
        return false;
    }
    if !s.contains('=') {
        return is_self_host_port(s, listen_addr);
    }
    for part in s.split(';') {
        if let Some((_, v)) = part.trim().split_once('=') {
            let v = v.trim();
            if !v.is_empty() && is_self_host_port(v, listen_addr) {
                return true;
            }
        }
    }
    false
}

fn load_proxy_backup(backup_path: &Path, listen_addr: &str) -> Option<ProxyBackup> {
    let b = fs::read(backup_path).ok()?;
    let bk: ProxyBackup = serde_json::from_slice(&b).ok()?;
    if is_proxy_server_self(&bk.proxy_server, listen_addr) {
        return None;
    }
    Some(bk)
}

pub fn saved_backup_server(backup_path: &Path, listen_addr: &str) -> String {
    let Some(bk) = load_proxy_backup(backup_path, listen_addr) else {
        return String::new();
    };
    if bk.flags & PROXY_TYPE_PROXY == 0 {
        return String::new();
    }
    bk.proxy_server
}

pub fn saved_backup_pac(backup_path: &Path, listen_addr: &str, own_pac_url: &str) -> String {
    let Some(bk) = load_proxy_backup(backup_path, listen_addr) else {
        return String::new();
    };
    if bk.flags & PROXY_TYPE_AUTO_PROXY_URL == 0
        || bk.auto_config.is_empty()
        || bk.auto_config == own_pac_url
    {
        return String::new();
    }
    bk.auto_config
}

pub fn query_proxy_state(
    listen_addr: &str,
    pac_url: &str,
    backup_path: &Path,
) -> (String, String, bool, bool, String, String) {
    let Ok((flags, server, _, url_str)) = query_full_proxy() else {
        return (
            String::new(),
            String::new(),
            false,
            false,
            String::new(),
            String::new(),
        );
    };
    let mut pac = String::new();
    let mut legacy_pac = false;
    if flags & PROXY_TYPE_AUTO_PROXY_URL != 0 {
        pac = url_str.clone();
        legacy_pac = url_str == pac_url;
    }
    let mut manual_proxy = String::new();
    let mut enabled = false;
    if flags & PROXY_TYPE_PROXY != 0 {
        manual_proxy = server.clone();
        enabled = is_proxy_server_self(&server, listen_addr);
    }
    let saved_upstream = saved_backup_server(backup_path, listen_addr);
    let saved_pac = saved_backup_pac(backup_path, listen_addr, pac_url);
    (pac, manual_proxy, enabled, legacy_pac, saved_upstream, saved_pac)
}

pub fn enable_system_proxy(
    listen_addr: &str,
    pac_url: &str,
    backup_path: &Path,
) -> Result<(), String> {
    enable_system_proxy_with(listen_addr, pac_url, backup_path, query_full_proxy, set_full_proxy)
}

fn enable_system_proxy_with<Q, S>(
    listen_addr: &str,
    pac_url: &str,
    backup_path: &Path,
    query_fn: Q,
    set_fn: S,
) -> Result<(), String>
where
    Q: FnOnce() -> Result<(u32, String, String, String), String>,
    S: FnOnce(u32, &str, &str, &str) -> Result<(), String>,
{
    let (flags, server, bypass, pac) = query_fn()?;
    if !is_proxy_server_self(&server, listen_addr) {
        let mut bk = ProxyBackup {
            flags,
            proxy_server: server,
            proxy_bypass: bypass.clone(),
            auto_config: pac,
        };
        if bk.auto_config == pac_url {
            bk.auto_config.clear();
            bk.flags &= !PROXY_TYPE_AUTO_PROXY_URL;
        }
        let data = serde_json::to_vec_pretty(&bk)
            .map_err(|e| format!("序列化系统代理备份失败（已中止接管）：{}", e))?;
        crate::config::atomic_write_file(backup_path, &data).map_err(|e| {
            format!(
                "写入系统代理备份失败（已中止接管以保护原有代理设置）：{}",
                e
            )
        })?;
    }
    let new_bypass = if bypass.trim().is_empty() {
        DEFAULT_PROXY_BYPASS.to_string()
    } else {
        bypass.trim().to_string()
    };
    set_fn(
        PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
        listen_addr,
        &new_bypass,
        "",
    )
}

pub fn disable_system_proxy(
    listen_addr: &str,
    pac_url: &str,
    backup_path: &Path,
    fallback_upstream: &str,
) -> Result<(), String> {
    let (flags, server, _, pac) = query_full_proxy()?;
    let our_manual = (flags & PROXY_TYPE_PROXY != 0) && is_proxy_server_self(&server, listen_addr);
    let our_pac = (flags & PROXY_TYPE_AUTO_PROXY_URL != 0) && pac == pac_url;
    if !our_manual && !our_pac {
        let _ = fs::remove_file(backup_path);
        return Ok(());
    }
    restore_proxy_from_backup(listen_addr, pac_url, backup_path, fallback_upstream)
}

pub fn reset_system_proxy(
    listen_addr: &str,
    pac_url: &str,
    backup_path: &Path,
    fallback_upstream: &str,
) -> Result<(), String> {
    restore_proxy_from_backup(listen_addr, pac_url, backup_path, fallback_upstream)
}

fn restore_proxy_from_backup(
    listen_addr: &str,
    pac_url: &str,
    backup_path: &Path,
    fallback_upstream: &str,
) -> Result<(), String> {
    restore_proxy_from_backup_with(
        listen_addr,
        pac_url,
        backup_path,
        fallback_upstream,
        set_full_proxy,
    )
}

fn restore_proxy_from_backup_with<S>(
    listen_addr: &str,
    pac_url: &str,
    backup_path: &Path,
    fallback_upstream: &str,
    set_fn: S,
) -> Result<(), String>
where
    S: FnOnce(u32, &str, &str, &str) -> Result<(), String>,
{
    let bk_opt = load_proxy_backup(backup_path, listen_addr);
    let res = if let Some(mut bk) = bk_opt {
        if bk.auto_config == pac_url {
            bk.auto_config.clear();
            bk.flags &= !PROXY_TYPE_AUTO_PROXY_URL;
        }
        if bk.flags & PROXY_TYPE_PROXY != 0 && !bk.proxy_server.is_empty() {
            let ex = extract_upstream_url(&bk.proxy_server);
            if !ex.is_empty() {
                if let Ok(u) = Url::parse(&ex) {
                    if let (Some(h), Some(port)) = (u.host_str(), u.port()) {
                        let hp = format!("{}:{}", h, port);
                        if is_loopback_host(h)
                            && TcpStream::connect_timeout(
                                &hp.parse().unwrap_or_else(|_| "127.0.0.1:1".parse().unwrap()),
                                Duration::from_millis(150),
                            )
                            .is_err()
                        {
                            bk.flags = (bk.flags & !PROXY_TYPE_PROXY) | PROXY_TYPE_DIRECT;
                            bk.proxy_server.clear();
                        }
                    }
                }
            }
        }
        if bk.flags == 0 {
            bk.flags = PROXY_TYPE_DIRECT;
        }
        set_fn(bk.flags, &bk.proxy_server, &bk.proxy_bypass, &bk.auto_config)
    } else if let Some(hp) = reachable_upstream_host_port(fallback_upstream) {
        set_fn(
            PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            &hp,
            DEFAULT_PROXY_BYPASS,
            "",
        )
    } else {
        set_fn(PROXY_TYPE_DIRECT, "", "", "")
    };
    if res.is_ok() {
        let _ = fs::remove_file(backup_path);
    }
    res
}

fn reachable_upstream_host_port(upstream: &str) -> Option<String> {
    if upstream.is_empty() {
        return None;
    }
    let u = Url::parse(upstream).ok()?;
    let h = u.host_str()?;
    let port = u.port()?;
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let hp = format!("{}:{}", h, port);
    let sa: std::net::SocketAddr = hp.parse().ok()?;
    TcpStream::connect_timeout(&sa, Duration::from_millis(150)).ok()?;
    Some(hp)
}

// =========================================================================
// AutoStart Registry + MessageBox
// =========================================================================

const AUTOSTART_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VAL_NAME: &str = "GBF-Dock";
const LEGACY_AUTOSTART_VAL_NAME: &str = "GBFCache";

fn parse_command_exe_path(cmd_line: &str) -> String {
    let s = cmd_line.trim();
    if s.is_empty() {
        return String::new();
    }
    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    if let Some(idx) = s.find([' ', '\t']) {
        return s[..idx].to_string();
    }
    s.to_string()
}

pub fn get_auto_start() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_str = exe.to_string_lossy().into_owned();
    unsafe {
        let subkey = to_wide_null(AUTOSTART_REG_SUBKEY);
        let mut hk = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return false;
        }
        let val_name = to_wide_null(AUTOSTART_VAL_NAME);
        let mut typ = 0u32;
        let mut size = 0u32;
        let rc = RegQueryValueExW(hk, val_name.as_ptr(), null(), &mut typ, null_mut(), &mut size);
        if rc != 0 || typ != REG_SZ || size < 2 || size > 4096 {
            RegCloseKey(hk);
            return false;
        }
        let mut buf = vec![0u16; (size as usize / 2) + 1];
        let rc2 = RegQueryValueExW(
            hk,
            val_name.as_ptr(),
            null(),
            &mut typ,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        );
        RegCloseKey(hk);
        if rc2 != 0 {
            return false;
        }
        let target = parse_command_exe_path(&wide_buf_to_string(&buf));
        !target.is_empty() && target.eq_ignore_ascii_case(&exe_str)
    }
}

pub fn set_auto_start(enable: bool) -> Result<(), String> {
    unsafe {
        let subkey = to_wide_null(AUTOSTART_REG_SUBKEY);
        let mut hk = null_mut();
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hk);
        if rc != 0 {
            return Err(format!("无法打开开机自启注册表项（错误码 {}）", rc));
        }
        let val_name = to_wide_null(AUTOSTART_VAL_NAME);
        let legacy_name = to_wide_null(LEGACY_AUTOSTART_VAL_NAME);
        if !enable {
            let ret = RegDeleteValueW(hk, val_name.as_ptr());
            RegDeleteValueW(hk, legacy_name.as_ptr());
            RegCloseKey(hk);
            if ret != 0 && ret != ERROR_FILE_NOT_FOUND {
                return Err(format!("关闭开机自启失败（错误码 {}）", ret));
            }
            return Ok(());
        }
        let exe = std::env::current_exe().map_err(|e| format!("无法获取程序路径：{}", e))?;
        let cmd = format!(r#""{}" -minimized"#, exe.display());
        let cmd_w = to_wide_null(&cmd);
        let ret = RegSetValueExW(
            hk,
            val_name.as_ptr(),
            0,
            REG_SZ,
            cmd_w.as_ptr() as *const u8,
            (cmd_w.len() * 2) as u32,
        );
        RegDeleteValueW(hk, legacy_name.as_ptr());
        RegCloseKey(hk);
        if ret != 0 {
            return Err(format!("写入开机自启失败（错误码 {}）", ret));
        }
        Ok(())
    }
}

pub fn fatal_message_box(msg: &str) -> ! {
    eprintln!("{}", msg);
    unsafe {
        let title = to_wide_null(&format!("{} v{}", APP_NAME, APP_VERSION));
        let text = to_wide_null(msg);
        MessageBoxW(null_mut(), text.as_ptr(), title.as_ptr(), MB_ICONERROR);
    }
    std::process::exit(1);
}

pub fn confirm_restart_browser_dialog(label: &str) -> bool {
    unsafe {
        let title = to_wide_null(&format!("{} v{}", APP_NAME, APP_VERSION));
        let text = to_wide_null(&format!(
            "检测到「{}」当前正在运行（含后台进程）。\n\n保留原配置进行独立加速启动需要先关闭该浏览器的旧进程，重启后会自动保留您的账号登录与扩展，并在关闭浏览器时自动清除加速参数。\n\n是否立即重启「{}」并加速启动？",
            label, label
        ));
        let ret = MessageBoxW(
            null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONQUESTION | MB_TOPMOST,
        );
        ret == IDYES
    }
}

// =========================================================================
// Native COM FileOpenDialog & ShellLink (.lnk)
// =========================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct WinGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const CLSID_FILE_OPEN_DIALOG: WinGuid = WinGuid {
    data1: 0xDC1C5A9C,
    data2: 0xE88A,
    data3: 0x4DDE,
    data4: [0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7],
};
const IID_I_FILE_OPEN_DIALOG: WinGuid = WinGuid {
    data1: 0xD57C7288,
    data2: 0xD4AD,
    data3: 0x4768,
    data4: [0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60],
};
const CLSID_SHELL_LINK: WinGuid = WinGuid {
    data1: 0x00021401,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_I_SHELL_LINK_W: WinGuid = WinGuid {
    data1: 0x000214F9,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_I_PERSIST_FILE: WinGuid = WinGuid {
    data1: 0x0000010B,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

#[repr(C)]
struct ComdlgFilterSpec {
    name: *const u16,
    spec: *const u16,
}

#[inline]
unsafe fn vtbl_slot(obj: *mut c_void, idx: usize) -> *const c_void {
    let vtbl = *(obj as *const *const *const c_void);
    *vtbl.add(idx)
}

unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        let f: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(vtbl_slot(obj, 2));
        f(obj);
    }
}

pub fn pick_folder_dialog(title: &str) -> Result<(String, bool), String> {
    let t = title.to_string();
    std::thread::spawn(move || unsafe {
        let hr = CoInitializeEx(null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
        if hr < 0 && hr as u32 != 0x80010106 {
            return Err(format!("初始化文件对话框失败（0x{:08X}）", hr as u32));
        }
        let need_uninit = hr >= 0;

        let mut dlg: *mut c_void = null_mut();
        let hr = CoCreateInstance(
            &CLSID_FILE_OPEN_DIALOG as *const _ as *const _,
            null_mut(),
            CLSCTX_ALL,
            &IID_I_FILE_OPEN_DIALOG as *const _ as *const _,
            &mut dlg,
        );
        if hr < 0 || dlg.is_null() {
            if need_uninit {
                CoUninitialize();
            }
            return Err(format!("无法创建文件夹选择框（0x{:08X}）", hr as u32));
        }

        let res = (|| {
            let mut opts = 0u32;
            let get_opts: extern "system" fn(*mut c_void, *mut u32) -> i32 =
                std::mem::transmute(vtbl_slot(dlg, 10));
            get_opts(dlg, &mut opts);
            opts |= 0x20 | 0x40 | 0x800; // FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST
            let set_opts: extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(vtbl_slot(dlg, 9));
            set_opts(dlg, opts);

            if !t.trim().is_empty() {
                let tw = to_wide_null(&t);
                let set_title: extern "system" fn(*mut c_void, *const u16) -> i32 =
                    std::mem::transmute(vtbl_slot(dlg, 17));
                set_title(dlg, tw.as_ptr());
            }

            let owner = find_panel_window(PANEL_TITLE);
            let show: extern "system" fn(*mut c_void, HWND) -> i32 =
                std::mem::transmute(vtbl_slot(dlg, 3));
            let shr = show(dlg, owner);
            if shr as u32 == 0x800704C7 {
                return Ok((String::new(), true));
            }
            if shr < 0 {
                return Err(format!("文件夹选择框打开失败（0x{:08X}）", shr as u32));
            }

            let mut item: *mut c_void = null_mut();
            let get_res: extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtbl_slot(dlg, 20));
            let rhr = get_res(dlg, &mut item);
            if rhr < 0 || item.is_null() {
                return Err(format!("读取所选文件夹失败（0x{:08X}）", rhr as u32));
            }
            let mut psz: *mut u16 = null_mut();
            let get_dn: extern "system" fn(*mut c_void, u32, *mut *mut u16) -> i32 =
                std::mem::transmute(vtbl_slot(item, 5));
            let dhr = get_dn(item, 0x80058000, &mut psz); // SIGDN_FILESYSPATH
            com_release(item);
            if dhr < 0 || psz.is_null() {
                return Err(format!("解析文件夹路径失败（0x{:08X}）", dhr as u32));
            }
            let s = wide_ptr_to_string(psz);
            CoTaskMemFree(psz as *const c_void);
            Ok((s, false))
        })();

        com_release(dlg);
        if need_uninit {
            CoUninitialize();
        }
        res
    })
    .join()
    .map_err(|_| "pick_folder_dialog 线程异常".to_string())?
}

pub fn pick_browser_file_dialog(title: &str) -> Result<(String, bool), String> {
    let t = title.to_string();
    std::thread::spawn(move || unsafe {
        let hr = CoInitializeEx(null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
        if hr < 0 && hr as u32 != 0x80010106 {
            return Err(format!("初始化文件选择框失败（0x{:08X}）", hr as u32));
        }
        let need_uninit = hr >= 0;

        let mut dlg: *mut c_void = null_mut();
        let hr = CoCreateInstance(
            &CLSID_FILE_OPEN_DIALOG as *const _ as *const _,
            null_mut(),
            CLSCTX_ALL,
            &IID_I_FILE_OPEN_DIALOG as *const _ as *const _,
            &mut dlg,
        );
        if hr < 0 || dlg.is_null() {
            if need_uninit {
                CoUninitialize();
            }
            return Err(format!("无法创建文件选择框（0x{:08X}）", hr as u32));
        }

        let res = (|| {
            let f1n = to_wide_null("浏览器或快捷方式 (*.exe;*.lnk)");
            let f1s = to_wide_null("*.exe;*.lnk");
            let f2n = to_wide_null("浏览器快捷方式 (*.lnk)");
            let f2s = to_wide_null("*.lnk");
            let f3n = to_wide_null("浏览器程序 (*.exe)");
            let f3s = to_wide_null("*.exe");
            let specs = [
                ComdlgFilterSpec { name: f1n.as_ptr(), spec: f1s.as_ptr() },
                ComdlgFilterSpec { name: f2n.as_ptr(), spec: f2s.as_ptr() },
                ComdlgFilterSpec { name: f3n.as_ptr(), spec: f3s.as_ptr() },
            ];
            let set_ft: extern "system" fn(*mut c_void, u32, *const ComdlgFilterSpec) -> i32 =
                std::mem::transmute(vtbl_slot(dlg, 4));
            set_ft(dlg, specs.len() as u32, specs.as_ptr());
            let set_idx: extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(vtbl_slot(dlg, 5));
            set_idx(dlg, 1);

            let mut opts = 0u32;
            let get_opts: extern "system" fn(*mut c_void, *mut u32) -> i32 =
                std::mem::transmute(vtbl_slot(dlg, 10));
            get_opts(dlg, &mut opts);
            opts |= 0x00000040 | 0x00001000 | 0x00100000; // FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_NODEREFERENCELINKS
            let set_opts: extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(vtbl_slot(dlg, 9));
            set_opts(dlg, opts);

            if !t.trim().is_empty() {
                let tw = to_wide_null(&t);
                let set_title: extern "system" fn(*mut c_void, *const u16) -> i32 =
                    std::mem::transmute(vtbl_slot(dlg, 17));
                set_title(dlg, tw.as_ptr());
            }

            let owner = find_panel_window(PANEL_TITLE);
            let show: extern "system" fn(*mut c_void, HWND) -> i32 =
                std::mem::transmute(vtbl_slot(dlg, 3));
            let shr = show(dlg, owner);
            if shr as u32 == 0x800704C7 {
                return Ok((String::new(), true));
            }
            if shr < 0 {
                return Err(format!("文件选择框打开失败（0x{:08X}）", shr as u32));
            }

            let mut item: *mut c_void = null_mut();
            let get_res: extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtbl_slot(dlg, 20));
            let rhr = get_res(dlg, &mut item);
            if rhr < 0 || item.is_null() {
                return Err(format!("读取所选文件失败（0x{:08X}）", rhr as u32));
            }
            let mut psz: *mut u16 = null_mut();
            let get_dn: extern "system" fn(*mut c_void, u32, *mut *mut u16) -> i32 =
                std::mem::transmute(vtbl_slot(item, 5));
            let dhr = get_dn(item, 0x80058000, &mut psz);
            com_release(item);
            if dhr < 0 || psz.is_null() {
                return Err(format!("解析文件路径失败（0x{:08X}）", dhr as u32));
            }
            let s = wide_ptr_to_string(psz);
            CoTaskMemFree(psz as *const c_void);
            Ok((s, false))
        })();

        com_release(dlg);
        if need_uninit {
            CoUninitialize();
        }
        res
    })
    .join()
    .map_err(|_| "pick_browser_file_dialog 线程异常".to_string())?
}

fn expand_windows_env_vars(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let src = to_wide_null(s);
    let mut buf = vec![0u16; 1024];
    let n = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize > buf.len() {
        s.to_string()
    } else {
        wide_buf_to_string(&buf[..n as usize])
    }
}

pub fn resolve_shortcut_lnk(lnk_path: &str) -> Result<(String, String, String), String> {
    let lnk_s = lnk_path.to_string();
    std::thread::spawn(move || unsafe {
        let hr = CoInitializeEx(null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
        if hr < 0 && hr as u32 != 0x80010106 {
            return Err(format!("初始化快捷方式解析失败（0x{:08X}）", hr as u32));
        }
        let need_uninit = hr >= 0;

        let mut link: *mut c_void = null_mut();
        let hr = CoCreateInstance(
            &CLSID_SHELL_LINK as *const _ as *const _,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_I_SHELL_LINK_W as *const _ as *const _,
            &mut link,
        );
        if hr < 0 || link.is_null() {
            if need_uninit {
                CoUninitialize();
            }
            return Err(format!("创建 IShellLinkW 失败（0x{:08X}）", hr as u32));
        }

        let res = (|| {
            let mut pf: *mut c_void = null_mut();
            let qi: extern "system" fn(*mut c_void, *const WinGuid, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtbl_slot(link, 0));
            let hr_qi = qi(link, &IID_I_PERSIST_FILE, &mut pf);
            if hr_qi < 0 || pf.is_null() {
                return Err(format!("获取 IPersistFile 接口失败（0x{:08X}）", hr_qi as u32));
            }
            let lnk_w = to_wide_null(&lnk_s);
            let load: extern "system" fn(*mut c_void, *const u16, u32) -> i32 =
                std::mem::transmute(vtbl_slot(pf, 5));
            let hr_load = load(pf, lnk_w.as_ptr(), 0);
            com_release(pf);
            if hr_load < 0 {
                return Err(format!("无法读取快捷方式内容（0x{:08X}）", hr_load as u32));
            }

            let mut target_buf = vec![0u16; 1024];
            let get_path: extern "system" fn(*mut c_void, *mut u16, i32, *mut c_void, u32) -> i32 =
                std::mem::transmute(vtbl_slot(link, 3));
            let hr_p = get_path(link, target_buf.as_mut_ptr(), target_buf.len() as i32, null_mut(), 0);
            let tgt = if hr_p >= 0 {
                expand_windows_env_vars(wide_buf_to_string(&target_buf).trim())
            } else {
                String::new()
            };

            let mut arg_buf = vec![0u16; 4096];
            let get_args: extern "system" fn(*mut c_void, *mut u16, i32) -> i32 =
                std::mem::transmute(vtbl_slot(link, 10));
            let hr_a = get_args(link, arg_buf.as_mut_ptr(), arg_buf.len() as i32);
            let args = if hr_a >= 0 {
                wide_buf_to_string(&arg_buf).trim().to_string()
            } else {
                String::new()
            };

            let mut wd_buf = vec![0u16; 1024];
            let get_wd: extern "system" fn(*mut c_void, *mut u16, i32) -> i32 =
                std::mem::transmute(vtbl_slot(link, 8));
            let hr_w = get_wd(link, wd_buf.as_mut_ptr(), wd_buf.len() as i32);
            let wd = if hr_w >= 0 {
                expand_windows_env_vars(wide_buf_to_string(&wd_buf).trim())
            } else {
                String::new()
            };
            Ok((tgt, args, wd))
        })();

        com_release(link);
        if need_uninit {
            CoUninitialize();
        }
        res
    })
    .join()
    .map_err(|_| "resolve_shortcut_lnk 线程异常".to_string())?
}

// =========================================================================
// Browser Detection, Lock Check & Graceful Restart
// =========================================================================

fn read_reg_app_path(root: windows_sys::Win32::System::Registry::HKEY, exe_name: &str) -> String {
    unsafe {
        let subkey = to_wide_null(&format!(
            r"Software\Microsoft\Windows\CurrentVersion\App Paths\{}",
            exe_name
        ));
        let mut hk = null_mut();
        if RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return String::new();
        }
        let mut typ = 0u32;
        let mut size = 0u32;
        let rc = RegQueryValueExW(hk, null(), null(), &mut typ, null_mut(), &mut size);
        if rc != 0 || (typ != REG_SZ && typ != REG_EXPAND_SZ) || size < 2 || size > 4096 {
            RegCloseKey(hk);
            return String::new();
        }
        let mut buf = vec![0u16; (size as usize / 2) + 1];
        let rc2 = RegQueryValueExW(
            hk,
            null(),
            null(),
            &mut typ,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        );
        RegCloseKey(hk);
        if rc2 != 0 {
            return String::new();
        }
        let val = wide_buf_to_string(&buf).trim().trim_matches('"').to_string();
        if typ == REG_EXPAND_SZ {
            expand_windows_env_vars(&val)
        } else {
            val
        }
    }
}

pub fn detect_installed_browsers() -> Vec<BrowserCandidate> {
    let local_app = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let prog_files = std::env::var("ProgramFiles").unwrap_or_default();
    let prog_x86 = std::env::var("ProgramFiles(x86)").unwrap_or_default();
    let user_profile = std::env::var("USERPROFILE").unwrap_or_default();

    struct Spec {
        name: &'static str,
        reg_exes: &'static [&'static str],
        std_paths: Vec<PathBuf>,
    }

    let specs = vec![
        Spec {
            name: "Google Chrome",
            reg_exes: &["chrome.exe"],
            std_paths: vec![
                Path::new(&prog_files).join(r"Google\Chrome\Application\chrome.exe"),
                Path::new(&prog_x86).join(r"Google\Chrome\Application\chrome.exe"),
                Path::new(&local_app).join(r"Google\Chrome\Application\chrome.exe"),
            ],
        },
        Spec {
            name: "Microsoft Edge",
            reg_exes: &["msedge.exe"],
            std_paths: vec![
                Path::new(&prog_x86).join(r"Microsoft\Edge\Application\msedge.exe"),
                Path::new(&prog_files).join(r"Microsoft\Edge\Application\msedge.exe"),
                Path::new(&local_app).join(r"Microsoft\Edge\Application\msedge.exe"),
            ],
        },
        Spec {
            name: "Brave",
            reg_exes: &["brave.exe"],
            std_paths: vec![
                Path::new(&prog_files).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
                Path::new(&prog_x86).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
                Path::new(&local_app).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            ],
        },
        Spec {
            name: "Vivaldi",
            reg_exes: &["vivaldi.exe"],
            std_paths: vec![
                Path::new(&local_app).join(r"Vivaldi\Application\vivaldi.exe"),
                Path::new(&prog_files).join(r"Vivaldi\Application\vivaldi.exe"),
            ],
        },
        Spec {
            name: "Cent Browser (百分浏览器)",
            reg_exes: &[],
            std_paths: vec![
                Path::new(&local_app).join(r"CentBrowser\Application\chrome.exe"),
                Path::new(&prog_files).join(r"CentBrowser\Application\chrome.exe"),
                Path::new(&prog_x86).join(r"CentBrowser\Application\chrome.exe"),
            ],
        },
        Spec {
            name: "Opera",
            reg_exes: &[],
            std_paths: vec![
                Path::new(&local_app).join(r"Programs\Opera\opera.exe"),
                Path::new(&local_app).join(r"Programs\Opera\launcher.exe"),
                Path::new(&prog_files).join(r"Opera\opera.exe"),
                Path::new(&local_app).join(r"Programs\Opera GX\opera.exe"),
            ],
        },
        Spec {
            name: "Chromium",
            reg_exes: &[],
            std_paths: vec![
                Path::new(&local_app).join(r"Chromium\Application\chrome.exe"),
                Path::new(&prog_files).join(r"Chromium\Application\chrome.exe"),
                Path::new(&user_profile).join(r"scoop\apps\chromium\current\chrome.exe"),
            ],
        },
        Spec {
            name: "360 极速浏览器",
            reg_exes: &[],
            std_paths: vec![
                Path::new(&local_app).join(r"360ChromeX\Chrome\Application\360chromeX.exe"),
                Path::new(&local_app).join(r"360Chrome\Chrome\Application\360chrome.exe"),
            ],
        },
    ];

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut try_add = |name: &str, cand: &str| {
        let p = cand.trim().trim_matches('"').trim();
        if p.is_empty() {
            return;
        }
        let pb = PathBuf::from(p);
        let key = pb.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            return;
        }
        if !pb.is_file() {
            return;
        }
        let lbl = if key.contains("centbrowser") {
            "Cent Browser (百分浏览器)".to_string()
        } else {
            name.to_string()
        };
        out.push(BrowserCandidate {
            name: lbl,
            path: pb.to_string_lossy().into_owned(),
            kind: "exe".to_string(),
        });
    };

    for sp in &specs {
        for r_exe in sp.reg_exes {
            try_add(sp.name, &read_reg_app_path(HKEY_CURRENT_USER, r_exe));
            try_add(sp.name, &read_reg_app_path(HKEY_LOCAL_MACHINE, r_exe));
        }
        for p in &sp.std_paths {
            try_add(sp.name, &p.to_string_lossy());
        }
    }
    out
}

pub fn launch_browser_process(exe_path: &str, args: &[String], work_dir: &str) -> Result<(), String> {
    let mut cmd = Command::new(exe_path);
    cmd.args(args);
    let wd = work_dir.trim();
    if !wd.is_empty() && Path::new(wd).is_dir() {
        cmd.current_dir(wd);
    } else if let Some(parent) = Path::new(exe_path).parent() {
        cmd.current_dir(parent);
    }
    const DETACHED_PROCESS: u32 = 0x00000008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x00000200;
    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("启动浏览器失败：{}", e))
}

fn default_browser_user_data_dir(exe_path: &str) -> String {
    let app_dir = Path::new(exe_path).parent().unwrap_or_else(|| Path::new(""));
    for cand in [
        app_dir.join("User Data"),
        app_dir.parent().unwrap_or_else(|| Path::new("")).join("User Data"),
    ] {
        if cand.join("Local State").is_file() {
            return cand.to_string_lossy().into_owned();
        }
    }
    let local_app = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let app_data = std::env::var("APPDATA").unwrap_or_default();
    let low = exe_path.to_ascii_lowercase();
    let base = Path::new(exe_path)
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if low.contains("centbrowser") && !local_app.is_empty() {
        Path::new(&local_app).join(r"CentBrowser\User Data").to_string_lossy().into_owned()
    } else if low.contains("360chromex") && !local_app.is_empty() {
        Path::new(&local_app).join(r"360ChromeX\Chrome\User Data").to_string_lossy().into_owned()
    } else if low.contains("360chrome") && !local_app.is_empty() {
        Path::new(&local_app).join(r"360Chrome\Chrome\User Data").to_string_lossy().into_owned()
    } else if base == "msedge.exe" && !local_app.is_empty() {
        Path::new(&local_app).join(r"Microsoft\Edge\User Data").to_string_lossy().into_owned()
    } else if base == "brave.exe" && !local_app.is_empty() {
        Path::new(&local_app).join(r"BraveSoftware\Brave-Browser\User Data").to_string_lossy().into_owned()
    } else if base == "vivaldi.exe" && !local_app.is_empty() {
        Path::new(&local_app).join(r"Vivaldi\User Data").to_string_lossy().into_owned()
    } else if low.contains("chromium") && !local_app.is_empty() {
        Path::new(&local_app).join(r"Chromium\User Data").to_string_lossy().into_owned()
    } else if base == "chrome.exe" && !local_app.is_empty() {
        Path::new(&local_app).join(r"Google\Chrome\User Data").to_string_lossy().into_owned()
    } else if low.contains("opera gx") && !app_data.is_empty() {
        Path::new(&app_data).join(r"Opera Software\Opera GX Stable").to_string_lossy().into_owned()
    } else if low.contains("opera") && !app_data.is_empty() {
        Path::new(&app_data).join(r"Opera Software\Opera Stable").to_string_lossy().into_owned()
    } else {
        String::new()
    }
}

fn is_user_data_dir_locked(dir: &str) -> bool {
    if dir.trim().is_empty() {
        return false;
    }
    let lock_path = to_wide_null(&Path::new(dir).join("lockfile").to_string_lossy());
    unsafe {
        let h = CreateFileW(
            lock_path.as_ptr(),
            FILE_GENERIC_READ,
            0,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        if h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE && !h.is_null() {
            CloseHandle(h);
            return false;
        }
        GetLastError() == ERROR_SHARING_VIOLATION
    }
}

fn get_window_pid(hwnd: HWND) -> u32 {
    if hwnd.is_null() {
        return 0;
    }
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    pid
}

fn query_process_image_path(pid: u32) -> String {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return String::new();
        }
        let mut buf = vec![0u16; 1024];
        let mut sz = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut sz);
        CloseHandle(h);
        if ok == 0 || sz == 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..sz as usize])
    }
}

fn find_matching_browser_pids(target_exe: &str, exclude_root_pid: u32) -> Vec<u32> {
    let want_exe = target_exe.trim().to_ascii_lowercase();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE || snap.is_null() {
            return Vec::new();
        }
        let mut nodes = Vec::new();
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                nodes.push(pe.th32ProcessID);
                children
                    .entry(pe.th32ParentProcessID)
                    .or_default()
                    .push(pe.th32ProcessID);
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);

        let mut excluded = HashSet::new();
        if exclude_root_pid != 0 {
            let mut q = vec![exclude_root_pid];
            while let Some(cur) = q.pop() {
                if !excluded.insert(cur) {
                    continue;
                }
                if let Some(ch) = children.get(&cur) {
                    q.extend(ch.iter().copied());
                }
            }
        }

        let mut matched = Vec::new();
        for pid in nodes {
            if pid == 0 || excluded.contains(&pid) {
                continue;
            }
            let img = query_process_image_path(pid);
            if !img.is_empty() && img.to_ascii_lowercase() == want_exe {
                matched.push(pid);
            }
        }
        matched
    }
}

pub fn is_browser_instance_running(target_exe: &str, explicit_user_data_dir: &str) -> bool {
    let check_dir = if !explicit_user_data_dir.trim().is_empty() {
        explicit_user_data_dir.trim().to_string()
    } else {
        default_browser_user_data_dir(target_exe)
    };
    if !check_dir.is_empty() {
        if is_user_data_dir_locked(&check_dir) {
            return true;
        }
        if Path::new(&check_dir).join("lockfile").exists() {
            return false;
        }
    }
    let panel_pid = get_window_pid(find_panel_window(PANEL_TITLE));
    !find_matching_browser_pids(target_exe, panel_pid).is_empty()
}

unsafe extern "system" fn enum_close_cb(hwnd: HWND, lparam: isize) -> i32 {
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    let pid = get_window_pid(hwnd);
    let set = &*(lparam as *const HashSet<u32>);
    if pid != 0 && set.contains(&pid) {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    1
}

pub fn close_browser_processes_gracefully(
    target_exe: &str,
    explicit_user_data_dir: &str,
) -> Result<(), String> {
    let panel_pid = get_window_pid(find_panel_window(PANEL_TITLE));
    let pids = find_matching_browser_pids(target_exe, panel_pid);
    if pids.is_empty() && !is_browser_instance_running(target_exe, explicit_user_data_dir) {
        return Ok(());
    }
    if !pids.is_empty() {
        let set: HashSet<u32> = pids.into_iter().collect();
        unsafe {
            EnumWindows(Some(enum_close_cb), &set as *const HashSet<u32> as isize);
        }
    }

    let deadline = Instant::now() + Duration::from_millis(2500);
    while Instant::now() < deadline {
        let ppid = get_window_pid(find_panel_window(PANEL_TITLE));
        if !is_browser_instance_running(target_exe, explicit_user_data_dir)
            && find_matching_browser_pids(target_exe, ppid).is_empty()
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    let ppid = get_window_pid(find_panel_window(PANEL_TITLE));
    for pid in find_matching_browser_pids(target_exe, ppid) {
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !h.is_null() {
                TerminateProcess(h, 0);
                CloseHandle(h);
            }
        }
    }

    let rel_deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < rel_deadline {
        if !is_browser_instance_running(target_exe, explicit_user_data_dir) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("旧浏览器进程未能完全退出，请手动关闭后重试".to_string())
}

// =========================================================================
// Adapter / TUN & Local LAN IPv4 Detection
// =========================================================================

pub fn detect_tun_adapter() -> String {
    let excludes = [
        "wsl",
        "hyper-v",
        "vethernet (default",
        "vmware",
        "virtualbox",
        "bluetooth",
        "loopback",
        "isatap",
        "teredo",
    ];
    let keywords = [
        "clash", "mihomo", "flclash", "verge", "sing-box", "singbox", "nekoray", "nekobox",
        "hiddify", "v2ray", "xray", "wintun", "utun", "netch", "sstap", "网易uu", "leigod",
        "雷神", "qiyou", "奇游", "xunyou", "迅游", "biubiu", "golink", "玲珑", "lonlife",
        "ak加速器", "薄荷", "鲜牛", "奇妙", "uu加速",
    ];
    for (name, ips) in enumerate_up_adapters() {
        let low = name.trim().to_ascii_lowercase();
        if low.is_empty() || excludes.iter().any(|ex| low.contains(ex)) {
            continue;
        }
        let has_unicast = ips.iter().any(|ip| match ip {
            IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local(),
            IpAddr::V6(v6) => !v6.is_loopback() && ((v6.segments()[0] & 0xffc0) != 0xfe80),
        });
        if !has_unicast {
            continue;
        }
        let matched = low == "uu"
            || low == "tun"
            || low.starts_with("tun")
            || low.contains(" tun")
            || keywords.iter().any(|kw| low.contains(kw));
        if matched {
            return name;
        }
    }
    String::new()
}

pub fn local_lan_ipv4s() -> Vec<String> {
    let excludes = [
        "wsl", "hyper-v", "vmware", "virtualbox", "bluetooth", "isatap", "teredo", "wintun",
        "clash", "mihomo",
    ];
    let mut ips = Vec::new();
    let mut seen = HashSet::new();
    for (name, addrs) in enumerate_up_adapters() {
        let low = name.to_ascii_lowercase();
        if excludes.iter().any(|ex| low.contains(ex)) {
            continue;
        }
        for ip in addrs {
            if let IpAddr::V4(v4) = ip {
                if v4.is_private() {
                    let s = v4.to_string();
                    if seen.insert(s.clone()) {
                        ips.push(s);
                    }
                }
            }
        }
    }
    ips.sort_by(|a, b| {
        let pa = a.starts_with("192.168.");
        let pb = b.starts_with("192.168.");
        pb.cmp(&pa).then_with(|| a.cmp(b))
    });
    ips
}

fn enumerate_up_adapters() -> Vec<(String, Vec<IpAddr>)> {
    unsafe {
        let mut size = 16 * 1024u32;
        let mut buf = vec![0u8; size as usize];
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        let ret = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        );
        if ret == 111 {
            buf.resize(size as usize, 0);
            if GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            ) != 0
            {
                return Vec::new();
            }
        } else if ret != 0 {
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = &*cur;
            // IfOperStatusUp == 1, IF_TYPE_SOFTWARE_LOOPBACK == 24
            if a.OperStatus == 1 && a.IfType != 24 {
                let name = wide_ptr_to_string(a.FriendlyName);
                let mut addrs = Vec::new();
                let mut ua = a.FirstUnicastAddress;
                while !ua.is_null() {
                    let uref = &*ua;
                    if !uref.Address.lpSockaddr.is_null() {
                        let sa = &*uref.Address.lpSockaddr;
                        if sa.sa_family == 2 {
                            let s4 = &*(uref.Address.lpSockaddr as *const SOCKADDR_IN);
                            let ip4 = std::net::Ipv4Addr::from(u32::from_be(s4.sin_addr.S_un.S_addr));
                            addrs.push(IpAddr::V4(ip4));
                        } else if sa.sa_family == 23 {
                            let s6 = &*(uref.Address.lpSockaddr as *const SOCKADDR_IN6);
                            let ip6 = std::net::Ipv6Addr::from(s6.sin6_addr.u.Byte);
                            addrs.push(IpAddr::V6(ip6));
                        }
                    }
                    ua = uref.Next;
                }
                out.push((name, addrs));
            }
            cur = a.Next;
        }
        out
    }
}

// Re-export helpers for webview_windows / tray_windows
#[allow(dead_code)]
pub unsafe fn set_window_pos_bounds(hwnd: HWND, wb: &WindowBounds) {
    SetWindowPos(
        hwnd,
        null_mut(),
        wb.x,
        wb.y,
        wb.width,
        wb.height,
        SWP_NOZORDER | SWP_NOACTIVATE,
    );
    if wb.maximized {
        ShowWindow(hwnd, SW_MAXIMIZE);
    }
}

#[allow(dead_code)]
pub fn is_window_alive(hwnd: HWND) -> bool {
    !hwnd.is_null() && unsafe { IsWindow(hwnd) != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_enable_system_proxy_aborts_if_backup_write_fails() {
        let dir = std::env::temp_dir().join(format!("gbf-dock-bk-fail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Make backup_path a directory so atomic write/rename fails reliably
        let bad_backup_path = dir.join("proxy_backup.json");
        fs::create_dir_all(&bad_backup_path).unwrap();

        let mut set_called = false;
        let res = enable_system_proxy_with(
            "127.0.0.1:8765",
            "http://127.0.0.1:8765/proxy.pac",
            &bad_backup_path,
            || {
                Ok((
                    PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
                    "127.0.0.1:7890".to_string(),
                    "localhost".to_string(),
                    String::new(),
                ))
            },
            |_, _, _, _| {
                set_called = true;
                Ok(())
            },
        );
        assert!(res.is_err());
        assert!(!set_called, "must never call set_fn when backup write fails");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_restore_proxy_keeps_backup_on_set_failure_and_deletes_on_success() {
        let dir = std::env::temp_dir().join(format!("gbf-dock-restore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let backup_path = dir.join("proxy_backup.json");
        let bk = ProxyBackup {
            flags: PROXY_TYPE_DIRECT,
            proxy_server: String::new(),
            proxy_bypass: "localhost".to_string(),
            auto_config: String::new(),
        };
        fs::write(&backup_path, serde_json::to_vec_pretty(&bk).unwrap()).unwrap();

        let fail_res = restore_proxy_from_backup_with(
            "127.0.0.1:8765",
            "http://127.0.0.1:8765/proxy.pac",
            &backup_path,
            "",
            |_, _, _, _| Err("simulated registry write failure".to_string()),
        );
        assert!(fail_res.is_err());
        assert!(
            backup_path.exists(),
            "backup file must stay on disk when set_fn fails"
        );

        let ok_res = restore_proxy_from_backup_with(
            "127.0.0.1:8765",
            "http://127.0.0.1:8765/proxy.pac",
            &backup_path,
            "",
            |_, _, _, _| Ok(()),
        );
        assert!(ok_res.is_ok());
        assert!(
            !backup_path.exists(),
            "backup file must be deleted only after restore succeeds"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
