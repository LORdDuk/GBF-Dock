use crate::config::{PANEL_MIN_HEIGHT_DIP, PANEL_MIN_WIDTH_DIP, PANEL_TITLE};
use crate::platform::windows_sys_api::{
    get_proc, is_windows_light_theme, save_window_bounds, to_wide_null,
    window_bounds_path, window_dpi_scale, work_area_for_point, WindowBounds,
};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{mpsc, Mutex, Once, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::UpdateWindow;
use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoTaskMemAlloc, CoUninitialize, COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetClientRect, GetMessageW, GetWindowRect, IsIconic, IsWindow, IsZoomed, KillTimer,
    LoadCursorW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassExW,
    SetForegroundWindow, SetTimer, SetWindowPos, ShowWindow, TranslateMessage, IDC_ARROW,
    IMAGE_ICON, MINMAXINFO, MSG, SIZE_MINIMIZED, SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE,
    SW_MAXIMIZE, SW_RESTORE, SW_SHOW, WM_ACTIVATE, WM_CLOSE, WM_DESTROY, WM_DPICHANGED,
    WM_GETMINMAXINFO, WM_MOVE, WM_MOVING, WM_SETTINGCHANGE, WM_SIZE, WNDCLASSEXW,
    WS_CLIPCHILDREN, WS_OVERLAPPEDWINDOW,
};

const WEBVIEW_CLIENT_ID: &str = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
const WEBVIEW_INIT_TIMEOUT: Duration = Duration::from_secs(15);
const TIMER_WEBVIEW_INIT_PUMP: usize = 9001;
const WM_PANEL_SHOW: u32 = 0x800A;
const WM_PANEL_DESTROY: u32 = 0x800B;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DPI_AWARENESS_PER_MONITOR_V2: isize = -4;

const S_OK: i32 = 0;
#[allow(dead_code)]
const E_FAIL: i32 = 0x80004005u32 as i32;
const E_POINTER: i32 = 0x80004003u32 as i32;
const E_NOINTERFACE: i32 = 0x80004002u32 as i32;
const E_OUTOFMEMORY: i32 = 0x8007000Eu32 as i32;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const IID_IUNKNOWN: Guid = Guid {
    data1: 0x00000000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_ENV_OPTIONS: Guid = Guid {
    data1: 0x2fde08a8,
    data2: 0x1e9a,
    data3: 0x4766,
    data4: [0x8c, 0x05, 0x95, 0xa9, 0xce, 0xb9, 0xd1, 0xc5],
};
const IID_ENV_COMPLETED: Guid = Guid {
    data1: 0x4e8a3389,
    data2: 0xc9d8,
    data3: 0x4bd2,
    data4: [0xb6, 0xb5, 0x12, 0x4f, 0xee, 0x6c, 0xc1, 0x4d],
};
const IID_CTRL_COMPLETED: Guid = Guid {
    data1: 0x6c4819f3,
    data2: 0xc9b7,
    data3: 0x4260,
    data4: [0x81, 0x27, 0xc9, 0xf5, 0xbd, 0xe7, 0xf6, 0x8c],
};
const IID_CONTROLLER2: Guid = Guid {
    data1: 0xc979903e,
    data2: 0xd4ca,
    data3: 0x4228,
    data4: [0x92, 0xeb, 0x47, 0xee, 0x3f, 0xa9, 0x6e, 0xab],
};

#[inline]
unsafe fn com_vtbl_fn(obj: *mut c_void, slot: usize) -> *const c_void {
    let vtbl = *(obj as *const *const *const c_void);
    *vtbl.add(slot)
}

unsafe fn com_add_ref(obj: *mut c_void) {
    if !obj.is_null() {
        let f: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(com_vtbl_fn(obj, 1));
        f(obj);
    }
}

unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        let f: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(com_vtbl_fn(obj, 2));
        f(obj);
    }
}

unsafe fn com_query_interface(obj: *mut c_void, iid: &Guid) -> *mut c_void {
    if obj.is_null() {
        return null_mut();
    }
    let mut out: *mut c_void = null_mut();
    let f: extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
        std::mem::transmute(com_vtbl_fn(obj, 0));
    if f(obj, iid, &mut out) < 0 {
        null_mut()
    } else {
        out
    }
}

fn check_hr(name: &str, hr: i32) -> Result<(), String> {
    if hr < 0 {
        Err(format!("{} failed: HRESULT 0x{:08x}", name, hr as u32))
    } else {
        Ok(())
    }
}

#[inline]
fn pack_color_argb(a: u8, r: u8, g: u8, b: u8) -> u32 {
    (a as u32) | ((r as u32) << 8) | ((g as u32) << 16) | ((b as u32) << 24)
}

// =========================================================================
// COM ICoreWebView2EnvironmentOptions + CompletionHandlers
// =========================================================================

#[repr(C)]
struct EnvOptionsVtbl {
    query_interface: extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: extern "system" fn(*mut c_void) -> u32,
    release: extern "system" fn(*mut c_void) -> u32,
    get_additional_browser_arguments: extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
    put_additional_browser_arguments: extern "system" fn(*mut c_void, *const u16) -> i32,
    get_language: extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
    put_language: extern "system" fn(*mut c_void, *const u16) -> i32,
    get_target_compatible_browser_version: extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
    put_target_compatible_browser_version: extern "system" fn(*mut c_void, *const u16) -> i32,
    get_allow_sso: extern "system" fn(*mut c_void, *mut i32) -> i32,
    put_allow_sso: extern "system" fn(*mut c_void, i32) -> i32,
}

#[repr(C)]
struct EnvOptionsCom {
    vtbl: *const EnvOptionsVtbl,
    refs: AtomicI32,
    version: String,
}

extern "system" fn env_opts_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    unsafe {
        if riid.is_null() {
            *ppv = null_mut();
            return E_NOINTERFACE;
        }
        let want = *riid;
        if want == IID_IUNKNOWN || want == IID_ENV_OPTIONS {
            let obj = &*(this as *const EnvOptionsCom);
            obj.refs.fetch_add(1, Ordering::Relaxed);
            *ppv = this;
            return S_OK;
        }
        *ppv = null_mut();
        E_NOINTERFACE
    }
}

extern "system" fn env_opts_add_ref(this: *mut c_void) -> u32 {
    unsafe { (&*(this as *const EnvOptionsCom)).refs.fetch_add(1, Ordering::Relaxed) as u32 + 1 }
}

extern "system" fn env_opts_release(this: *mut c_void) -> u32 {
    unsafe {
        let prev = (&*(this as *const EnvOptionsCom)).refs.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            drop(Box::from_raw(this as *mut EnvOptionsCom));
            0
        } else {
            (prev - 1) as u32
        }
    }
}

unsafe fn co_task_mem_utf16(s: &str) -> *mut u16 {
    if s.is_empty() {
        return null_mut();
    }
    let u = to_wide_null(s);
    let sz = u.len() * 2;
    let p = CoTaskMemAlloc(sz) as *mut u16;
    if !p.is_null() {
        std::ptr::copy_nonoverlapping(u.as_ptr(), p, u.len());
    }
    p
}

extern "system" fn env_opts_get_null(_this: *mut c_void, out: *mut *mut u16) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe {
        *out = null_mut();
    }
    S_OK
}

extern "system" fn env_opts_put_ptr(_this: *mut c_void, _val: *const u16) -> i32 {
    S_OK
}

extern "system" fn env_opts_get_version(this: *mut c_void, out: *mut *mut u16) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe {
        let obj = &*(this as *const EnvOptionsCom);
        let p = co_task_mem_utf16(&obj.version);
        if p.is_null() && !obj.version.is_empty() {
            *out = null_mut();
            return E_OUTOFMEMORY;
        }
        *out = p;
    }
    S_OK
}

extern "system" fn env_opts_get_bool(_this: *mut c_void, out: *mut i32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe {
        *out = 0;
    }
    S_OK
}

extern "system" fn env_opts_put_bool(_this: *mut c_void, _val: i32) -> i32 {
    S_OK
}

static ENV_OPTIONS_VTBL: EnvOptionsVtbl = EnvOptionsVtbl {
    query_interface: env_opts_qi,
    add_ref: env_opts_add_ref,
    release: env_opts_release,
    get_additional_browser_arguments: env_opts_get_null,
    put_additional_browser_arguments: env_opts_put_ptr,
    get_language: env_opts_get_null,
    put_language: env_opts_put_ptr,
    get_target_compatible_browser_version: env_opts_get_version,
    put_target_compatible_browser_version: env_opts_put_ptr,
    get_allow_sso: env_opts_get_bool,
    put_allow_sso: env_opts_put_bool,
};

#[repr(C)]
struct CompletionVtbl {
    query_interface: extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: extern "system" fn(*mut c_void) -> u32,
    release: extern "system" fn(*mut c_void) -> u32,
    invoke: extern "system" fn(*mut c_void, i32, *mut c_void) -> i32,
}

#[repr(C)]
struct CompletionCom {
    vtbl: *const CompletionVtbl,
    refs: AtomicI32,
    iid: Guid,
    tx: Mutex<Option<mpsc::Sender<(i32, *mut c_void)>>>,
}

extern "system" fn comp_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    unsafe {
        if riid.is_null() {
            *ppv = null_mut();
            return E_NOINTERFACE;
        }
        let obj = &*(this as *const CompletionCom);
        let want = *riid;
        if want == IID_IUNKNOWN || want == obj.iid {
            obj.refs.fetch_add(1, Ordering::Relaxed);
            *ppv = this;
            return S_OK;
        }
        *ppv = null_mut();
        E_NOINTERFACE
    }
}

extern "system" fn comp_add_ref(this: *mut c_void) -> u32 {
    unsafe { (&*(this as *const CompletionCom)).refs.fetch_add(1, Ordering::Relaxed) as u32 + 1 }
}

extern "system" fn comp_release(this: *mut c_void) -> u32 {
    unsafe {
        let prev = (&*(this as *const CompletionCom)).refs.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            drop(Box::from_raw(this as *mut CompletionCom));
            0
        } else {
            (prev - 1) as u32
        }
    }
}

extern "system" fn comp_invoke(this: *mut c_void, hr: i32, result: *mut c_void) -> i32 {
    unsafe {
        let obj = &*(this as *const CompletionCom);
        if !result.is_null() {
            com_add_ref(result);
        }
        let sender = obj.tx.lock().ok().and_then(|mut g| g.take());
        if let Some(tx) = sender {
            if tx.send((hr, result)).is_err() && !result.is_null() {
                com_release(result);
            }
        } else if !result.is_null() {
            com_release(result);
        }
    }
    S_OK
}

static COMPLETION_VTBL: CompletionVtbl = CompletionVtbl {
    query_interface: comp_qi,
    add_ref: comp_add_ref,
    release: comp_release,
    invoke: comp_invoke,
};

// =========================================================================
// WebView2 Evergreen Runtime Discovery (strictly excludes Stable Edge browser)
// =========================================================================

fn compare_dot_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let ap: Vec<i64> = a.trim().split('.').map(|s| s.parse().unwrap_or(0)).collect();
    let bp: Vec<i64> = b.trim().split('.').map(|s| s.parse().unwrap_or(0)).collect();
    let n = ap.len().max(bp.len());
    for i in 0..n {
        let ai = *ap.get(i).unwrap_or(&0);
        let bi = *bp.get(i).unwrap_or(&0);
        if ai != bi {
            return ai.cmp(&bi);
        }
    }
    std::cmp::Ordering::Equal
}

fn is_valid_dot_version(v: &str) -> bool {
    if v.is_empty() || v == "0.0.0.0" {
        return false;
    }
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    let mut non_zero = false;
    for part in parts {
        let Ok(n) = part.parse::<i64>() else {
            return false;
        };
        if n < 0 {
            return false;
        }
        if n > 0 {
            non_zero = true;
        }
    }
    non_zero
}

fn read_edge_webview_reg(root: HKEY, subkey: &str, wow_flags: u32) -> (String, String) {
    unsafe {
        let sub_w = to_wide_null(subkey);
        let mut hk = null_mut();
        if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ | wow_flags, &mut hk) != 0 {
            return (String::new(), String::new());
        }
        let read_str = |name: &str| -> String {
            let np = to_wide_null(name);
            let mut typ = 0u32;
            let mut n_bytes = 0u32;
            if RegQueryValueExW(hk, np.as_ptr(), null(), &mut typ, null_mut(), &mut n_bytes) != 0
                || n_bytes == 0
                || n_bytes > 4096
            {
                return String::new();
            }
            let mut buf = vec![0u16; (n_bytes as usize / 2) + 1];
            if RegQueryValueExW(
                hk,
                np.as_ptr(),
                null(),
                &mut typ,
                buf.as_mut_ptr() as *mut u8,
                &mut n_bytes,
            ) != 0
            {
                return String::new();
            }
            crate::platform::windows_sys_api::wide_buf_to_string(&buf)
                .trim()
                .to_string()
        };
        let pv = read_str("pv");
        let loc = read_str("location");
        RegCloseKey(hk);
        (pv, loc)
    }
}

pub fn find_webview2_runtime() -> Result<(String, String), String> {
    if std::env::consts::ARCH != "x86_64" {
        return Err(format!("unsupported arch {} for direct WebView2", std::env::consts::ARCH));
    }
    const ARCH: &str = "x64";
    let mut best_ver = String::new();
    let mut best_dll = String::new();

    let mut try_candidate = |ver: &str, dir: &Path| {
        if !is_valid_dot_version(ver) || dir.as_os_str().is_empty() {
            return;
        }
        for p in [
            dir.join("EBWebView").join(ARCH).join("EmbeddedBrowserWebView.dll"),
            dir.join(ARCH).join("EmbeddedBrowserWebView.dll"),
        ] {
            if p.is_file() {
                if best_dll.is_empty()
                    || compare_dot_versions(ver, &best_ver) == std::cmp::Ordering::Greater
                {
                    best_ver = ver.to_string();
                    best_dll = p.to_string_lossy().into_owned();
                }
                return;
            }
        }
    };

    let mut default_roots = Vec::new();
    for env_name in ["ProgramFiles(x86)", "ProgramFiles", "LocalAppData"] {
        if let Ok(v) = std::env::var(env_name) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                default_roots.push(
                    Path::new(trimmed)
                        .join("Microsoft")
                        .join("EdgeWebView")
                        .join("Application"),
                );
            }
        }
    }

    for (root, path, flag) in [
        (
            HKEY_CURRENT_USER,
            format!(r"Software\Microsoft\EdgeUpdate\Clients\{}", WEBVIEW_CLIENT_ID),
            0u32,
        ),
        (
            HKEY_LOCAL_MACHINE,
            format!(r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{}", WEBVIEW_CLIENT_ID),
            KEY_WOW64_32KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            format!(r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{}", WEBVIEW_CLIENT_ID),
            KEY_WOW64_64KEY,
        ),
    ] {
        let (ver, loc) = read_edge_webview_reg(root, &path, flag);
        if !is_valid_dot_version(&ver) {
            continue;
        }
        if !loc.is_empty() && Path::new(&loc).is_absolute() {
            try_candidate(&ver, &Path::new(&loc).join(&ver));
            try_candidate(&ver, Path::new(&loc));
        }
        for root_dir in &default_roots {
            try_candidate(&ver, &root_dir.join(&ver));
        }
    }

    // Fallback directory scan (never scan stable Microsoft\Edge\Application)
    for root_dir in &default_roots {
        let Ok(rd) = fs::read_dir(root_dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if ent.file_type().is_ok_and(|t| t.is_dir()) {
                let name = ent.file_name().to_string_lossy().into_owned();
                if is_valid_dot_version(&name) {
                    try_candidate(&name, &ent.path());
                }
            }
        }
    }

    if best_dll.is_empty() {
        Err("未找到 Microsoft Edge WebView2 Runtime".to_string())
    } else {
        Ok((best_dll, best_ver))
    }
}

// =========================================================================
// Native Win32 Panel Window & WebView2 Session
// =========================================================================

struct NativePanelState {
    hwnd: usize,
    env: usize,
    ctrl: usize,
    wv: usize,
    cur: WindowBounds,
    visible: bool,
    dark: bool,
}

impl Default for NativePanelState {
    fn default() -> Self {
        Self {
            hwnd: 0,
            env: 0,
            ctrl: 0,
            wv: 0,
            cur: WindowBounds::default(),
            visible: false,
            dark: true,
        }
    }
}

fn native_panel() -> &'static Mutex<NativePanelState> {
    static STATE: OnceLock<Mutex<NativePanelState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(NativePanelState::default()))
}

fn close_signal_lock() -> &'static Mutex<Option<mpsc::Sender<()>>> {
    static CH: OnceLock<Mutex<Option<mpsc::Sender<()>>>> = OnceLock::new();
    CH.get_or_init(|| Mutex::new(None))
}

pub fn apply_min_max_info(hwnd: HWND, lparam: LPARAM) {
    if lparam == 0 {
        return;
    }
    let scale = window_dpi_scale(hwnd);
    let mut min_w = (PANEL_MIN_WIDTH_DIP as f64 * scale) as i32;
    let mut min_h = (PANEL_MIN_HEIGHT_DIP as f64 * scale) as i32;

    unsafe {
        let mut rc: RECT = std::mem::zeroed();
        if !hwnd.is_null() && GetWindowRect(hwnd, &mut rc) != 0 {
            let center = POINT {
                x: (rc.left + rc.right) / 2,
                y: (rc.top + rc.bottom) / 2,
            };
            let work = work_area_for_point(center);
            let work_w = work.right - work.left;
            let work_h = work.bottom - work.top;
            if work_w > 0 && min_w > work_w {
                min_w = work_w;
            }
            if work_h > 0 && min_h > work_h {
                min_h = work_h;
            }
        }
        let mmi = &mut *(lparam as *mut MINMAXINFO);
        if min_w > 0 {
            mmi.ptMinTrackSize.x = min_w;
        }
        if min_h > 0 {
            mmi.ptMinTrackSize.y = min_h;
        }
    }
}

unsafe fn apply_window_theme_attributes(hwnd: HWND, dark: bool) {
    if hwnd.is_null() {
        return;
    }
    if let Some(p) = get_proc("dwmapi.dll", "DwmSetWindowAttribute") {
        let f: extern "system" fn(HWND, u32, *const c_void, u32) -> i32 = std::mem::transmute(p);
        let val: i32 = if dark { 1 } else { 0 };
        f(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &val as *const i32 as *const c_void, 4);
    }
}

unsafe fn sync_webview_controller_bounds(hwnd: HWND, ctrl: *mut c_void) {
    if hwnd.is_null() || ctrl.is_null() {
        return;
    }
    let mut cr: RECT = std::mem::zeroed();
    if GetClientRect(hwnd, &mut cr) != 0 {
        let put_bounds: extern "system" fn(*mut c_void, *const RECT) -> i32 =
            std::mem::transmute(com_vtbl_fn(ctrl, 6));
        put_bounds(ctrl, &cr);
    }
}

unsafe fn snapshot_native_bounds(hwnd: HWND, mut prev: WindowBounds) -> WindowBounds {
    if hwnd.is_null() {
        return prev;
    }
    if IsZoomed(hwnd) != 0 {
        prev.maximized = true;
        return prev;
    }
    let mut rc: RECT = std::mem::zeroed();
    if GetWindowRect(hwnd, &mut rc) != 0 {
        let w = rc.right - rc.left;
        let h = rc.bottom - rc.top;
        if w >= 320 && h >= 240 {
            return WindowBounds {
                x: rc.left,
                y: rc.top,
                width: w,
                height: h,
                maximized: false,
            };
        }
    }
    prev
}

unsafe extern "system" fn native_panel_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_GETMINMAXINFO => {
            apply_min_max_info(hwnd, lparam);
            return 0;
        }
        WM_SIZE => {
            let (ctrl, save_wb) = {
                let mut g = native_panel().lock().expect("panel lock");
                let ctrl = g.ctrl as *mut c_void;
                let mut to_save = None;
                if wparam as u32 != SIZE_MINIMIZED {
                    if IsZoomed(hwnd) != 0 {
                        if !g.cur.maximized {
                            g.cur.maximized = true;
                            if g.visible {
                                to_save = Some(g.cur.clone());
                            }
                        }
                    } else if g.cur.maximized {
                        let next = snapshot_native_bounds(hwnd, g.cur.clone());
                        g.cur = next.clone();
                        if g.visible {
                            to_save = Some(next);
                        }
                    }
                }
                (ctrl, to_save)
            };
            if let Some(wb) = save_wb {
                save_window_bounds(&wb);
            }
            if wparam as u32 != SIZE_MINIMIZED && !ctrl.is_null() {
                sync_webview_controller_bounds(hwnd, ctrl);
            }
            return 0;
        }
        WM_MOVE | WM_MOVING => {
            let ctrl = native_panel().lock().expect("panel lock").ctrl as *mut c_void;
            if !ctrl.is_null() {
                let notify: extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(com_vtbl_fn(ctrl, 23));
                notify(ctrl);
            }
            return 0;
        }
        0x0232 /* WM_EXITSIZEMOVE */ => {
            let to_save = {
                let mut g = native_panel().lock().expect("panel lock");
                let next = snapshot_native_bounds(hwnd, g.cur.clone());
                if next != g.cur {
                    g.cur = next.clone();
                    Some(next)
                } else {
                    None
                }
            };
            if let Some(wb) = to_save {
                save_window_bounds(&wb);
            }
            return 0;
        }
        WM_DPICHANGED => {
            if lparam != 0 {
                let suggested = *(lparam as *const RECT);
                SetWindowPos(
                    hwnd,
                    null_mut(),
                    suggested.left,
                    suggested.top,
                    suggested.right - suggested.left,
                    suggested.bottom - suggested.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            let ctrl = native_panel().lock().expect("panel lock").ctrl as *mut c_void;
            if !ctrl.is_null() {
                sync_webview_controller_bounds(hwnd, ctrl);
            }
            return 0;
        }
        WM_ACTIVATE => {
            if (wparam & 0xFFFF) != 0 {
                let (ctrl, vis) = {
                    let g = native_panel().lock().expect("panel lock");
                    (g.ctrl as *mut c_void, g.visible)
                };
                if vis && !ctrl.is_null() {
                    let move_focus: extern "system" fn(*mut c_void, i32) -> i32 =
                        std::mem::transmute(com_vtbl_fn(ctrl, 12));
                    move_focus(ctrl, 0);
                }
            }
            return 0;
        }
        WM_SETTINGCHANGE => {
            let dark = !is_windows_light_theme();
            let changed = {
                let mut g = native_panel().lock().expect("panel lock");
                let ch = g.dark != dark;
                g.dark = dark;
                ch
            };
            if changed {
                apply_window_theme_attributes(hwnd, dark);
            }
            return 0;
        }
        WM_CLOSE => {
            let (next, ctrl) = {
                let mut g = native_panel().lock().expect("panel lock");
                let next = snapshot_native_bounds(hwnd, g.cur.clone());
                g.cur = next.clone();
                g.visible = false;
                (next, g.ctrl as *mut c_void)
            };
            save_window_bounds(&next);
            if !ctrl.is_null() {
                let put_vis: extern "system" fn(*mut c_void, i32) -> i32 =
                    std::mem::transmute(com_vtbl_fn(ctrl, 4));
                put_vis(ctrl, 0);
            }
            ShowWindow(hwnd, SW_HIDE);
            return 0;
        }
        WM_PANEL_SHOW => {
            let (ctrl, maxed) = {
                let mut g = native_panel().lock().expect("panel lock");
                g.visible = true;
                (g.ctrl as *mut c_void, g.cur.maximized)
            };
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else if maxed {
                ShowWindow(hwnd, SW_MAXIMIZE);
            } else {
                ShowWindow(hwnd, SW_SHOW);
            }
            if !ctrl.is_null() {
                sync_webview_controller_bounds(hwnd, ctrl);
                let put_vis: extern "system" fn(*mut c_void, i32) -> i32 =
                    std::mem::transmute(com_vtbl_fn(ctrl, 4));
                put_vis(ctrl, 1);
                let move_focus: extern "system" fn(*mut c_void, i32) -> i32 =
                    std::mem::transmute(com_vtbl_fn(ctrl, 12));
                move_focus(ctrl, 0);
            }
            UpdateWindow(hwnd);
            BringWindowToTop(hwnd);
            SetForegroundWindow(hwnd);
            return 0;
        }
        WM_PANEL_DESTROY => {
            let (next, ctrl, wv, env) = {
                let mut g = native_panel().lock().expect("panel lock");
                let next = snapshot_native_bounds(hwnd, g.cur.clone());
                g.cur = next.clone();
                g.visible = false;
                let c = g.ctrl as *mut c_void;
                let w = g.wv as *mut c_void;
                let e = g.env as *mut c_void;
                g.ctrl = 0;
                g.wv = 0;
                g.env = 0;
                (next, c, w, e)
            };
            save_window_bounds(&next);
            if !wv.is_null() {
                com_release(wv);
            }
            if !ctrl.is_null() {
                let close_fn: extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(com_vtbl_fn(ctrl, 24));
                close_fn(ctrl);
                com_release(ctrl);
            }
            if !env.is_null() {
                com_release(env);
            }
            DestroyWindow(hwnd);
            return 0;
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            return 0;
        }
        _ => {}
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

pub fn register_panel_class() -> Result<(), String> {
    static ONCE: Once = Once::new();
    static ERR: OnceLock<Option<String>> = OnceLock::new();
    ONCE.call_once(|| unsafe {
        let cls_w = to_wide_null("GBFDockPanelWnd");
        let hinst = GetModuleHandleW(null());
        let icon = LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, 0, 0, 0x00000040);
        let cursor = LoadCursorW(null_mut(), IDC_ARROW);
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0x0003, // CS_HREDRAW | CS_VREDRAW
            lpfnWndProc: Some(native_panel_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: icon,
            hCursor: cursor,
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: cls_w.as_ptr(),
            hIconSm: icon,
        };
        let atom = RegisterClassExW(&wc);
        if atom == 0 {
            let _ = ERR.set(Some("RegisterClassExW(GBFDockPanelWnd) failed".to_string()));
        } else {
            let _ = ERR.set(None);
        }
    });
    match ERR.get() {
        Some(Some(e)) => Err(e.clone()),
        _ => Ok(()),
    }
}

unsafe fn pump_messages_until<T>(
    hwnd: HWND,
    rx: &mpsc::Receiver<T>,
    timeout: Duration,
) -> Result<T, String> {
    SetTimer(hwnd, TIMER_WEBVIEW_INIT_PUMP, 25, None);
    let deadline = Instant::now() + timeout;
    let mut m: MSG = std::mem::zeroed();
    let res = loop {
        if let Ok(val) = rx.try_recv() {
            break Ok(val);
        }
        if Instant::now() > deadline {
            break Err(format!("WebView2 初始化超时（>{:?}）", timeout));
        }
        let ret = GetMessageW(&mut m, null_mut(), 0, 0);
        if ret <= 0 {
            if let Ok(val) = rx.try_recv() {
                break Ok(val);
            }
            break Err("窗口消息循环提前结束".to_string());
        }
        TranslateMessage(&m);
        DispatchMessageW(&m);
        if let Ok(val) = rx.try_recv() {
            break Ok(val);
        }
    };
    KillTimer(hwnd, TIMER_WEBVIEW_INIT_PUMP);
    res
}

pub struct WebViewSession {
    pub env: *mut c_void,
    pub ctrl: *mut c_void,
    pub wv: *mut c_void,
}

pub unsafe fn create_webview2_session(
    hwnd: HWND,
    dll_path: &str,
    version: &str,
    user_data_dir: &Path,
    initial_url: &str,
    dark: bool,
) -> Result<WebViewSession, String> {
    let dll_w = to_wide_null(dll_path);
    let hmod = LoadLibraryW(dll_w.as_ptr());
    if hmod.is_null() {
        return Err(format!("加载 EmbeddedBrowserWebView.dll 失败：{}", dll_path));
    }
    let Some(proc_ptr) = GetProcAddress(hmod, b"CreateWebViewEnvironmentWithOptionsInternal\0".as_ptr()) else {
        return Err("未找到 CreateWebViewEnvironmentWithOptionsInternal".to_string());
    };
    let create_env: extern "system" fn(i32, i32, *const u16, *mut c_void, *mut c_void) -> i32 =
        std::mem::transmute(proc_ptr);

    fs::create_dir_all(user_data_dir)
        .map_err(|e| format!("创建 WebView2 配置目录失败：{}", e))?;
    let udd_w = to_wide_null(&user_data_dir.to_string_lossy());

    let opts = Box::into_raw(Box::new(EnvOptionsCom {
        vtbl: &ENV_OPTIONS_VTBL,
        refs: AtomicI32::new(1),
        version: version.to_string(),
    })) as *mut c_void;

    let (env_tx, env_rx) = mpsc::channel();
    let env_handler = Box::into_raw(Box::new(CompletionCom {
        vtbl: &COMPLETION_VTBL,
        refs: AtomicI32::new(1),
        iid: IID_ENV_COMPLETED,
        tx: Mutex::new(Some(env_tx)),
    })) as *mut c_void;

    let hr = create_env(1, 0, udd_w.as_ptr(), opts, env_handler);
    com_release(opts);
    if let Err(e) = check_hr("CreateWebViewEnvironmentWithOptionsInternal", hr) {
        com_release(env_handler);
        return Err(e);
    }
    let env_res = pump_messages_until(hwnd, &env_rx, WEBVIEW_INIT_TIMEOUT);
    com_release(env_handler);
    let (env_hr, env_ptr) = env_res?;
    if let Err(e) = check_hr("EnvironmentCompleted", env_hr) {
        com_release(env_ptr);
        return Err(e);
    }
    if env_ptr.is_null() {
        return Err("EnvironmentCompleted returned nil environment".to_string());
    }

    let (ctrl_tx, ctrl_rx) = mpsc::channel();
    let ctrl_handler = Box::into_raw(Box::new(CompletionCom {
        vtbl: &COMPLETION_VTBL,
        refs: AtomicI32::new(1),
        iid: IID_CTRL_COMPLETED,
        tx: Mutex::new(Some(ctrl_tx)),
    })) as *mut c_void;

    let create_ctrl: extern "system" fn(*mut c_void, HWND, *mut c_void) -> i32 =
        std::mem::transmute(com_vtbl_fn(env_ptr, 3));
    let hr_cc = create_ctrl(env_ptr, hwnd, ctrl_handler);
    if let Err(e) = check_hr("CreateCoreWebView2Controller", hr_cc) {
        com_release(ctrl_handler);
        com_release(env_ptr);
        return Err(e);
    }
    let ctrl_res = pump_messages_until(hwnd, &ctrl_rx, WEBVIEW_INIT_TIMEOUT);
    com_release(ctrl_handler);
    let (ctrl_hr, ctrl_ptr) = match ctrl_res {
        Ok(v) => v,
        Err(e) => {
            com_release(env_ptr);
            return Err(e);
        }
    };
    if let Err(e) = check_hr("ControllerCompleted", ctrl_hr) {
        com_release(ctrl_ptr);
        com_release(env_ptr);
        return Err(e);
    }
    if ctrl_ptr.is_null() {
        com_release(env_ptr);
        return Err("ControllerCompleted returned nil controller".to_string());
    }

    let mut wv_ptr: *mut c_void = null_mut();
    let get_wv: extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(com_vtbl_fn(ctrl_ptr, 25));
    let hr_wv = get_wv(ctrl_ptr, &mut wv_ptr);
    if check_hr("get_CoreWebView2", hr_wv).is_err() || wv_ptr.is_null() {
        let close_fn: extern "system" fn(*mut c_void) -> i32 =
            std::mem::transmute(com_vtbl_fn(ctrl_ptr, 24));
        close_fn(ctrl_ptr);
        com_release(ctrl_ptr);
        com_release(env_ptr);
        return Err("get_CoreWebView2 failed".to_string());
    }

    let ctrl2 = com_query_interface(ctrl_ptr, &IID_CONTROLLER2);
    if !ctrl2.is_null() {
        let bg = if dark {
            pack_color_argb(0xFF, 0x11, 0x13, 0x17)
        } else {
            pack_color_argb(0xFF, 0xF1, 0xF4, 0xF9)
        };
        let put_bg: extern "system" fn(*mut c_void, u32) -> i32 =
            std::mem::transmute(com_vtbl_fn(ctrl2, 27));
        put_bg(ctrl2, bg);
        com_release(ctrl2);
    }

    sync_webview_controller_bounds(hwnd, ctrl_ptr);
    if !initial_url.is_empty() {
        let url_w = to_wide_null(initial_url);
        let nav: extern "system" fn(*mut c_void, *const u16) -> i32 =
            std::mem::transmute(com_vtbl_fn(wv_ptr, 5));
        let _ = nav(wv_ptr, url_w.as_ptr());
    }

    Ok(WebViewSession {
        env: env_ptr,
        ctrl: ctrl_ptr,
        wv: wv_ptr,
    })
}

pub fn focus_native_panel() -> bool {
    let hwnd = native_panel().lock().expect("panel lock").hwnd as HWND;
    if hwnd.is_null() {
        return false;
    }
    unsafe {
        if IsWindow(hwnd) == 0 {
            return false;
        }
        PostMessageW(hwnd, WM_PANEL_SHOW, 0, 0);
    }
    true
}

pub fn close_native_panel() {
    let hwnd = native_panel().lock().expect("panel lock").hwnd as HWND;
    if hwnd.is_null() {
        return;
    }
    unsafe {
        PostMessageW(hwnd, WM_PANEL_DESTROY, 0, 0);
    }
    if let Some(rx) = close_signal_lock().lock().ok().and_then(|mut g| g.take()) {
        drop(rx);
    }
    std::thread::sleep(Duration::from_millis(120));
}

pub fn init_process_dpi_awareness() {
    unsafe {
        if let Some(p) = get_proc("user32.dll", "SetProcessDpiAwarenessContext") {
            let f: extern "system" fn(isize) -> i32 = std::mem::transmute(p);
            if f(DPI_AWARENESS_PER_MONITOR_V2) != 0 {
                return;
            }
        }
        if let Some(p) = get_proc("user32.dll", "SetProcessDPIAware") {
            let f: extern "system" fn() -> i32 = std::mem::transmute(p);
            let _ = f();
        }
    }
}

pub fn launch_native_panel(url: &str, wb: WindowBounds) -> Result<(), String> {
    if focus_native_panel() {
        return Ok(());
    }
    let (dll_path, version) = find_webview2_runtime()?;
    register_panel_class()?;

    let (ready_tx, ready_rx) = mpsc::channel();
    let url_s = url.to_string();

    std::thread::spawn(move || unsafe {
        if let Some(p) = get_proc("user32.dll", "SetThreadDpiAwarenessContext") {
            let f: extern "system" fn(isize) -> isize = std::mem::transmute(p);
            f(DPI_AWARENESS_PER_MONITOR_V2);
        }
        let hr = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
        let need_uninit = hr >= 0;

        let cls_w = to_wide_null("GBFDockPanelWnd");
        let title_w = to_wide_null(PANEL_TITLE);
        let hinst = GetModuleHandleW(null());
        let hwnd = CreateWindowExW(
            0,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            wb.x,
            wb.y,
            wb.width,
            wb.height,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            let _ = ready_tx.send(Err("CreateWindowExW failed".to_string()));
            if need_uninit {
                CoUninitialize();
            }
            return;
        }

        let dark = !is_windows_light_theme();
        apply_window_theme_attributes(hwnd, dark);

        {
            let mut g = native_panel().lock().expect("panel lock");
            g.hwnd = hwnd as usize;
            g.cur = wb.clone();
            g.dark = dark;
            g.visible = false;
        }

        let user_data_dir: PathBuf = window_bounds_path()
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("webview2-profile");

        let sess = match create_webview2_session(hwnd, &dll_path, &version, &user_data_dir, &url_s, dark) {
            Ok(s) => s,
            Err(e) => {
                {
                    let mut g = native_panel().lock().expect("panel lock");
                    g.hwnd = 0;
                }
                DestroyWindow(hwnd);
                let _ = ready_tx.send(Err(e));
                if need_uninit {
                    CoUninitialize();
                }
                return;
            }
        };

        {
            let mut g = native_panel().lock().expect("panel lock");
            g.env = sess.env as usize;
            g.ctrl = sess.ctrl as usize;
            g.wv = sess.wv as usize;
            g.visible = true;
        }

        let scale = window_dpi_scale(hwnd);
        let min_w = (PANEL_MIN_WIDTH_DIP as f64 * scale) as i32;
        let min_h = (PANEL_MIN_HEIGHT_DIP as f64 * scale) as i32;
        let mut show_wb = wb;
        show_wb.width = show_wb.width.max(min_w);
        show_wb.height = show_wb.height.max(min_h);
        if !show_wb.maximized {
            SetWindowPos(
                hwnd,
                null_mut(),
                show_wb.x,
                show_wb.y,
                show_wb.width,
                show_wb.height,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        sync_webview_controller_bounds(hwnd, sess.ctrl);
        let put_vis: extern "system" fn(*mut c_void, i32) -> i32 =
            std::mem::transmute(com_vtbl_fn(sess.ctrl, 4));
        put_vis(sess.ctrl, 1);

        if show_wb.maximized {
            ShowWindow(hwnd, SW_MAXIMIZE);
        } else {
            ShowWindow(hwnd, SW_SHOW);
        }
        UpdateWindow(hwnd);
        BringWindowToTop(hwnd);
        SetForegroundWindow(hwnd);

        let _ = ready_tx.send(Ok(()));

        let mut m: MSG = std::mem::zeroed();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }

        {
            let mut g = native_panel().lock().expect("panel lock");
            g.hwnd = 0;
            g.env = 0;
            g.ctrl = 0;
            g.wv = 0;
        }
        if need_uninit {
            CoUninitialize();
        }
    });

    ready_rx
        .recv()
        .map_err(|_| "WebView2 启动线程异常退出".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_min_max_info_layout_and_clamp() {
        assert_eq!(std::mem::size_of::<MINMAXINFO>(), 40);
        assert_eq!(std::mem::offset_of!(MINMAXINFO, ptMinTrackSize), 24);

        let mut mmi: MINMAXINFO = unsafe { std::mem::zeroed() };
        apply_min_max_info(null_mut(), &mut mmi as *mut MINMAXINFO as LPARAM);
        let scale = crate::platform::windows_sys_api::system_dpi_scale();
        let want_w = (PANEL_MIN_WIDTH_DIP as f64 * scale) as i32;
        let want_h = (PANEL_MIN_HEIGHT_DIP as f64 * scale) as i32;
        assert_eq!(mmi.ptMinTrackSize.x, want_w);
        assert_eq!(mmi.ptMinTrackSize.y, want_h);

        register_panel_class().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || unsafe {
            let cls_w = to_wide_null("GBFDockPanelWnd");
            let title_w = to_wide_null("GBF-Dock Rust MMI Test");
            let hinst = GetModuleHandleW(null());
            let hwnd = CreateWindowExW(
                0,
                cls_w.as_ptr(),
                title_w.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                0,
                0,
                800,
                700,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );
            if hwnd.is_null() {
                let _ = done_tx.send(Err("CreateWindowExW failed".to_string()));
                return;
            }
            let mut msg_mmi: MINMAXINFO = std::mem::zeroed();
            windows_sys::Win32::UI::WindowsAndMessaging::SendMessageW(
                hwnd,
                WM_GETMINMAXINFO,
                0,
                &mut msg_mmi as *mut MINMAXINFO as LPARAM,
            );
            let win_scale = window_dpi_scale(hwnd);
            let exp_w = (PANEL_MIN_WIDTH_DIP as f64 * win_scale) as i32;
            let exp_h = (PANEL_MIN_HEIGHT_DIP as f64 * win_scale) as i32;
            DestroyWindow(hwnd);
            if msg_mmi.ptMinTrackSize.x != exp_w || msg_mmi.ptMinTrackSize.y != exp_h {
                let _ = done_tx.send(Err(format!(
                    "WM_GETMINMAXINFO got ({}, {}), want ({}, {})",
                    msg_mmi.ptMinTrackSize.x, msg_mmi.ptMinTrackSize.y, exp_w, exp_h
                )));
            } else {
                let _ = done_tx.send(Ok(()));
            }
        });
        done_rx.recv().unwrap().unwrap();
    }

    #[test]
    fn test_webview2_runtime_discovery_and_smoke() {
        let Ok((dll_path, ver)) = find_webview2_runtime() else {
            eprintln!("Skipping WebView2 smoke test: Evergreen WebView2 Runtime not installed");
            return;
        };
        assert!(
            !dll_path.to_ascii_lowercase().contains(r"\microsoft\edge\application\"),
            "must never pick Stable Edge DLL: {}",
            dll_path
        );
        eprintln!("Discovered WebView2 {} at {}", ver, dll_path);
        register_panel_class().unwrap();

        let tmp = std::env::temp_dir().join(format!("gbf-dock-wv2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let tmp_clone = tmp.clone();

        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || unsafe {
            let hr = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
            let need_uninit = hr >= 0;
            let cls_w = to_wide_null("GBFDockPanelWnd");
            let title_w = to_wide_null("GBF-Dock Rust WV2 Smoke");
            let hinst = GetModuleHandleW(null());
            let hwnd = CreateWindowExW(
                0,
                cls_w.as_ptr(),
                title_w.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                0,
                0,
                720,
                620,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );
            if hwnd.is_null() {
                let _ = done_tx.send(Err("CreateWindowExW failed".to_string()));
                if need_uninit {
                    CoUninitialize();
                }
                return;
            }
            let res = create_webview2_session(hwnd, &dll_path, &ver, &tmp_clone, "about:blank", true);
            match res {
                Ok(sess) => {
                    com_release(sess.wv);
                    let close_fn: extern "system" fn(*mut c_void) -> i32 =
                        std::mem::transmute(com_vtbl_fn(sess.ctrl, 24));
                    close_fn(sess.ctrl);
                    com_release(sess.ctrl);
                    com_release(sess.env);
                    DestroyWindow(hwnd);
                    let _ = done_tx.send(Ok(()));
                }
                Err(e) => {
                    DestroyWindow(hwnd);
                    let _ = done_tx.send(Err(e));
                }
            }
            if need_uninit {
                CoUninitialize();
            }
        });
        let outcome = done_rx.recv().unwrap();
        let _ = fs::remove_dir_all(&tmp);
        outcome.unwrap();
    }
}
