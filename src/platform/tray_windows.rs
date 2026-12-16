use crate::config::{APP_NAME, APP_VERSION};
use crate::platform::windows_sys_api::{
    get_proc, is_windows_light_theme, to_wide_null, window_dpi_scale, work_area_for_point,
    TrayAppActions, TrayFlyoutStats,
};
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreatePen,
    CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, Ellipse, EndPaint, FillRect, FrameRect,
    GetStockObject, InvalidateRect, RoundRect, SelectObject, SetBkMode, SetTextColor,
    CLEARTYPE_QUALITY, DEFAULT_CHARSET, DT_END_ELLIPSIS, DT_LEFT, DT_RIGHT, DT_SINGLELINE,
    DT_VCENTER, NULL_PEN, PAINTSTRUCT, PS_SOLID, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DispatchMessageW,
    GetCursorPos, GetMessageW, GetSystemMetrics, GetWindowRect, KillTimer, LoadCursorW,
    LoadImageW, PostMessageW, RegisterClassExW, RegisterWindowMessageW, SetForegroundWindow,
    SetMenuDefaultItem, SetTimer, SetWindowPos, ShowWindow, TrackPopupMenu, TranslateMessage,
    HWND_TOPMOST, IDC_ARROW, IMAGE_ICON, MA_NOACTIVATE, MF_SEPARATOR, MF_STRING, SM_CXSMICON,
    SM_CYSMICON, SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_HIDE, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, WM_ENDSESSION, WM_ERASEBKGND, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
    WM_MOUSEACTIVATE, WM_NULL, WM_PAINT, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_TIMER, WNDCLASSEXW,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};

const WM_TRAY_CALLBACK: u32 = 0x8001;
const MENU_OPEN: usize = 1;
const MENU_GAME: usize = 2;
const MENU_QUIT: usize = 3;

const TIMER_SINGLE_CLICK: usize = 1;
const TIMER_FLYOUT_WATCH: usize = 2;
const TIMER_FLYOUT_PAINT: usize = 3;

const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWCP_ROUND: u32 = 2;
const VK_LBUTTON: i32 = 0x01;
const VK_RBUTTON: i32 = 0x02;

struct TrayGlobal {
    nid: NOTIFYICONDATAW,
    active: bool,
    notified: bool,
    taskbar_created_msg: u32,
    ignore_next_lbutton_up: bool,
    pending_click_pt: POINT,
}

unsafe impl Send for TrayGlobal {}

fn tray_state() -> &'static Mutex<TrayGlobal> {
    static TRAY: OnceLock<Mutex<TrayGlobal>> = OnceLock::new();
    TRAY.get_or_init(|| {
        Mutex::new(TrayGlobal {
            nid: unsafe { std::mem::zeroed() },
            active: false,
            notified: false,
            taskbar_created_msg: 0,
            ignore_next_lbutton_up: false,
            pending_click_pt: POINT { x: 0, y: 0 },
        })
    })
}

struct FlyoutState {
    hwnd: usize,
    visible: bool,
    open_pt: POINT,
    opened_at: Option<Instant>,
    entered: bool,
    outside_ticks: i32,
    scale: f64,
    width: i32,
    height: i32,
    light_theme: bool,
}

fn flyout_state() -> &'static Mutex<FlyoutState> {
    static FLYOUT: OnceLock<Mutex<FlyoutState>> = OnceLock::new();
    FLYOUT.get_or_init(|| {
        Mutex::new(FlyoutState {
            hwnd: 0,
            visible: false,
            open_pt: POINT { x: 0, y: 0 },
            opened_at: None,
            entered: false,
            outside_ticks: 0,
            scale: 1.0,
            width: 280,
            height: 150,
            light_theme: false,
        })
    })
}

fn tray_app_holder() -> &'static Mutex<Option<Arc<dyn TrayAppActions>>> {
    static HOLDER: OnceLock<Mutex<Option<Arc<dyn TrayAppActions>>>> = OnceLock::new();
    HOLDER.get_or_init(|| Mutex::new(None))
}

fn copy_utf16_slice(dst: &mut [u16], s: &str) {
    dst.fill(0);
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    if wide.len() >= dst.len() {
        wide.truncate(dst.len().saturating_sub(1));
    }
    dst[..wide.len()].copy_from_slice(&wide);
}

#[inline]
const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

pub(crate) fn format_bytes_ui(n: i64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2} GB", n as f64 / 1e9)
    } else if n >= 1_000_000 {
        format!("{:.1} MB", n as f64 / 1e6)
    } else {
        format!("{} KB", (n.max(0) + 500) / 1000)
    }
}

pub(crate) fn compute_flyout_rect(click_pt: POINT, work: RECT, scale: f64) -> (i32, i32, i32, i32) {
    let s = if scale > 0.0 { scale } else { 1.0 };
    let w = (280.0 * s) as i32;
    let h = (150.0 * s) as i32;
    let margin = (10.0 * s) as i32;

    let mut x = click_pt.x - w / 2;
    if x < work.left + margin {
        x = work.left + margin;
    }
    if x + w > work.right - margin {
        x = work.right - w - margin;
    }

    let edge = (6.0 * s) as i32;
    let y = if click_pt.y >= work.bottom - edge {
        work.bottom - h - margin
    } else if click_pt.y <= work.top + edge {
        work.top + margin
    } else {
        let mut cy = click_pt.y - h - margin;
        if cy < work.top + margin {
            cy = click_pt.y + margin;
        }
        if cy + h > work.bottom - margin {
            cy = work.bottom - h - margin;
        }
        cy
    };

    (x, y, w, h)
}

unsafe fn set_dwm_attr_u32(hwnd: HWND, attr: u32, val: u32) {
    if let Some(p) = get_proc("dwmapi.dll", "DwmSetWindowAttribute") {
        let f: extern "system" fn(HWND, u32, *const c_void, u32) -> i32 = std::mem::transmute(p);
        let _ = f(hwnd, attr, &val as *const u32 as *const c_void, 4);
    }
}

unsafe fn is_mouse_button_down(vk: i32) -> bool {
    if let Some(p) = get_proc("user32.dll", "GetAsyncKeyState") {
        let f: extern "system" fn(i32) -> i16 = std::mem::transmute(p);
        return ((f(vk) as u16) & 0x8000) != 0;
    }
    false
}

unsafe fn hide_flyout() {
    let hwnd = {
        let mut g = flyout_state().lock().expect("flyout lock");
        if g.hwnd == 0 || !g.visible {
            return;
        }
        g.visible = false;
        g.hwnd as HWND
    };
    KillTimer(hwnd, TIMER_FLYOUT_WATCH);
    KillTimer(hwnd, TIMER_FLYOUT_PAINT);
    ShowWindow(hwnd, SW_HIDE);
}

unsafe fn show_flyout(click_pt: POINT) {
    let hwnd = {
        let g = flyout_state().lock().expect("flyout lock");
        if g.hwnd == 0 {
            return;
        }
        g.hwnd as HWND
    };

    let light = is_windows_light_theme();
    let scale = window_dpi_scale(hwnd);
    let work = work_area_for_point(click_pt);
    let (x, y, w, h) = compute_flyout_rect(click_pt, work, scale);

    let border_clr = if light {
        rgb(0xD8, 0xE0, 0xEB)
    } else {
        rgb(0x2E, 0x35, 0x45)
    };
    set_dwm_attr_u32(hwnd, DWMWA_BORDER_COLOR, border_clr);

    {
        let mut g = flyout_state().lock().expect("flyout lock");
        g.open_pt = click_pt;
        g.opened_at = Some(Instant::now());
        g.entered = false;
        g.outside_ticks = 0;
        g.scale = scale;
        g.width = w;
        g.height = h;
        g.light_theme = light;
        g.visible = true;
    }

    SetWindowPos(
        hwnd,
        HWND_TOPMOST,
        x,
        y,
        w,
        h,
        SWP_NOACTIVATE | SWP_SHOWWINDOW,
    );
    InvalidateRect(hwnd, null(), 0);
    SetTimer(hwnd, TIMER_FLYOUT_WATCH, 50, None);
    SetTimer(hwnd, TIMER_FLYOUT_PAINT, 1000, None);
}

unsafe fn watch_flyout(hwnd: HWND) {
    let (visible, scale, open_pt, opened_at, entered) = {
        let g = flyout_state().lock().expect("flyout lock");
        if !g.visible {
            return;
        }
        (g.visible, g.scale, g.open_pt, g.opened_at, g.entered)
    };
    if !visible {
        return;
    }

    let mut cur = POINT { x: 0, y: 0 };
    GetCursorPos(&mut cur);
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    GetWindowRect(hwnd, &mut rc);

    let pad = (4.0 * scale) as i32;
    let in_flyout = cur.x >= rc.left - pad
        && cur.x <= rc.right + pad
        && cur.y >= rc.top - pad
        && cur.y <= rc.bottom + pad;
    if in_flyout {
        let mut g = flyout_state().lock().expect("flyout lock");
        g.entered = true;
        g.outside_ticks = 0;
        return;
    }

    if entered {
        hide_flyout();
        return;
    }

    if opened_at.is_some_and(|t| t.elapsed() > Duration::from_millis(350))
        && (is_mouse_button_down(VK_LBUTTON) || is_mouse_button_down(VK_RBUTTON))
    {
        hide_flyout();
        return;
    }

    let spot_r = (28.0 * scale) as i32;
    let near_tray = (cur.x - open_pt.x).abs() <= spot_r && (cur.y - open_pt.y).abs() <= spot_r;
    let mut corridor = false;
    if cur.x >= rc.left - pad && cur.x <= rc.right + pad {
        if open_pt.y > rc.bottom && cur.y >= rc.bottom && cur.y <= open_pt.y + spot_r / 2 {
            corridor = true;
        } else if open_pt.y < rc.top && cur.y <= rc.top && cur.y >= open_pt.y - spot_r / 2 {
            corridor = true;
        }
    }

    let mut should_hide = false;
    {
        let mut g = flyout_state().lock().expect("flyout lock");
        if near_tray || corridor {
            g.outside_ticks = 0;
        } else {
            g.outside_ticks += 1;
            if g.outside_ticks >= 2 {
                should_hide = true;
            }
        }
    }
    if should_hide {
        hide_flyout();
    }
}

unsafe fn make_font(px: i32, weight: i32, face: &str) -> *mut c_void {
    let fw = to_wide_null(face);
    CreateFontW(
        -px,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        0,
        0,
        CLEARTYPE_QUALITY as u32,
        0,
        fw.as_ptr(),
    )
}

unsafe fn draw_text_rc(
    hdc: *mut c_void,
    font: *mut c_void,
    color: u32,
    text: &str,
    mut rc: RECT,
    flags: u32,
) {
    let wide: Vec<u16> = text.encode_utf16().collect();
    if wide.is_empty() {
        return;
    }
    let old = SelectObject(hdc, font);
    SetTextColor(hdc, color);
    DrawTextW(hdc, wide.as_ptr(), wide.len() as i32, &mut rc, flags);
    SelectObject(hdc, old);
}

unsafe fn draw_rounded_box(
    hdc: *mut c_void,
    rc: RECT,
    radius: i32,
    fill_clr: u32,
    border_clr: u32,
) {
    let brush = CreateSolidBrush(fill_clr);
    let pen = CreatePen(PS_SOLID, 1, border_clr);
    let old_b = SelectObject(hdc, brush);
    let old_p = SelectObject(hdc, pen);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);
    SelectObject(hdc, old_b);
    SelectObject(hdc, old_p);
    DeleteObject(brush);
    DeleteObject(pen);
}

unsafe fn draw_filled_circle(hdc: *mut c_void, l: i32, t: i32, r: i32, b: i32, fill_clr: u32) {
    let brush = CreateSolidBrush(fill_clr);
    let n_pen = GetStockObject(NULL_PEN as i32);
    let old_b = SelectObject(hdc, brush);
    let old_p = SelectObject(hdc, n_pen);
    Ellipse(hdc, l, t, r, b);
    SelectObject(hdc, old_b);
    SelectObject(hdc, old_p);
    DeleteObject(brush);
}

unsafe fn paint_flyout(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    if hdc.is_null() {
        return;
    }

    let (w, h, scale, light) = {
        let g = flyout_state().lock().expect("flyout lock");
        (g.width, g.height, g.scale, g.light_theme)
    };
    if w <= 0 || h <= 0 {
        EndPaint(hwnd, &ps);
        return;
    }
    let s = if scale > 0.0 { scale } else { 1.0 };

    let stats: TrayFlyoutStats = tray_app_holder()
        .lock()
        .expect("tray holder")
        .as_ref()
        .map(|a| a.flyout_stats())
        .unwrap_or_default();

    let mem_dc = CreateCompatibleDC(hdc);
    let bmp = CreateCompatibleBitmap(hdc, w, h);
    let old_bmp = SelectObject(mem_dc, bmp);

    let (bg_clr, card_clr, border_clr, text_clr, muted_clr, accent_clr, track_clr, ok_clr) =
        if light {
            (
                rgb(0xF1, 0xF4, 0xF9),
                rgb(0xFF, 0xFF, 0xFF),
                rgb(0xDC, 0xE3, 0xEE),
                rgb(0x0F, 0x17, 0x2A),
                rgb(0x64, 0x74, 0x8B),
                rgb(0x16, 0xA3, 0x4A),
                rgb(0xE2, 0xE8, 0xF0),
                rgb(0x15, 0x80, 0x3D),
            )
        } else {
            (
                rgb(0x15, 0x18, 0x1E),
                rgb(0x1E, 0x22, 0x2B),
                rgb(0x2E, 0x35, 0x45),
                rgb(0xFF, 0xFF, 0xFF),
                rgb(0x94, 0xA3, 0xB8),
                rgb(0x22, 0xC5, 0x5E),
                rgb(0x26, 0x2C, 0x3A),
                rgb(0x4A, 0xDE, 0x80),
            )
        };

    let bg_brush = CreateSolidBrush(bg_clr);
    let full_rc = RECT {
        left: 0,
        top: 0,
        right: w,
        bottom: h,
    };
    FillRect(mem_dc, &full_rc, bg_brush);
    DeleteObject(bg_brush);

    if get_proc("dwmapi.dll", "DwmSetWindowAttribute").is_none() {
        let b_brush = CreateSolidBrush(border_clr);
        FrameRect(mem_dc, &full_rc, b_brush);
        DeleteObject(b_brush);
    }

    SetBkMode(mem_dc, TRANSPARENT as i32);

    let total = stats.hits + stats.merged + stats.misses;
    let (rate_ratio, rate_text, rate_sub) = if total > 0 {
        let r = (stats.hits + stats.merged) as f64 / total as f64;
        (
            r,
            format!("{:.1}%", r * 100.0),
            format!("命中 {} / {}", stats.hits + stats.merged, total),
        )
    } else {
        (0.0, "0.0%".to_string(), "暂无资源请求".to_string())
    };
    let size_text = format_bytes_ui(stats.cached_bytes);
    let size_sub = format!("共 {} 个文件", stats.cached_files);
    let (status_text, dot_clr) = if stats.proxy_active {
        ("代理接管中", ok_clr)
    } else if stats.isolated_ready {
        ("独立加速就绪", ok_clr)
    } else {
        ("待机中", accent_clr)
    };

    let pad = (14.0 * s) as i32;
    let title_font = make_font((14.0 * s) as i32, 700, "Microsoft YaHei UI");
    let small_font = make_font((12.0 * s) as i32, 400, "Microsoft YaHei UI");
    let val_font = make_font((22.0 * s) as i32, 700, "Segoe UI");

    let dot_size = (8.0 * s) as i32;
    let dot_x = pad;
    let dot_y = (16.0 * s) as i32;
    draw_filled_circle(
        mem_dc,
        dot_x,
        dot_y,
        dot_x + dot_size,
        dot_y + dot_size,
        dot_clr,
    );

    draw_text_rc(
        mem_dc,
        title_font,
        text_clr,
        &format!("{} v{}", APP_NAME, APP_VERSION),
        RECT {
            left: dot_x + dot_size + (7.0 * s) as i32,
            top: (9.0 * s) as i32,
            right: w - pad - (88.0 * s) as i32,
            bottom: (29.0 * s) as i32,
        },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let st_clr = if stats.proxy_active || stats.isolated_ready {
        ok_clr
    } else {
        muted_clr
    };
    draw_text_rc(
        mem_dc,
        small_font,
        st_clr,
        status_text,
        RECT {
            left: w - pad - (96.0 * s) as i32,
            top: (9.0 * s) as i32,
            right: w - pad,
            bottom: (29.0 * s) as i32,
        },
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
    );

    let card_top = (36.0 * s) as i32;
    let card_h = (74.0 * s) as i32;
    let gap = (10.0 * s) as i32;
    let card_w = (w - pad * 2 - gap) / 2;

    let left_card = RECT {
        left: pad,
        top: card_top,
        right: pad + card_w,
        bottom: card_top + card_h,
    };
    let right_card = RECT {
        left: pad + card_w + gap,
        top: card_top,
        right: w - pad,
        bottom: card_top + card_h,
    };
    let radius = (8.0 * s) as i32;
    draw_rounded_box(mem_dc, left_card, radius, card_clr, border_clr);
    draw_rounded_box(mem_dc, right_card, radius, card_clr, border_clr);

    let in_pad = (10.0 * s) as i32;
    draw_text_rc(
        mem_dc,
        small_font,
        muted_clr,
        "缓存读取率",
        RECT {
            left: left_card.left + in_pad,
            top: left_card.top + (7.0 * s) as i32,
            right: left_card.right - in_pad,
            bottom: left_card.top + (22.0 * s) as i32,
        },
        DT_LEFT | DT_SINGLELINE,
    );
    draw_text_rc(
        mem_dc,
        val_font,
        accent_clr,
        &rate_text,
        RECT {
            left: left_card.left + in_pad,
            top: left_card.top + (23.0 * s) as i32,
            right: left_card.right - in_pad,
            bottom: left_card.top + (49.0 * s) as i32,
        },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_text_rc(
        mem_dc,
        small_font,
        muted_clr,
        &rate_sub,
        RECT {
            left: left_card.left + in_pad,
            top: left_card.top + (50.0 * s) as i32,
            right: left_card.right - in_pad,
            bottom: left_card.bottom - (5.0 * s) as i32,
        },
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    draw_text_rc(
        mem_dc,
        small_font,
        muted_clr,
        "已缓存空间",
        RECT {
            left: right_card.left + in_pad,
            top: right_card.top + (7.0 * s) as i32,
            right: right_card.right - in_pad,
            bottom: right_card.top + (22.0 * s) as i32,
        },
        DT_LEFT | DT_SINGLELINE,
    );
    draw_text_rc(
        mem_dc,
        val_font,
        text_clr,
        &size_text,
        RECT {
            left: right_card.left + in_pad,
            top: right_card.top + (23.0 * s) as i32,
            right: right_card.right - in_pad,
            bottom: right_card.top + (49.0 * s) as i32,
        },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_text_rc(
        mem_dc,
        small_font,
        muted_clr,
        &size_sub,
        RECT {
            left: right_card.left + in_pad,
            top: right_card.top + (50.0 * s) as i32,
            right: right_card.right - in_pad,
            bottom: right_card.bottom - (5.0 * s) as i32,
        },
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let bar_top = card_top + card_h + (9.0 * s) as i32;
    let bar_h = ((4.0 * s) as i32).max(3);
    let bar_rc = RECT {
        left: pad,
        top: bar_top,
        right: w - pad,
        bottom: bar_top + bar_h,
    };
    draw_rounded_box(mem_dc, bar_rc, bar_h, track_clr, track_clr);
    if rate_ratio > 0.0 {
        let r_clamped = rate_ratio.min(1.0);
        let fill_w = (((bar_rc.right - bar_rc.left) as f64) * r_clamped) as i32;
        let fill_w = fill_w.max(bar_h);
        draw_rounded_box(
            mem_dc,
            RECT {
                left: bar_rc.left,
                top: bar_rc.top,
                right: bar_rc.left + fill_w,
                bottom: bar_rc.bottom,
            },
            bar_h,
            accent_clr,
            accent_clr,
        );
    }

    draw_text_rc(
        mem_dc,
        small_font,
        muted_clr,
        "双击图标打开面板 · 移开鼠标消失",
        RECT {
            left: pad,
            top: bar_top + bar_h + (5.0 * s) as i32,
            right: w - pad,
            bottom: h - (7.0 * s) as i32,
        },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);

    DeleteObject(title_font);
    DeleteObject(small_font);
    DeleteObject(val_font);
    SelectObject(mem_dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem_dc);
    EndPaint(hwnd, &ps);
}

unsafe extern "system" fn flyout_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint_flyout(hwnd);
            0
        }
        WM_LBUTTONUP => {
            hide_flyout();
            if let Some(app) = tray_app_holder().lock().expect("tray holder").clone() {
                std::thread::spawn(move || app.show_window_blocking());
            }
            0
        }
        WM_TIMER => {
            if wparam == TIMER_FLYOUT_WATCH {
                watch_flyout(hwnd);
            } else if wparam == TIMER_FLYOUT_PAINT {
                let vis = flyout_state().lock().expect("flyout lock").visible;
                if vis {
                    InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn init_flyout_window(hinst: *mut c_void) {
    let cls_w = to_wide_null("GBFDockFlyoutRs");
    let cursor = LoadCursorW(null_mut(), IDC_ARROW);
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: 0,
        lpfnWndProc: Some(flyout_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: null_mut(),
        hCursor: cursor,
        hbrBackground: null_mut(),
        lpszMenuName: null(),
        lpszClassName: cls_w.as_ptr(),
        hIconSm: null_mut(),
    };
    let _ = RegisterClassExW(&wc);
    let hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        cls_w.as_ptr(),
        cls_w.as_ptr(),
        WS_POPUP,
        0,
        0,
        280,
        150,
        null_mut(),
        null_mut(),
        hinst,
        null(),
    );
    if !hwnd.is_null() {
        flyout_state().lock().expect("flyout lock").hwnd = hwnd as usize;
        set_dwm_attr_u32(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND);
    }
}

unsafe fn show_tray_menu(hwnd: HWND) {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }
    for (id, label) in [
        (MENU_OPEN, "打开控制面板"),
        (MENU_GAME, "启动游戏"),
        (0, ""),
        (MENU_QUIT, "退出 GBF-Dock"),
    ] {
        if id == 0 {
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
        } else {
            let lw = to_wide_null(label);
            AppendMenuW(menu, MF_STRING, id, lw.as_ptr());
        }
    }
    SetMenuDefaultItem(menu, MENU_OPEN as u32, 0);
    let mut pt = POINT { x: 0, y: 0 };
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        menu,
        TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
        pt.x,
        pt.y,
        0,
        hwnd,
        null(),
    ) as usize;
    DestroyMenu(menu);
    PostMessageW(hwnd, WM_NULL, 0, 0);

    let app_opt = tray_app_holder().lock().expect("tray holder").clone();
    let Some(app) = app_opt else {
        return;
    };
    match cmd {
        MENU_OPEN => {
            std::thread::spawn(move || app.show_window_blocking());
        }
        MENU_GAME => {
            std::thread::spawn(move || app.launch_game_from_tray());
        }
        MENU_QUIT => {
            app.request_exit();
        }
        _ => {}
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let tb_msg = tray_state().lock().expect("tray lock").taskbar_created_msg;
    if msg == WM_TRAY_CALLBACK {
        let ev = lparam as u32;
        if ev == WM_LBUTTONDBLCLK {
            KillTimer(hwnd, TIMER_SINGLE_CLICK);
            tray_state().lock().expect("tray lock").ignore_next_lbutton_up = true;
            hide_flyout();
            if let Some(app) = tray_app_holder().lock().expect("tray holder").clone() {
                std::thread::spawn(move || app.show_window_blocking());
            }
            return 0;
        }
        if ev == WM_LBUTTONUP {
            let should_skip = {
                let mut g = tray_state().lock().expect("tray lock");
                if g.ignore_next_lbutton_up {
                    g.ignore_next_lbutton_up = false;
                    true
                } else {
                    false
                }
            };
            if should_skip {
                return 0;
            }
            if flyout_state().lock().expect("flyout lock").visible {
                hide_flyout();
                return 0;
            }
            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            tray_state().lock().expect("tray lock").pending_click_pt = pt;
            SetTimer(hwnd, TIMER_SINGLE_CLICK, 250, None);
            return 0;
        }
        if ev == WM_RBUTTONUP {
            KillTimer(hwnd, TIMER_SINGLE_CLICK);
            hide_flyout();
            show_tray_menu(hwnd);
            return 0;
        }
    } else if msg == WM_TIMER && wparam == TIMER_SINGLE_CLICK {
        KillTimer(hwnd, TIMER_SINGLE_CLICK);
        let pt = tray_state().lock().expect("tray lock").pending_click_pt;
        show_flyout(pt);
        return 0;
    } else if msg == WM_QUERYENDSESSION {
        return 1;
    } else if msg == WM_ENDSESSION && wparam != 0 {
        if let Some(app) = tray_app_holder().lock().expect("tray holder").clone() {
            app.request_exit();
        }
        return 0;
    } else if tb_msg != 0 && msg == tb_msg {
        let mut g = tray_state().lock().expect("tray lock");
        Shell_NotifyIconW(NIM_ADD, &g.nid);
        g.active = true;
        return 0;
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

pub fn start_tray<T: TrayAppActions + 'static>(app: Arc<T>) -> bool {
    *tray_app_holder().lock().expect("tray holder") = Some(app);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || unsafe {
        if let Some(p) = get_proc("user32.dll", "SetProcessDpiAwarenessContext") {
            let f: extern "system" fn(isize) -> isize = std::mem::transmute(p);
            f(-4); // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
        }
        if let Some(p) = get_proc("user32.dll", "SetThreadDpiAwarenessContext") {
            let f: extern "system" fn(isize) -> isize = std::mem::transmute(p);
            f(-4);
        }

        let hinst = GetModuleHandleW(null());
        let cls_w = to_wide_null("GBFDockTrayRs");
        let tb_w = to_wide_null("TaskbarCreated");
        let tb_msg = RegisterWindowMessageW(tb_w.as_ptr());
        tray_state().lock().expect("tray lock").taskbar_created_msg = tb_msg;

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(tray_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: cls_w.as_ptr(),
            hIconSm: null_mut(),
        };
        if RegisterClassExW(&wc) == 0 {
            let _ = tx.send(false);
            return;
        }
        let hwnd = CreateWindowExW(
            0,
            cls_w.as_ptr(),
            cls_w.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            let _ = tx.send(false);
            return;
        }

        init_flyout_window(hinst);

        let cx = GetSystemMetrics(SM_CXSMICON);
        let cy = GetSystemMetrics(SM_CYSMICON);
        let icon = LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, cx, cy, 0);

        {
            let mut g = tray_state().lock().expect("tray lock");
            g.nid = std::mem::zeroed();
            g.nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            g.nid.hWnd = hwnd;
            g.nid.uID = 1;
            g.nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            g.nid.uCallbackMessage = WM_TRAY_CALLBACK;
            g.nid.hIcon = icon;
            copy_utf16_slice(
                &mut g.nid.szTip,
                &format!("{} v{} · 单击看状态 / 双击开面板", APP_NAME, APP_VERSION),
            );
            let ok = Shell_NotifyIconW(NIM_ADD, &g.nid) != 0;
            g.active = ok;
            let _ = tx.send(ok);
            if !ok {
                return;
            }
        }

        let mut m: windows_sys::Win32::UI::WindowsAndMessaging::MSG = std::mem::zeroed();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    });

    rx.recv().unwrap_or(false)
}

pub fn tray_notify(title: &str, text: &str) {
    let mut g = tray_state().lock().expect("tray lock");
    if !g.active || g.notified {
        return;
    }
    g.notified = true;
    let mut n = g.nid;
    n.uFlags = NIF_INFO;
    n.dwInfoFlags = NIIF_INFO;
    copy_utf16_slice(&mut n.szInfoTitle, title);
    copy_utf16_slice(&mut n.szInfo, text);
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &n);
    }
}

pub fn remove_tray() {
    unsafe {
        hide_flyout();
    }
    let mut g = tray_state().lock().expect("tray lock");
    if g.active {
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &g.nid);
        }
        g.active = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flyout_layout_and_format_bytes() {
        assert_eq!(format_bytes_ui(0), "0 KB");
        assert_eq!(format_bytes_ui(12_300), "12 KB");
        assert_eq!(format_bytes_ui(15_700_000), "15.7 MB");
        assert_eq!(format_bytes_ui(2_340_000_000), "2.34 GB");

        let work = RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1032,
        };
        let (x, y, w, h) = compute_flyout_rect(POINT { x: 1850, y: 1030 }, work, 1.0);
        assert_eq!((w, h), (280, 150));
        assert!(x + w <= work.right - 10);
        assert_eq!(y, 1032 - 150 - 10);

        let (x2, y2, w2, h2) = compute_flyout_rect(POINT { x: 50, y: 2 }, work, 1.5);
        assert_eq!((w2, h2), (420, 225));
        assert!(x2 >= work.left + 15);
        assert_eq!(y2, 15);
    }
}
