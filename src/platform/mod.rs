#[cfg(windows)]
mod tray_windows;
#[cfg(windows)]
mod webview_windows;
#[cfg(windows)]
mod windows_sys_api;

#[cfg(not(windows))]
mod other;

#[cfg(windows)]
pub use tray_windows::{remove_tray, start_tray, tray_notify};
#[cfg(windows)]
pub use webview_windows::{
    close_native_panel, focus_native_panel, init_process_dpi_awareness, launch_native_panel,
};
#[cfg(windows)]
pub use windows_sys_api::*;

#[cfg(not(windows))]
pub use other::*;
