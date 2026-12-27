//! The window. It only exists while it is open, because a hidden one needs a lot of memory.

use tauri::{AppHandle, Manager, WebviewWindowBuilder};

use crate::{State, lock, system};

const LABEL: &str = "main";

pub fn is_open(app: &AppHandle) -> bool {
    app.get_webview_window(LABEL).is_some()
}

/// Opens it, or brings it to the front. Can be called from any thread.
pub fn open(app: &AppHandle) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Err(e) = open_now(&handle) {
            system::complain(&e.to_string());
            handle.exit(1);
        }
    });
}

fn open_now(app: &AppHandle) -> tauri::Result<()> {
    if let Some(w) = app.get_webview_window(LABEL) {
        w.unminimize()?;
        w.show()?;
        return w.set_focus();
    }
    #[cfg(windows)]
    if tauri::webview_version().is_err() {
        system::explain_webview(&app.state::<State>().texts());
        return Ok(());
    }
    show_in_dock(app, true);
    let config = app.config().app.windows[0].clone();
    let is_own =
        |url: &tauri::Url| url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost");
    let builder = WebviewWindowBuilder::from_config(app, &config)?.on_navigation(is_own);
    #[cfg(target_os = "linux")]
    let builder = builder.theme(system::is_dark().then_some(tauri::Theme::Dark));
    let w = builder.build()?;
    w.set_focus()
}

/// On macOS, a program without a window should only be in the menu bar.
pub fn show_in_dock(app: &AppHandle, is_there: bool) {
    #[cfg(target_os = "macos")]
    {
        use tauri::ActivationPolicy::{Accessory, Regular};
        let _ = app.set_activation_policy(if is_there { Regular } else { Accessory });
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (app, is_there);
}

/// Whether to continue when the last window has been closed.
pub fn can_be_closed(app: &AppHandle) -> bool {
    system::has_tray() || lock(&app.state::<State>().joining).is_running()
}

/// Nobody would find this program again.
pub fn end_without_tray(app: &AppHandle) {
    if !is_open(app) && !system::has_tray() {
        app.exit(0);
    }
}
