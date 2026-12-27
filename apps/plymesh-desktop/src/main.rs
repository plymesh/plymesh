#![cfg_attr(windows, windows_subsystem = "windows")]
//! The client in a window and in the tray. It only talks to the one that runs, as the commands
//! do, so the networks go on when this ends.

mod autostart;
mod client;
mod commands;
mod joining;
mod news;
mod settings;
mod system;
mod texts;
mod tray;
mod window;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use plymesh_client_commands::Command;
use tauri::async_runtime::spawn;
use tauri::{AppHandle, Manager, RunEvent};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_notification::NotificationExt;

use self::client::Status;
use self::joining::Joining;
use self::settings::Settings;
use self::texts::Texts;
use self::tray::{Action, Model};

/// How often to look without a window, only for the icon and for news.
const PAUSE: Duration = Duration::from_secs(15);

/// What the parts of this program share.
pub struct State {
    settings: Mutex<Settings>,
    texts: Mutex<Arc<Texts>>,
    /// The last time that the client has answered.
    status: Mutex<Status>,
    /// What the tray shows.
    model: Mutex<Option<Model>>,
    joining: Mutex<Joining>,
}

impl State {
    fn texts(&self) -> Arc<Texts> {
        lock(&self.texts).clone()
    }
}

/// A panic elsewhere does not make the data useless.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn notify(app: &AppHandle, text: &str) {
    let _ = app.notification().builder().title("Plymesh").body(text).show();
}

fn show(app: &AppHandle, status: &Status) {
    let state = app.state::<State>();
    let model = Model::new(status, &state.texts());
    let mut shown = lock(&state.model);
    if shown.as_ref() != Some(&model) {
        // There may be no tray at all.
        if let Err(e) = tray::show(app, &model) {
            eprintln!("note: there is no icon: {e}");
        }
        *shown = Some(model);
    }
}

/// Asks the client, and shows what is new.
async fn refresh(app: &AppHandle) -> Status {
    let status = Status::now().await;
    show(app, &status);
    if status.problem.is_none() {
        let state = app.state::<State>();
        let texts = state.texts();
        let mut last = lock(&state.status);
        let news = news::between(&last, &status, &texts);
        *last = status.clone();
        drop(last);
        news.iter().for_each(|text| notify(app, text));
    }
    status
}

/// Does what the user has chosen in the tray.
fn act(app: &AppHandle, action: Action) {
    let pause = |network, stop| {
        let app = app.clone();
        spawn(async move {
            let command = Command::Pause { network: Some(network), stop };
            if let Err(e) = commands::run(&app, command).await {
                notify(&app, &app.state::<State>().texts().message(&e));
            }
        });
    };
    match action {
        Action::Open => window::open(app),
        Action::Quit => app.exit(0),
        Action::Copy(text) => {
            if let Err(e) = app.clipboard().write_text(text) {
                notify(app, &e.to_string());
            }
        }
        Action::Pause(network) => pause(network, false),
        Action::Resume(network) => pause(network, true),
    }
}

fn start(app: &AppHandle) {
    let mut settings = Settings::load(app);
    let is_hidden = std::env::args().any(|a| a == autostart::HIDDEN) && !settings.opens_window;
    // On Linux, a desktop without a tray would show nothing. Removing this program removes the
    // entry, but not the settings, so they cannot tell whether it is there.
    let wants_autostart = !cfg!(target_os = "linux") && !settings.has_no_autostart;
    if wants_autostart && autostart::is_installed() && !autostart::is_there() {
        let _ = autostart::add();
    }
    if settings.opens_window {
        settings.opens_window = false;
        let _ = settings.save(app);
    }
    app.manage(State {
        texts: Mutex::new(Texts::new(settings.language()).into()),
        settings: Mutex::new(settings),
        status: Mutex::default(),
        model: Mutex::default(),
        joining: Mutex::default(),
    });
    show(app, &Status::default());
    if is_hidden {
        window::show_in_dock(app, false);
    } else {
        window::open(app);
    }
    let app = app.clone();
    spawn(async move {
        let mut is_new = is_hidden;
        loop {
            refresh(&app).await;
            tokio::time::sleep(PAUSE).await;
            // The desktop had enough time to start its tray.
            if std::mem::take(&mut is_new) && !system::has_tray() {
                window::open(&app);
            }
        }
    });
}

fn main() {
    if std::env::args().any(|a| a == "--version") {
        println!("plymesh-desktop {}", plymesh_client_commands::VERSION);
        return;
    }
    // For removing this program.
    if std::env::args().any(|a| a == "--remove-autostart") {
        if let Err(e) = autostart::set(false) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }
    let app = tauri::Builder::default()
        // The first, so that a second instance does nothing else.
        .plugin(tauri_plugin_single_instance::init(|app, _, _| window::open(app)))
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![
            commands::allow_incoming,
            commands::cancel_join,
            commands::copy,
            commands::examine,
            commands::join,
            commands::leave,
            commands::look,
            commands::offer_subnet,
            commands::open_page,
            commands::pause,
            commands::quit,
            commands::restart,
            commands::set_autostart,
            commands::set_language,
            commands::settings,
            commands::start_service,
            commands::use_subnet,
        ])
        .setup(|app| {
            start(app.handle());
            Ok(())
        })
        .build(tauri::generate_context!());
    let app = match app {
        Ok(app) => app,
        Err(e) => {
            system::complain(&e.to_string());
            std::process::exit(1);
        }
    };
    app.run(|app, event| match event {
        // The last window has been closed.
        RunEvent::ExitRequested { code: None, api, .. } if window::can_be_closed(app) => {
            window::show_in_dock(app, false);
            api.prevent_exit();
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => window::open(app),
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use plymesh_client_commands::status::{MemberStatus, NetworkStatus, Way, WayKind};

    /// With this computer and so many others.
    pub fn network(name: &str, others: usize) -> NetworkStatus {
        let member = |i: usize| MemberStatus {
            name: format!("m{i}"),
            node: format!("node{i}"),
            addresses: vec![format!("10.0.{}.{}", i / 256, i % 256)],
            is_own: i == 0,
            route: Some(Way { kind: WayKind::Direct, through: "1.2.3.4:5".into(), ms: 7 }),
            is_on_demand: false,
        };
        NetworkStatus {
            name: name.into(),
            id: format!("id-{name}"),
            range: "10.0.0.0/16".into(),
            control: None,
            control_error: None,
            is_removed: false,
            is_paused: false,
            days_left: 100,
            interface: Some("plymesh0".into()),
            interface_error: None,
            zone: None,
            names_error: None,
            denies_incoming: false,
            open: None,
            members: (0..=others).map(member).collect(),
            routes: Vec::new(),
        }
    }
}
