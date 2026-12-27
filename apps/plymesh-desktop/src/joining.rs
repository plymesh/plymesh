//! Joining a network. This may wait for other people, and goes on without the window.

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use plymesh_client_commands::{Command, Message, Progress};
use serde::Serialize;
use tauri::async_runtime::{JoinHandle, spawn};
use tauri::{AppHandle, Manager, Url};

use crate::{State, client, lock, notify, refresh, window};

/// How far it is. The page shows this.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum Step {
    #[default]
    None,
    Asking,
    Waiting {
        about: Message,
        /// Where the user can do something, if that is a page that can be opened.
        host: Option<String>,
        /// There is one, but it cannot.
        is_unsafe: bool,
        #[serde(skip)]
        url: Option<Url>,
    },
    Failed {
        problem: Message,
    },
    /// With the name of this computer there.
    Done {
        name: String,
    },
}

#[derive(Default)]
pub struct Joining {
    pub step: Step,
    task: Option<JoinHandle<()>>,
    /// What an earlier one still says does not matter.
    number: u64,
}

impl Joining {
    pub fn is_running(&self) -> bool {
        matches!(self.step, Step::Asking | Step::Waiting { .. })
    }
}

/// Only what is safe to open, and what does not look like something else.
fn page(url: &str) -> Option<(Url, String)> {
    let url = Url::parse(url).ok()?;
    let is_plain = url.username().is_empty() && url.password().is_none();
    let host = url.host_str()?;
    // Letters of other alphabets are written as `xn--`.
    let shown = url.port().map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
    (url.scheme() == "https" && is_plain).then_some((url, shown))
}

impl From<&Progress> for Step {
    fn from(p: &Progress) -> Self {
        let (url, host) = p.url.as_deref().and_then(page).unzip();
        let is_unsafe = p.url.is_some() && url.is_none();
        Self::Waiting { about: p.about.clone(), host, is_unsafe, url }
    }
}

fn set(app: &AppHandle, number: u64, step: Step) -> bool {
    let state = app.state::<State>();
    let mut joining = lock(&state.joining);
    let is_current = joining.number == number;
    if is_current {
        joining.step = step;
    }
    is_current
}

pub fn start(app: &AppHandle, command: Command) {
    cancel(app);
    let state = app.state::<State>();
    let mut joining = lock(&state.joining);
    let number = joining.number;
    joining.step = Step::Asking;
    let app = app.clone();
    joining.task = Some(spawn(async move {
        let is_first = AtomicBool::new(true);
        let show = |p: &Progress| {
            let is_current = set(&app, number, p.into());
            // macOS asks for the permission with the first notification, and drops that. The user
            // should decide before it matters.
            if cfg!(target_os = "macos") && is_current && is_first.swap(false, Relaxed) {
                notify(&app, app.state::<State>().texts().get("join.waiting.about"));
            }
        };
        let result = client::join(command, show).await;
        let texts = app.state::<State>().texts();
        let (news, step) = match result {
            Ok(name) => (texts.fill("news.joined", &[("name", &name)]), Step::Done { name }),
            Err(problem) => {
                let reason = texts.message(&problem);
                (texts.fill("news.not_joined", &[("reason", &reason)]), Step::Failed { problem })
            }
        };
        let is_done = matches!(step, Step::Done { .. });
        if !set(&app, number, step) {
            return;
        }
        refresh(&app).await;
        if !window::is_open(&app) {
            if is_done {
                // The notification says it already.
                set(&app, number, Step::None);
            }
            notify(&app, &news);
            window::end_without_tray(&app);
        }
    }));
}

/// Without the connection, the client gives up, too.
pub fn cancel(app: &AppHandle) {
    let state = app.state::<State>();
    let mut joining = lock(&state.joining);
    joining.number += 1;
    joining.step = Step::None;
    if let Some(task) = joining.task.take() {
        task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_safe_pages_can_be_opened() {
        let host = |url: &str| page(url).map(|(_, host)| host);
        assert_eq!(host("https://login.example.com/a?b=c").as_deref(), Some("login.example.com"));
        assert_eq!(host("https://example.com:8443/").as_deref(), Some("example.com:8443"));
        assert_eq!(host("https://ex\u{430}mple.com/").as_deref(), Some("xn--exmple-4nf.com"));
        for bad in [
            "http://example.com/",
            "https://google.com@example.com/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ms-settings:",
            "example.com",
            "",
        ] {
            assert_eq!(host(bad), None, "{bad}");
        }
    }
}
