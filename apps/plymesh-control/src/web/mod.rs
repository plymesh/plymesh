//! The web page, which can do the same as the commands. It is only there once somebody has set a
//! password with a command.

mod login;
mod server;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use plymesh_system::files::{error, read, write};
use plymesh_system::lock;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout};
use tracing::warn;

pub use self::login::MIN_LENGTH;
use self::login::{Attempts, Logins, MAX_LENGTH, Password, Remembered};
pub use self::server::serve;
use crate::config::WebSettings;
use crate::control::now;
use crate::events::{Action, By, Deed, Events, Source};
use crate::message::{Code, wrong};

const FILE: &str = "web.json";
/// For starting or ending to listen.
const PATIENCE: Duration = Duration::from_secs(3);
/// So often, wrong passwords are in the list of events, in seconds. Otherwise, somebody could fill
/// it with them.
const REPORT_EVERY: u64 = 600;

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    password: Option<Password>,
    #[serde(default)]
    logins: Remembered,
}

struct State {
    password: Option<Password>,
    logins: Logins,
    attempts: Attempts,
    failures: Failures,
}

/// Wrong passwords that are not in the list of events yet.
#[derive(Default)]
struct Failures {
    count: u32,
    /// Where the last one came from.
    from: Option<IpAddr>,
    reported: Option<u64>,
}

/// Where the page is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebStatus {
    pub has_password: bool,
    pub places: Vec<PlaceStatus>,
    /// Browsers that somebody has logged in with.
    pub logins: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaceStatus {
    pub address: SocketAddr,
    pub is_listening: bool,
    /// Why it does not listen, although it should.
    pub error: Option<String>,
}

pub struct Web {
    path: PathBuf,
    settings: WebSettings,
    events: Arc<Events>,
    start: Instant,
    state: Mutex<State>,
    /// Checking a password needs a processor for a moment, and there may be only one.
    computing: Arc<Semaphore>,
    is_wanted: watch::Sender<bool>,
    places: watch::Sender<Vec<PlaceStatus>>,
}

impl Web {
    pub fn new(directory: &Path, settings: WebSettings, events: Arc<Events>) -> Self {
        let path = directory.join(FILE);
        let load = || match read(&path)? {
            Some(text) => serde_json::from_str(&text).map_err(|e| error(&path, &e.into())),
            None => Ok(Saved::default()),
        };
        // The networks are more important. Without a password, nobody gets in.
        let saved = load().unwrap_or_else(|error: io::Error| {
            warn!(%error, "the web page has no password any more");
            Saved::default()
        });
        let state = State {
            logins: Logins::load(&saved.logins),
            password: saved.password,
            attempts: Attempts::default(),
            failures: Failures::default(),
        };
        let place = |address: &SocketAddr| PlaceStatus {
            address: *address,
            is_listening: false,
            error: None,
        };
        Self {
            is_wanted: watch::Sender::new(state.password.is_some()),
            places: watch::Sender::new(settings.listen.iter().map(place).collect()),
            path,
            settings,
            events,
            start: Instant::now(),
            state: Mutex::new(state),
            computing: Arc::new(Semaphore::new(1)),
        }
    }

    fn save(&self, state: &State) -> io::Result<()> {
        let saved = Saved { password: state.password.clone(), logins: state.logins.remembered() };
        write(&self.path, &serde_json::to_vec_pretty(&saved)?)
    }

    pub fn status(&self) -> WebStatus {
        let state = lock(&self.state);
        WebStatus {
            has_password: state.password.is_some(),
            places: self.places.borrow().clone(),
            logins: state.logins.count(now()),
        }
    }

    /// Computes something slow, one after the other. That goes on even if nobody waits for it.
    async fn compute<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<T> {
        let permit = self.computing.clone().acquire_owned().await.map_err(io::Error::other)?;
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        });
        task.await.map_err(io::Error::other)
    }

    /// From now on, there is a page. All logins end.
    pub async fn set_password(&self, password: String) -> io::Result<()> {
        if password.chars().count() < MIN_LENGTH {
            let text = format!("a password needs at least {MIN_LENGTH} characters");
            return Err(wrong(Code::ShortPassword, &[("min", &MIN_LENGTH.to_string())], text));
        }
        if password.len() > MAX_LENGTH {
            return Err(wrong(Code::LongPassword, &[], "this password is too long"));
        }
        let password = self.compute(move || Password::new(&password)).await??;
        {
            let mut state = lock(&self.state);
            let new = Saved { password: Some(password.clone()), logins: Remembered::new() };
            write(&self.path, &serde_json::to_vec_pretty(&new)?)?;
            (state.password, state.logins) = (Some(password), Logins::default());
            self.is_wanted.send_replace(true);
        }
        self.settle().await;
        Ok(())
    }

    /// From now on, there is no page.
    pub async fn turn_off(&self) -> io::Result<()> {
        {
            let mut state = lock(&self.state);
            (state.password, state.logins) = (None, Logins::default());
            self.is_wanted.send_replace(false);
            self.save(&state)?;
        }
        self.settle().await;
        Ok(())
    }

    pub fn end_logins(&self) -> io::Result<()> {
        let mut state = lock(&self.state);
        state.logins = Logins::default();
        self.save(&state)
    }

    /// Waits until it is clear where the page is.
    async fn settle(&self) {
        let mut places = self.places.subscribe();
        let is_wanted = *self.is_wanted.borrow();
        let is_settled = |p: &PlaceStatus| (p.is_listening || p.error.is_some()) == is_wanted;
        let _ = timeout(PATIENCE, places.wait_for(|all| all.iter().all(is_settled))).await;
    }

    /// Whether this is the password.
    async fn check(&self, from: IpAddr, password: String) -> io::Result<()> {
        let known = {
            let mut state = lock(&self.state);
            let none = || wrong(Code::NoPassword, &[], "there is no password");
            let known = state.password.clone().ok_or_else(none)?;
            let start = state.attempts.start(from, self.start.elapsed().as_secs());
            start.map_err(|seconds| {
                let text = format!("too many attempts, try again in {seconds} seconds");
                wrong(Code::TooManyAttempts, &[("seconds", &seconds.to_string())], text)
            })?;
            known
        };
        let is_right = password.len() <= MAX_LENGTH && {
            let known = known.clone();
            self.compute(move || known.is(&password)).await?
        };
        let mut state = lock(&self.state);
        // It may have changed since then.
        if is_right && state.password.as_ref() == Some(&known) {
            state.attempts.right(from);
            return Ok(());
        }
        (state.failures.count, state.failures.from) = (state.failures.count + 1, Some(from));
        self.report(&mut state.failures, false);
        Err(wrong(Code::WrongPassword, &[], "this password is wrong"))
    }

    /// Returns what the browser has to show from now on.
    async fn log_in(
        &self,
        from: IpAddr,
        password: String,
        is_remembered: bool,
    ) -> io::Result<String> {
        self.check(from, password).await?;
        let mut state = lock(&self.state);
        // It was turned off just now.
        if state.password.is_none() {
            return Err(wrong(Code::NoPassword, &[], "there is no password"));
        }
        let token = state.logins.add(is_remembered, now())?;
        if is_remembered {
            self.save(&state)?;
        }
        self.report(&mut state.failures, true);
        self.events.add(now(), By::new(Source::Web, from), None, Deed::new(Action::LoggedIn));
        Ok(token)
    }

    fn log_out(&self, from: IpAddr, token: &str) -> io::Result<()> {
        let mut state = lock(&self.state);
        if state.logins.remove(token) {
            self.save(&state)?;
        }
        self.events.add(now(), By::new(Source::Web, from), None, Deed::new(Action::LoggedOut));
        Ok(())
    }

    fn is_logged_in(&self, token: &str) -> bool {
        lock(&self.state).logins.check(token, now())
    }

    /// Tells the user about wrong passwords, to be called from time to time.
    pub fn report_failures(&self) {
        self.report(&mut lock(&self.state).failures, false);
    }

    fn report(&self, failures: &mut Failures, is_urgent: bool) {
        let now = self.start.elapsed().as_secs();
        let is_time = failures.reported.is_none_or(|t| now >= t + REPORT_EVERY);
        if let Some(from) = failures.from
            && failures.count > 0
            && (is_time || is_urgent)
        {
            let deed = Deed::new(Action::LoginFailed).detail(Some(failures.count));
            self.events.add(crate::control::now(), By::new(Source::Web, from), None, deed);
            *failures = Failures { reported: Some(now), ..Failures::default() };
        }
    }
}
