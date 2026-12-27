//! All that the page can do. Each of these also has to be in `build.rs` and in `capabilities`.

use plymesh_client_commands::status::{MemberStatus, NetworkStatus};
use plymesh_client_commands::{Command, Message, VERSION, doctor};
use serde::{Deserialize, Serialize};
use tauri::async_runtime::spawn_blocking;
use tauri::{AppHandle, Manager};
use tauri_plugin_clipboard_manager::ClipboardExt;

use crate::client::Status;
use crate::joining::{self, Step};
use crate::texts::{Language, Texts};
use crate::{State, autostart, client, lock, refresh, system};

type Result<T> = std::result::Result<T, Message>;

fn failed(e: impl std::fmt::Display) -> Message {
    Message::of(&std::io::Error::other(e.to_string()))
}

#[derive(Serialize)]
pub struct View {
    #[serde(flatten)]
    status: Status,
    joining: Step,
    /// The client is there, but maybe it does not run.
    is_installed: bool,
}

#[tauri::command]
pub async fn look(app: AppHandle) -> View {
    let status = refresh(&app).await;
    let joining = lock(&app.state::<State>().joining).step.clone();
    View { status, joining, is_installed: system::client().exists() }
}

#[derive(Serialize)]
pub struct Chosen {
    texts: Texts,
    /// Nothing if it is that of the system.
    language: Option<Language>,
    has_autostart: bool,
    /// What others will see if the user has no better name.
    computer: String,
    version: &'static str,
    log: String,
}

#[tauri::command]
pub async fn settings(state: tauri::State<'_, State>) -> Result<Chosen> {
    let language = lock(&state.settings).language;
    let computer = plymesh_system::hostname();
    Ok(Chosen {
        texts: Texts::clone(&state.texts()),
        language,
        has_autostart: autostart::is_on(),
        // Whoever manages the network makes a name of this in any case.
        computer: computer.split('.').next().unwrap_or_default().to_lowercase(),
        version: VERSION,
        log: system::log(),
    })
}

#[tauri::command]
pub async fn set_language(app: AppHandle, language: Option<Language>) -> Result<()> {
    let state = app.state::<State>();
    let settings = {
        let mut settings = lock(&state.settings);
        settings.language = language;
        settings.clone()
    };
    *lock(&state.texts) = Texts::new(settings.language()).into();
    refresh(&app).await;
    settings.save(&app).map_err(failed)
}

#[tauri::command]
pub async fn set_autostart(app: AppHandle, is_on: bool) -> Result<()> {
    autostart::set(is_on).map_err(failed)?;
    let state = app.state::<State>();
    let settings = {
        let mut settings = lock(&state.settings);
        settings.has_no_autostart = !is_on;
        settings.clone()
    };
    settings.save(&app).map_err(failed)
}

#[tauri::command]
pub async fn join(
    app: AppHandle,
    code: String,
    computer: String,
    credential: String,
    deny_incoming: bool,
) {
    let some = |text: String| Some(text.trim().to_owned()).filter(|t| !t.is_empty());
    // Programs for messages break long lines.
    let code = code.split_whitespace().collect();
    let (computer, credential) = (some(computer), some(credential));
    joining::start(&app, Command::Join { code, computer, name: None, credential, deny_incoming });
}

/// Also when the user has seen how it ended.
#[tauri::command]
pub async fn cancel_join(app: AppHandle) {
    joining::cancel(&app);
}

/// Returns what else the user should know.
pub async fn run(app: &AppHandle, command: Command) -> Result<Vec<Message>> {
    let result = client::ask(command).await;
    refresh(app).await;
    result.map(|reply| reply.notes)
}

#[tauri::command]
pub async fn leave(app: AppHandle, network: String) -> Result<Vec<Message>> {
    run(&app, Command::LeaveNetwork { network: Some(network) }).await
}

#[tauri::command]
pub async fn pause(app: AppHandle, network: String, stop: bool) -> Result<Vec<Message>> {
    run(&app, Command::Pause { network: Some(network), stop }).await
}

#[tauri::command]
pub async fn allow_incoming(
    app: AppHandle,
    network: String,
    is_allowed: bool,
) -> Result<Vec<Message>> {
    run(&app, Command::AllowIncoming { network: Some(network), is_allowed }).await
}

#[tauri::command]
pub async fn use_subnet(
    app: AppHandle,
    network: String,
    subnet: String,
    member: String,
    stop: bool,
) -> Result<Vec<Message>> {
    let through = (!stop).then_some(member);
    run(&app, Command::UseSubnet { subnet, network: Some(network), through, stop }).await
}

#[tauri::command]
pub async fn offer_subnet(
    app: AppHandle,
    network: String,
    subnet: String,
    stop: bool,
) -> Result<Vec<Message>> {
    run(&app, Command::OfferSubnet { subnet, network: Some(network), stop }).await
}

#[tauri::command]
pub async fn examine() -> Result<Vec<doctor::Finding>> {
    let reply = client::ask(Command::Doctor).await?;
    Ok(doctor::check(&reply).await)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    Name,
    Address,
}

/// How other programs can reach a member. The name only if they can use it.
fn reach(n: &NetworkStatus, m: &MemberStatus, what: What) -> Option<String> {
    let zone = n.zone.as_ref().filter(|_| n.names_error.is_none() && what == What::Name);
    zone.map(|zone| format!("{}.{zone}", m.name)).or_else(|| m.addresses.first().cloned())
}

/// Returns what others can paste now.
#[tauri::command]
pub async fn copy(app: AppHandle, network: String, node: String, what: What) -> Result<String> {
    let text = {
        let state = app.state::<State>();
        let status = lock(&state.status);
        let n = status.networks.iter().find(|n| n.id == network);
        n.and_then(|n| reach(n, n.members.iter().find(|m| m.node == node)?, what))
    };
    let text = text.ok_or_else(|| failed("this computer is not in the network any more"))?;
    app.clipboard().write_text(text.clone()).map_err(failed)?;
    Ok(text)
}

/// The page cannot open anything else.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Page {
    /// Where the user has to log in to join.
    Login,
    Help,
}

#[tauri::command]
pub async fn open_page(app: AppHandle, page: Page) -> Result<()> {
    let url = match (page, &lock(&app.state::<State>().joining).step) {
        (Page::Help, _) => {
            "https://github.com/plymesh/plymesh/blob/main/docs/app/client.md".to_owned()
        }
        (Page::Login, Step::Waiting { url: Some(url), .. }) => url.to_string(),
        (Page::Login, _) => return Ok(()),
    };
    tauri_plugin_opener::open_url(url, None::<&str>).map_err(failed)
}

/// Returns false if the user did not want to.
#[tauri::command]
pub async fn start_service(app: AppHandle) -> Result<bool> {
    let texts = app.state::<State>().texts();
    let start = move || system::start_service(texts.get("service.prompt"));
    let result = spawn_blocking(start).await.map_err(failed)?;
    refresh(&app).await;
    result.map_err(failed)
}

/// Starts the new version of this program after an update.
#[tauri::command]
pub async fn restart(app: AppHandle) {
    let settings = {
        let state = app.state::<State>();
        let mut settings = lock(&state.settings);
        settings.opens_window = true;
        settings.clone()
    };
    let _ = settings.save(&app);
    app.request_restart();
}

#[tauri::command]
pub async fn quit(app: AppHandle) {
    app.exit(0);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::tests::network;

    #[test]
    fn names_are_only_used_if_they_work() {
        let mut n = network("home", 1);
        n.zone = Some("home.internal".into());
        let get = |n: &NetworkStatus, what| reach(n, &n.members[1], what).unwrap();
        assert_eq!(get(&n, What::Name), "m1.home.internal");
        assert_eq!(get(&n, What::Address), "10.0.0.1");
        n.names_error = Some(failed("no reason"));
        assert_eq!(get(&n, What::Name), "10.0.0.1");
        n.zone = None;
        assert_eq!(get(&n, What::Name), "10.0.0.1");
    }

    /// Without the entry in one of the files, Tauri would let the page do everything.
    #[test]
    fn the_page_can_only_do_what_is_listed() {
        let source = include_str!("commands.rs");
        let parts = source.split("#[tauri::command]\npub async fn ").skip(1);
        let here: BTreeSet<_> = parts.filter_map(|p| p.split_once('(')).map(|(n, _)| n).collect();
        let words = |text: &'static str| text.split('"').filter(|w| !w.contains([' ', '\n', '\\']));
        let listed = include_str!("../build.rs").split("= &[").nth(1).unwrap();
        let listed: BTreeSet<_> = words(listed.split(']').next().unwrap()).collect();
        assert_eq!(here, listed);
        let allowed = include_str!("../capabilities/main.json");
        let allowed = words(allowed.split("permissions").nth(1).unwrap());
        let allowed: BTreeSet<_> =
            allowed.filter_map(|w| w.strip_prefix("allow-")).map(|w| w.replace('-', "_")).collect();
        assert!(allowed.iter().map(String::as_str).eq(here));
    }
}
