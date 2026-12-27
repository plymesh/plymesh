//! The icon next to the clock, with its menu.

use plymesh_client_commands::status::{MemberStatus, NetworkStatus, Way, WayKind};
use tauri::image::Image;
use tauri::menu::{IsMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Wry};

use crate::client::Status;
use crate::texts::Texts;

const ID: &str = "main";
/// In a network with more, only those that are online are in the menu.
const MAX_MEMBERS: usize = 15;
/// Characters of a name.
const MAX_NAME: usize = 40;

/// How the icon looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    Normal,
    /// There is nothing to be connected with.
    Resting,
    Problem,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// Does nothing.
    Text(String),
    Action {
        text: String,
        action: Action,
    },
    Menu(String, Vec<Self>),
    Line,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Open,
    Quit,
    Copy(String),
    /// With the ID of a network.
    Pause(String),
    Resume(String),
}

impl Action {
    fn write(&self) -> String {
        match self {
            Self::Open => "open".into(),
            Self::Quit => "quit".into(),
            Self::Copy(text) => format!("copy {text}"),
            Self::Pause(network) => format!("pause {network}"),
            Self::Resume(network) => format!("resume {network}"),
        }
    }

    pub fn read(text: &str) -> Option<Self> {
        let (kind, rest) = text.split_once(' ').unwrap_or((text, ""));
        Some(match kind {
            "open" => Self::Open,
            "quit" => Self::Quit,
            "copy" => Self::Copy(rest.into()),
            "pause" => Self::Pause(rest.into()),
            "resume" => Self::Resume(rest.into()),
            _ => return None,
        })
    }
}

/// Everything about the icon, to find out whether it has changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    pub look: Look,
    pub entries: Vec<Entry>,
}

/// Something that comes from others.
fn short(text: &str) -> String {
    let is_long = text.chars().count() > MAX_NAME;
    let start: String = text.chars().filter(|c| !c.is_control()).take(MAX_NAME).collect();
    if is_long { start + "…" } else { start }
}

/// Without the time, because the menu would change all the time.
fn describe(way: Option<&Way>, m: &MemberStatus, texts: &Texts) -> String {
    let key = match way.map(|w| w.kind) {
        Some(WayKind::Relay) => "way.relay",
        Some(_) => "way.direct",
        None if m.is_on_demand => "way.on_demand",
        None => "way.offline",
    };
    texts.get(key).into()
}

/// It is not paused, but nobody can be reached.
fn is_alone(n: &NetworkStatus) -> bool {
    n.control.is_none() && n.members.iter().all(|m| m.route.is_none())
}

fn state(n: &NetworkStatus, texts: &Texts) -> String {
    let key = match n {
        _ if n.is_removed => "state.removed",
        _ if n.is_paused => "state.paused",
        _ if n.interface_error.is_some() => "state.problem",
        _ if is_alone(n) => "state.alone",
        _ => "state.works",
    };
    texts.get(key).into()
}

fn members(n: &NetworkStatus, texts: &Texts) -> Vec<Entry> {
    let is_large = n.members.len() > MAX_MEMBERS;
    let is_shown = |m: &&MemberStatus| !m.is_own && (!is_large || m.route.is_some());
    let shown: Vec<_> = n.members.iter().filter(is_shown).collect();
    let show = |m: &&MemberStatus| {
        let address = m.addresses.first().map_or("", String::as_str);
        let way = describe(m.route.as_ref(), m, texts);
        let text = format!("{}   {}   {way}", short(&m.name), short(address));
        Entry::Action { text, action: Action::Copy(address.into()) }
    };
    let mut all: Vec<_> = shown.iter().take(MAX_MEMBERS).map(show).collect();
    if is_large {
        all.push(Entry::Action { text: texts.get("tray.more").into(), action: Action::Open });
    }
    all
}

fn network(n: &NetworkStatus, texts: &Texts) -> Vec<Entry> {
    let mut all = Vec::new();
    if n.is_removed {
        return all;
    }
    if n.is_paused {
        let (text, action) = (texts.get("resume").into(), Action::Resume(n.id.clone()));
        all.push(Entry::Action { text, action });
        return all;
    }
    all.extend(members(n, texts));
    let (text, action) = (texts.get("pause").into(), Action::Pause(n.id.clone()));
    all.extend([Entry::Line, Entry::Action { text, action }]);
    all
}

impl Model {
    pub fn new(status: &Status, texts: &Texts) -> Self {
        let is_bad = |n: &NetworkStatus| n.is_removed || n.interface_error.is_some();
        let look = match status {
            _ if status.problem.is_some() || status.networks.iter().any(is_bad) => Look::Problem,
            _ if status.networks.iter().all(|n| n.is_paused || is_alone(n)) => Look::Resting,
            _ => Look::Normal,
        };
        let mut entries = Vec::new();
        let title = |n: &NetworkStatus| format!("{} — {}", short(&n.name), state(n, texts));
        match (&status.problem, &status.networks[..]) {
            (Some(problem), _) => entries.push(Entry::Text(texts.message(problem))),
            (None, []) => entries.push(Entry::Text(texts.get("tray.no_network").into())),
            (None, [n]) => {
                entries.push(Entry::Text(title(n)));
                entries.extend(network(n, texts));
            }
            (None, all) => {
                let menu = |n: &NetworkStatus| match network(n, texts) {
                    inner if inner.is_empty() => Entry::Text(title(n)),
                    inner => Entry::Menu(title(n), inner),
                };
                entries.extend(all.iter().map(menu));
            }
        }
        entries.push(Entry::Line);
        for (key, action) in [("tray.open", Action::Open), ("quit", Action::Quit)] {
            entries.push(Entry::Action { text: texts.get(key).into(), action });
        }
        Self { look, entries }
    }

    fn icon(&self) -> tauri::Result<Image<'static>> {
        // The menu bar of macOS has its own colours.
        #[cfg(target_os = "macos")]
        let bytes: &[u8] = match self.look {
            Look::Normal => include_bytes!("../icons/menu-normal.png"),
            Look::Resting => include_bytes!("../icons/menu-resting.png"),
            Look::Problem => include_bytes!("../icons/menu-problem.png"),
        };
        #[cfg(not(target_os = "macos"))]
        let bytes: &[u8] = match self.look {
            Look::Normal => include_bytes!("../icons/tray-normal.png"),
            Look::Resting => include_bytes!("../icons/tray-resting.png"),
            Look::Problem => include_bytes!("../icons/tray-problem.png"),
        };
        Image::from_bytes(bytes)
    }
}

type Item = Box<dyn IsMenuItem<Wry>>;

fn build(app: &AppHandle, entries: &[Entry]) -> tauri::Result<Vec<Item>> {
    // This character marks a key for the entry.
    let plain = |text: &str| text.replace('&', "&&");
    let one = |entry: &Entry| -> tauri::Result<Item> {
        Ok(match entry {
            Entry::Text(text) => Box::new(MenuItem::new(app, plain(text), false, None::<&str>)?),
            Entry::Action { text, action } => {
                Box::new(MenuItem::with_id(app, action.write(), plain(text), true, None::<&str>)?)
            }
            Entry::Menu(text, inner) => {
                let inner = build(app, inner)?;
                let inner: Vec<_> = inner.iter().map(|i| &**i).collect();
                Box::new(Submenu::with_items(app, plain(text), true, &inner)?)
            }
            Entry::Line => Box::new(PredefinedMenuItem::separator(app)?),
        })
    };
    entries.iter().map(one).collect()
}

fn menu(app: &AppHandle, entries: &[Entry]) -> tauri::Result<Menu<Wry>> {
    let items = build(app, entries)?;
    let items: Vec<_> = items.iter().map(|i| &**i).collect();
    Menu::with_items(app, &items)
}

/// Shows the icon, or changes it.
pub fn show(app: &AppHandle, model: &Model) -> tauri::Result<()> {
    let menu = menu(app, &model.entries)?;
    if let Some(tray) = app.tray_by_id(ID) {
        tray.set_menu(Some(menu))?;
        tray.set_icon_templated(Some(model.icon()?))?;
        return Ok(());
    }
    TrayIconBuilder::with_id(ID)
        .icon_templated(model.icon()?)
        .tooltip("Plymesh")
        .menu(&menu)
        // Windows has the menu at the other button.
        .show_menu_on_left_click(!cfg!(windows))
        .on_menu_event(|app, event| {
            if let Some(action) = Action::read(event.id.as_ref()) {
                crate::act(app, action);
            }
        })
        .on_tray_icon_event(|tray, event| {
            let up = MouseButtonState::Up;
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state, .. } = event
                && button_state == up
                && cfg!(windows)
            {
                crate::act(tray.app_handle(), Action::Open);
            }
        })
        .build(app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use plymesh_client_commands::{Code, Message};

    use super::*;
    use crate::tests::network;
    use crate::texts::Language;

    fn model(networks: Vec<NetworkStatus>) -> Model {
        let status = Status { networks, ..Status::default() };
        Model::new(&status, &Texts::new(Language::English))
    }

    fn copies(entries: &[Entry]) -> usize {
        let is_copy = |e: &&Entry| matches!(e, Entry::Action { action: Action::Copy(_), .. });
        entries.iter().filter(is_copy).count()
    }

    #[test]
    fn the_menu_has_the_other_members() {
        let one = model(vec![network("home", 3)]);
        assert_eq!((one.look, copies(&one.entries)), (Look::Normal, 3));
        let mut large = network("home", 40);
        for m in large.members.iter_mut().skip(6) {
            m.route = None;
        }
        // The first one is this computer.
        assert_eq!(copies(&model(vec![large]).entries), 5);
        assert_eq!(copies(&model(vec![network("home", 40)]).entries), MAX_MEMBERS);

        let two = model(vec![network("home", 1), network("work", 2)]);
        let inner = |e: &Entry| if let Entry::Menu(_, inner) = e { copies(inner) } else { 0 };
        assert_eq!(two.entries.iter().map(inner).sum::<usize>(), 3);
    }

    #[test]
    fn the_icon_tells_the_state() {
        let mut n = network("home", 1);
        n.is_paused = true;
        let paused = model(vec![n]);
        assert_eq!((paused.look, copies(&paused.entries)), (Look::Resting, 0));
        assert_eq!(model(Vec::new()).look, Look::Resting);
        let mut n = network("home", 1);
        n.members.iter_mut().for_each(|m| m.route = None);
        assert_eq!(model(vec![n]).look, Look::Resting);
        let mut n = network("home", 1);
        n.is_removed = true;
        assert_eq!(model(vec![n, network("work", 1)]).look, Look::Problem);
        let problem = Some(Message::new(Code::NotRunning, &[], "it does not run"));
        let status = Status { problem, ..Status::default() };
        let model = Model::new(&status, &Texts::new(Language::English));
        assert_eq!(model.look, Look::Problem);
        assert!(model.entries.contains(&Entry::Text("it does not run".into())));
    }

    #[test]
    fn names_of_others_stay_short() {
        let mut n = network("home", 1);
        n.members[1].name = "x\n".repeat(500);
        let entries = model(vec![n]).entries;
        let is_short = |e: &Entry| match e {
            Entry::Action { text, .. } => text.len() < 100 && !text.contains('\n'),
            _ => true,
        };
        assert!(entries.iter().all(is_short));
    }

    #[test]
    fn actions_can_be_read_again() {
        for action in [
            Action::Open,
            Action::Quit,
            Action::Copy("10.0.0.1".into()),
            Action::Pause("x".into()),
            Action::Resume("x".into()),
        ] {
            assert_eq!(Action::read(&action.write()), Some(action));
        }
        assert_eq!(Action::read("format"), None);
    }
}
