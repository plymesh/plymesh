//! What the user has chosen for the interface.

use std::path::PathBuf;
use std::{fs, io};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::texts::Language;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Otherwise that of the system.
    pub language: Option<Language>,
    /// It was decided whether this starts with the session, by the user or at the first start.
    pub has_autostart: bool,
    /// This was started again from its window.
    pub opens_window: bool,
}

fn file(app: &AppHandle) -> io::Result<PathBuf> {
    let directory = app.path().app_config_dir().map_err(io::Error::other)?;
    Ok(directory.join("settings.json"))
}

impl Settings {
    /// If something is wrong with the file, everything is as in the beginning.
    pub fn load(app: &AppHandle) -> Self {
        let text = file(app).and_then(fs::read);
        text.ok().and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default()
    }

    pub fn save(&self, app: &AppHandle) -> io::Result<()> {
        let path = file(app)?;
        fs::create_dir_all(path.parent().unwrap_or(&path))?;
        fs::write(path, serde_json::to_vec_pretty(self)?)
    }

    pub fn language(&self) -> Language {
        self.language.unwrap_or_else(Language::of_system)
    }
}
