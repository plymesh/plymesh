use std::path::{Path, PathBuf};
use std::{env, fs, io};

/// All that the page can do, see `src/commands.rs`.
const COMMANDS: &[&str] = &[
    "allow_incoming",
    "cancel_join",
    "copy",
    "examine",
    "join",
    "leave",
    "look",
    "offer_subnet",
    "open_page",
    "pause",
    "quit",
    "restart",
    "set_autostart",
    "set_language",
    "settings",
    "start_service",
    "use_subnet",
];

/// Puts the page and what it has in common with others into one directory.
fn collect() -> io::Result<PathBuf> {
    let pages = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("ui");
    match fs::remove_dir_all(&pages) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    copy(Path::new("ui"), &pages)?;
    let shared = pages.join("shared");
    fs::create_dir(&shared)?;
    plymesh_page::FILES.iter().try_for_each(|(name, text)| fs::write(shared.join(name), text))?;
    Ok(pages)
}

fn copy(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let to = to.join(entry.file_name());
        match entry.file_type()?.is_dir() {
            true => copy(&entry.path(), &to)?,
            false => fs::write(to, fs::read(entry.path())?)?,
        }
    }
    Ok(())
}

fn main() {
    println!("cargo::rerun-if-changed=ui");
    // Tauri adds this to `tauri.conf.json` when it compiles the page into the program.
    let pages = serde_json::to_string(&collect().unwrap()).unwrap();
    println!(r#"cargo::rustc-env=TAURI_CONFIG={{"build":{{"frontendDist":{pages}}}}}"#);
    let commands = tauri_build::AppManifest::new().commands(COMMANDS);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(commands)).unwrap();
}
