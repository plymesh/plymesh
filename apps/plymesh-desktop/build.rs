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

fn main() {
    println!("cargo::rerun-if-changed=ui");
    let commands = tauri_build::AppManifest::new().commands(COMMANDS);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(commands)).unwrap();
}
