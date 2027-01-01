//! Lists the commands the page may call: Tauri refuses any other.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let commands = tauri_build::AppManifest::new().commands(&[
        "follow",
        "state",
        "machine",
        "score",
        "sheets",
        "story",
        "report",
        "open_reports",
        "approve",
        "approve_user",
        "allow_tool",
        "take_back",
        "cut_network",
        "give_network_back",
        "stop",
        "resume",
        "end",
        "let_in",
        "decoys",
        "put_decoys",
        "remove_decoys",
        "projects",
        "clean",
        "set_aside",
        "aside",
        "put_back",
        "packages",
        "update_packages",
        "packages_daily",
        "choose_packages_daily",
        "choose_stopping",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(commands))?;
    Ok(())
}
