//! Lists the commands the page may call: Tauri refuses any other.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let commands = tauri_build::AppManifest::new().commands(&[
        "follow",
        "state",
        "machine",
        "score",
        "sheets",
        "approve",
        "approve_user",
        "take_back",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(commands))?;
    Ok(())
}
