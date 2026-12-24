//! The desktop application of Tracewarden (TW-UI-006, ADR 0026).
//!
//! It shows what the command line shows, from the same place: `tw-core`, through its local socket, and the machine
//! itself as this user sees it. It opens no port and changes nothing.

#![forbid(unsafe_code)]
// Without a terminal behind the window.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod commands;
mod view;

use tauri::{WebviewUrl, WebviewWindowBuilder};

fn main() -> tauri::Result<()> {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            commands::state,
            commands::machine,
            commands::score,
            commands::sheets
        ])
        .setup(|app| {
            WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title("Tracewarden")
                .inner_size(1280.0, 860.0)
                .min_inner_size(420.0, 480.0)
                // Its own pages only: nothing it shows can lead it elsewhere.
                .on_navigation(|url| {
                    // How the engine of each system names them.
                    let ours = if cfg!(windows) {
                        url.host_str() == Some("tauri.localhost")
                    } else {
                        url.scheme() == "tauri"
                    };
                    ours || (cfg!(dev) && url.host_str() == Some("localhost"))
                })
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
}
