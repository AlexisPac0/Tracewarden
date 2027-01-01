//! The desktop application of Tracewarden (TW-UI-006, ADR 0026).
//!
//! It shows what the command line shows, from the same place: `tw-core`, through its local socket, and the machine
//! itself as this user sees it. It opens no port. It changes the list of what is normal, once an administrator gave their password to the desktop
//! (ADR 0049), cuts the network and gives it back (ADR 0051), and lets a program that was stopped go on or ends it.

#![forbid(unsafe_code)]
// Without a terminal behind the window.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod admin;
mod commands;
mod view;
mod window;

use std::sync::Arc;
use std::thread;

use tauri::{WebviewUrl, WebviewWindowBuilder};
use tw_cli::screen::Screen;

use window::Asked;

fn main() -> tauri::Result<()> {
    let screen = Screen::of_arguments(std::env::args().skip(1));
    let socket = tw_os::places::window_socket();
    let listener = match socket.map(|socket| window::settle(&socket, screen)) {
        Some(Ok(None)) => return Ok(()),
        Some(Ok(listener)) => listener,
        // Each start has its window: not worth a message.
        Some(Err(_)) | None => None,
    };
    let asked = Arc::new(Asked::default());
    if screen != Screen::Home {
        asked.show(screen);
    }
    if let Some(listener) = listener {
        let asked = Arc::clone(&asked);
        thread::spawn(move || window::listen(&listener, |screen| asked.show_in_front(screen)));
    }
    tauri::Builder::default()
        .manage(Arc::clone(&asked))
        .invoke_handler(tauri::generate_handler![
            commands::follow,
            commands::state,
            commands::machine,
            commands::score,
            commands::sheets,
            commands::story,
            commands::report,
            commands::open_reports,
            commands::approve,
            commands::approve_user,
            commands::allow_tool,
            commands::take_back,
            commands::cut_network,
            commands::give_network_back,
            commands::stop,
            commands::resume,
            commands::end,
            commands::let_in,
            commands::decoys,
            commands::put_decoys,
            commands::remove_decoys,
            commands::projects,
            commands::clean,
            commands::set_aside,
            commands::aside,
            commands::put_back,
            commands::packages,
            commands::update_packages,
            commands::packages_daily,
            commands::choose_packages_daily,
            commands::choose_stopping
        ])
        .setup(move |app| {
            let window = WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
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
            asked.has(window);
            Ok(())
        })
        .run(tauri::generate_context!())
}
