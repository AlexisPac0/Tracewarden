//! The desktop application of Tracewarden (TW-UI-006, ADR 0026).
//!
//! It shows what the command line shows, from the same place: `tw-core`, through its local socket, and the machine
//! itself as this user sees it. It opens no port and changes nothing.

#![forbid(unsafe_code)]
// Without a terminal behind the window.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod commands;
mod view;
mod window;

use std::thread;

use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};
use tw_cli::screen::Screen;

use window::Asked;

fn main() -> tauri::Result<()> {
    let screen = Screen::of_arguments(std::env::args().skip(1));
    let socket = tw_os::places::window_socket();
    if let Some(socket) = &socket
        && window::hand_over(socket, screen)
    {
        return Ok(());
    }
    let asked = Asked::default();
    if screen != Screen::Home {
        asked.show(screen);
    }
    tauri::Builder::default()
        .manage(asked)
        .invoke_handler(tauri::generate_handler![
            commands::follow,
            commands::state,
            commands::machine,
            commands::score,
            commands::sheets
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
            if let Some(socket) = socket {
                let app = app.handle().clone();
                thread::spawn(move || {
                    // Without it, each start has its own window: not worth a message.
                    let _ = window::listen(&socket, |screen| {
                        app.state::<Asked>().show(screen);
                        window::to_front(&window);
                    });
                });
            }
            Ok(())
        })
        .run(tauri::generate_context!())
}
