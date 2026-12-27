//! What the page may ask. Each command only reads, and runs away from the thread that draws.

use std::path::Path;
use std::sync::Arc;

use tauri::ipc::Channel;
use tw_audit::Machine;
use tw_cli::{capture, learn, status};

use crate::view::{Capture, Failure, MachineView, Port, ScoreView, SheetView, State};
use crate::window::{Asked, Wanted};

/// Tells `page` which screen to show, each time a notification asks for one.
#[tauri::command(async)]
pub fn follow(asked: tauri::State<'_, Arc<Asked>>, page: Channel<Wanted>) {
    asked.follow(page);
}

/// What `tw-core` knows: whether it watches, the last alerts, the activity.
#[tauri::command(async)]
pub fn state() -> Result<State, Failure> {
    let socket = Path::new(tw_api::DEFAULT_SOCKET);
    let status = status::fetch(socket)?;
    Ok(State::new(&status, &status::fetch_history(socket)?))
}

/// Who uses the webcam and the microphone, who records the screen, and who waits for connections, now.
#[tauri::command(async)]
pub fn machine() -> MachineView {
    MachineView {
        capture: capture::now()
            .map(Capture::from)
            .map_err(|error| error.to_string()),
        ports: tw_audit::open_ports(&Machine::this())
            .map(|ports| ports.iter().map(Port::from).collect()),
    }
}

/// The security score, and what to fix.
#[tauri::command(async)]
pub fn score() -> ScoreView {
    ScoreView::from(tw_audit::audit(&Machine::this()))
}

/// The sheets of `tracewarden learn`.
#[tauri::command(async)]
pub fn sheets() -> Vec<SheetView> {
    learn::SHEETS.iter().map(SheetView::from).collect()
}
