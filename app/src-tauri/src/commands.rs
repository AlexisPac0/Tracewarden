//! What the page may ask. Each command runs away from the thread that draws. All only read, except the last three (ADR 0049).

use std::path::Path;
use std::sync::Arc;

use tauri::ipc::Channel;
use tw_audit::Machine;
use tw_cli::{approve, capture, learn, status};
use tw_schema::EventId;

use crate::admin;
use crate::view::{Capture, CaptureUser, Failure, MachineView, Port, ScoreView, SheetView, State};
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

/// Says that what the alert `seq` is about is normal. The page only has its number: what it is about comes from `tw-core`.
#[tauri::command(async)]
pub fn approve(seq: u64) -> Result<(), Failure> {
    let history = status::fetch_history(Path::new(tw_api::DEFAULT_SOCKET))?;
    let asked = approve::of_alert(&history.alerts, seq).map_err(Failure::other)?;
    Ok(admin::approve(&approve::arguments(&asked))?)
}

/// Says that a program which uses the webcam, the microphone or the screen now is normal. The page gives back what it was given, and it has to be there still.
#[tauri::command(async)]
pub fn approve_user(
    device: String,
    program: String,
    script: Option<String>,
) -> Result<(), Failure> {
    let now = capture::now().map_err(|error| Failure::other(error.to_string()))?;
    let user = now
        .users
        .iter()
        .find(|user| CaptureUser::from(*user).is(&device, &program, script.as_deref()))
        .ok_or_else(|| Failure::other("it does not use it any more".to_owned()))?;
    let asked = user.asked().map_err(Failure::other)?;
    Ok(admin::approve(&approve::arguments(&asked))?)
}

/// Takes back what was said to be normal.
#[tauri::command(async)]
pub fn take_back(id: String) -> Result<(), Failure> {
    let id: EventId = id
        .parse()
        .map_err(|_| Failure::other("it is no ID".to_owned()))?;
    Ok(admin::approve(&["--remove".to_owned(), id.to_string()])?)
}
