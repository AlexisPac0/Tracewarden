//! What the page may ask. Each command runs away from the thread that draws. The first five only read. The four that follow say what is normal (ADR 0049, ADR 0052),
//! those after stop something, or let it go on (ADR 0050, ADR 0051), and the last ones are about the decoys in the home of the user (ADR 0056) and
//! the projects that are there (ADR 0057).

use std::path::Path;
use std::sync::Arc;

use tauri::ipc::Channel;
use tw_audit::{Machine, Projects};
use tw_cli::learn::Language;
use tw_cli::{approve, capture, decoys, internet, learn, pauses, projects, status};
use tw_os::control;
use tw_schema::{EventId, FilePath, ToolName};

use crate::admin;
use crate::view::{
    self, Capture, CaptureUser, DecoysView, Failure, MachineView, Port, ScoreView, SheetView, State,
};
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
    let history = status::fetch_history(socket)?;
    Ok(State::new(
        &status,
        &history,
        pauses::is_paused,
        &kept_out(),
    ))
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

/// Lets a tool that was stopped control this machine, wherever it is, and lets it go on. Only one of our list: the page cannot name anything else.
#[tauri::command(async)]
pub fn allow_tool(tool: String) -> Result<(), Failure> {
    let tool = ToolName::new(&tool)
        .ok()
        .filter(|tool| control::names().any(|name| control::is_a(tool, name)))
        .ok_or_else(|| Failure::other("it is no tool that is known".to_owned()))?;
    Ok(admin::approve(&["--tool".to_owned(), tool.to_string()])?)
}

/// Takes back what was said to be normal.
#[tauri::command(async)]
pub fn take_back(id: String) -> Result<(), Failure> {
    let id: EventId = id
        .parse()
        .map_err(|_| Failure::other("it is no ID".to_owned()))?;
    Ok(admin::approve(&["--remove".to_owned(), id.to_string()])?)
}

/// Cuts the network of this machine, now. No password is asked: each second counts.
#[tauri::command(async)]
pub fn cut_network() -> Result<(), Failure> {
    let done = internet::cut(Path::new(tw_api::DEFAULT_SOCKET));
    done.map(drop).map_err(Failure::other)
}

/// Gives the network back, once an administrator agrees.
#[tauri::command(async)]
pub fn give_network_back() -> Result<(), Failure> {
    Ok(admin::run("internet", &["on".to_owned()])?)
}

/// Lets the process `pid` go on, that was paused. It is one of this user, so no password is needed.
#[tauri::command(async)]
pub fn resume(pid: u32) -> Result<(), Failure> {
    #[cfg(unix)]
    return pauses::resume(&pid.to_string())
        .map(drop)
        .map_err(Failure::other);
    #[cfg(windows)]
    Err(no_pause(pid))
}

/// Ends the process `pid`, that was paused.
#[tauri::command(async)]
pub fn end(pid: u32) -> Result<(), Failure> {
    #[cfg(unix)]
    return pauses::end(&pid.to_string())
        .map(drop)
        .map_err(Failure::other);
    #[cfg(windows)]
    Err(no_pause(pid))
}

#[cfg(windows)]
fn no_pause(pid: u32) -> Failure {
    Failure::other(format!("Windows cannot pause a program: {pid} was not"))
}

/// Lets a program that is kept out of the network go there again, once an administrator agrees: on Windows. The page gives back what it was given.
#[tauri::command(async)]
pub fn let_in(program: String) -> Result<(), Failure> {
    let program = kept_out()
        .into_iter()
        .map(|(program, _)| program)
        .find(|kept| view::is_shown_as(kept, &program))
        .ok_or_else(|| Failure::other("it is not kept out any more".to_owned()))?;
    Ok(admin::run("resume", &[program.as_str().to_owned()])?)
}

/// The programs that are kept out of the network, and the tool that each is, if it controls this machine. On Linux, only their connections are closed.
fn kept_out() -> Vec<(FilePath, Option<ToolName>)> {
    #[cfg(windows)]
    return tw_os::network::shut_out_programs().unwrap_or_default();
    #[cfg(unix)]
    Vec::new()
}

/// The false secrets that are in the home of the user.
#[tauri::command(async)]
pub fn decoys() -> Result<DecoysView, Failure> {
    let home = decoys::home().map_err(Failure::other)?;
    Ok(DecoysView::of(&home))
}

/// Puts those that are missing. They are files of the user, so no password is needed.
#[tauri::command(async)]
pub fn put_decoys() -> Result<DecoysView, Failure> {
    let home = decoys::home().map_err(Failure::other)?;
    let done = tw_deception::put(&home, decoys::wording(Language::of_this_session()));
    Ok(DecoysView::of(&home).after_put(&done))
}

/// Takes them away, and nothing else.
#[tauri::command(async)]
pub fn remove_decoys() -> Result<DecoysView, Failure> {
    let home = decoys::home().map_err(Failure::other)?;
    let done = tw_deception::remove(&home);
    Ok(DecoysView::of(&home).after_removal(&done))
}

/// What the projects in the home of the user would run by themselves. Nothing is run.
#[tauri::command(async)]
pub fn projects() -> Result<Projects, Failure> {
    projects::look(None)
        .map(view::safe_projects)
        .map_err(Failure::other)
}
