//! What the page may ask. Each command runs away from the thread that draws. The first six only read. The four that follow say what is normal (ADR 0049, ADR 0052),
//! those after stop something, or let it go on (ADR 0050, ADR 0051, ADR 0061), and the last ones are about the decoys in the home of the user (ADR 0056) and
//! the projects that are there (ADR 0057). What starts a program again is set aside, and put back (ADR 0063).

use std::path::Path;
use std::sync::Arc;

use tauri::ipc::Channel;
use tw_api::{ProcessStatus, StoppedStatus};
use tw_audit::{Machine, Projects};
use tw_cli::learn::Language;
use tw_cli::{
    approve, capture, clean, decoys, internet, learn, packages, pauses, projects, report, status,
    story,
};
use tw_os::control;
use tw_os::network::KeptOut;
use tw_schema::stopping::Threat;
use tw_schema::{EventId, ToolName};

use crate::admin;
use crate::view::{
    self, Capture, CaptureUser, DecoysView, Failure, MachineView, Port, ScoreView, SheetView,
    State, StoppedNow,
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
        is_there,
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

/// What happened around the alert `seq`, if it is still known (ADR 0062).
#[tauri::command(async)]
pub fn story(seq: u64) -> Result<Option<story::Told>, Failure> {
    let story = story::of(Path::new(tw_api::DEFAULT_SOCKET), seq)?;
    Ok(story.as_ref().map(story::tell))
}

/// What to say of the alert `seq` if it is a false alarm, without what is private. Nothing is sent (ADR 0068).
#[tauri::command(async)]
pub fn report(seq: u64) -> Result<String, Failure> {
    report::of(Path::new(tw_api::DEFAULT_SOCKET), seq).map_err(Failure::other)
}

/// Opens the page of GitHub where a report is pasted, in the browser of the user. The address holds nothing of this machine, and the page cannot name another one.
#[tauri::command(async)]
pub fn open_reports() -> Result<(), Failure> {
    #[cfg(unix)]
    let mut command = std::process::Command::new("/usr/bin/xdg-open");
    #[cfg(windows)]
    let mut command = {
        let mut command = std::process::Command::new(r"C:\Windows\System32\rundll32.exe");
        command.arg("url.dll,FileProtocolHandler");
        command
    };
    let mut browser = command
        .arg(report::PAGE)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| Failure::other(error.to_string()))?;
    // It can last as long as the browser does.
    std::thread::spawn(move || browser.wait());
    Ok(())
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

/// Whether the process of an alert is still there. Windows has no simple way to know: one that is over is told when it is asked for.
fn is_there(process: &ProcessStatus) -> bool {
    #[cfg(unix)]
    return tw_os::family::is_there(process.pid, process.seen);
    #[cfg(windows)]
    {
        let _ = process;
        true
    }
}

/// Stops the program that the alert `seq` is about, with what it started. No password is asked for one of this user: each second counts. For one of someone else, the
/// administrator is asked.
#[tauri::command(async)]
pub fn stop(seq: u64) -> Result<StoppedNow, Failure> {
    let done = status::stop(Path::new(tw_api::DEFAULT_SOCKET), seq)?;
    // Windows does not ask: whoever sees the alerts there can stop them.
    if cfg!(windows) || !done.needs_admin() {
        return Ok(StoppedNow::from(&done));
    }
    match admin::run("stop", &[seq.to_string()]) {
        Ok(()) => Ok(StoppedNow::from(&as_admin(done, seq))),
        // What could be was stopped all the same.
        Err(admin::Trouble::Declined) if done.is_done() => Ok(StoppedNow::from(&done)),
        Err(trouble) => Err(trouble.into()),
    }
}

/// What was done once an administrator agreed: the command says it in words, for a terminal, and `tw-core` remembers it.
fn as_admin(done: StoppedStatus, seq: u64) -> StoppedStatus {
    let latest = status::fetch(Path::new(tw_api::DEFAULT_SOCKET))
        .map(|status| status.pauses.latest)
        .unwrap_or_default();
    let stopped = latest
        .into_iter()
        .find(|pause| pause.alert == Some(seq) && pause.paused);
    StoppedStatus {
        state: "paused".to_owned(),
        left: 0,
        others: stopped.map_or(done.others, |pause| pause.others),
        ..done
    }
}

/// Lets the process `pid` go on, that was paused. No password is needed for one of this user.
#[tauri::command(async)]
pub fn resume(pid: u32) -> Result<(), Failure> {
    #[cfg(unix)]
    {
        if !pauses::is_mine(pid) {
            return Ok(admin::run("resume", &[pid.to_string()])?);
        }
        pauses::resume(&pid.to_string())
            .map(drop)
            .map_err(Failure::other)
    }
    #[cfg(windows)]
    Err(no_pause(pid))
}

/// Ends the process `pid`, that was paused.
#[tauri::command(async)]
pub fn end(pid: u32) -> Result<(), Failure> {
    #[cfg(unix)]
    {
        if !pauses::is_mine(pid) {
            return end_as_admin(pid);
        }
        pauses::end(&pid.to_string())
            .map(drop)
            .map_err(Failure::other)
    }
    #[cfg(windows)]
    Err(no_pause(pid))
}

/// Ends one of someone else, once an administrator agrees: by the alert that it was stopped from, as a command does not take the number of a process.
#[cfg(unix)]
fn end_as_admin(pid: u32) -> Result<(), Failure> {
    let status = status::fetch(Path::new(tw_api::DEFAULT_SOCKET))?;
    let stopped = status.pauses.latest.iter().find(|pause| pause.pid == pid);
    let Some(alert) = stopped.and_then(|pause| pause.alert) else {
        return Err(Failure::other(format!(
            "the process {pid} belongs to someone else"
        )));
    };
    Ok(admin::run(
        "stop",
        &[alert.to_string(), "--end".to_owned()],
    )?)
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
        .map(|kept| kept.program)
        .find(|kept| view::is_shown_as(kept, &program))
        .ok_or_else(|| Failure::other("it is not kept out any more".to_owned()))?;
    Ok(admin::run("resume", &[program.as_str().to_owned()])?)
}

/// Chooses whether `threats` are stopped for real, or only told, once an administrator agrees (ADR 0066).
#[tauri::command(async)]
pub fn choose_stopping(threats: Vec<String>, real: bool) -> Result<(), Failure> {
    let known = Threat::ALL.map(Threat::as_str);
    let mut args = vec![if real { "on" } else { "simulate" }.to_owned()];
    match &*threats {
        [one] if known.contains(&&**one) => args.push(one.clone()),
        // Without a name, it is all of them.
        all if known.iter().all(|name| all.iter().any(|one| one == name)) => {}
        _ => return Err(Failure::other("nothing to choose about".to_owned())),
    }
    Ok(admin::run("stopping", &args)?)
}

/// The programs that are kept out of the network. On Linux, only their connections are closed.
fn kept_out() -> Vec<KeptOut> {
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

/// Looks for what would start the programs of the alert `seq` again (ADR 0063). It changes nothing.
#[tauri::command(async)]
pub fn clean(seq: u64) -> Result<clean::Looked, Failure> {
    clean::of_alert(Path::new(tw_api::DEFAULT_SOCKET), seq).map_err(Failure::other)
}

/// Sets aside those of them that are called `ids`. What is of the user takes no password. For what is of the system, the administrator is asked.
#[tauri::command(async)]
pub fn set_aside(seq: u64, ids: Vec<String>) -> Result<Vec<clean::Done>, Failure> {
    let looked = clean::of_alert(Path::new(tw_api::DEFAULT_SOCKET), seq).map_err(Failure::other)?;
    let is_of_system = |id: &String| {
        let item = looked.items.iter().find(|item| item.id == *id);
        item.is_some_and(|item| item.who == clean::Who::System)
    };
    let (of_system, mine): (Vec<String>, Vec<String>) = ids
        .into_iter()
        .partition(|id| is_of_system(id) && !tw_os::is_admin());
    let mut done = Vec::new();
    // Without a number, it would be all of them.
    if !mine.is_empty() {
        done = clean::set_aside(&looked, &mine).map_err(Failure::other)?;
    }
    if of_system.is_empty() {
        return Ok(done);
    }
    let args = [&[seq.to_string(), "--set-aside".to_owned()], &*of_system].concat();
    let why = match admin::run("clean", &args) {
        Ok(()) => None,
        Err(admin::Trouble::Declined) if done.is_empty() => {
            return Err(admin::Trouble::Declined.into());
        }
        Err(admin::Trouble::Declined) => Some("declined".to_owned()),
        Err(admin::Trouble::Failed(why)) => Some(why),
    };
    // What is still there says whether it worked: an administrator can do a part of it.
    let again = clean::of_alert(Path::new(tw_api::DEFAULT_SOCKET), seq).map_err(Failure::other)?;
    let is_left = |id: &String| again.items.iter().any(|item| item.id == *id);
    let asked = looked
        .items
        .iter()
        .filter(|item| of_system.contains(&item.id));
    done.extend(asked.map(|item| clean::Done {
        id: item.id.clone(),
        kind: item.kind,
        place: item.place.clone(),
        failed: is_left(&item.id).then(|| why.clone().unwrap_or_default()),
    }));
    Ok(done)
}

/// What was set aside, the latest first.
#[tauri::command(async)]
pub fn aside() -> Result<Vec<view::AsideView>, Failure> {
    let all = clean::list().map_err(Failure::other)?;
    Ok(all.into_iter().map(view::AsideView::from).collect())
}

/// Puts back what is called `id`. If an administrator set it aside, one is asked.
#[tauri::command(async)]
pub fn put_back(id: String) -> Result<(), Failure> {
    let all = clean::list().map_err(Failure::other)?;
    let is_of_system = all.iter().any(|aside| aside.id == id && aside.of_system);
    if is_of_system && !tw_os::is_admin() {
        return Ok(admin::run("clean", &["--back".to_owned(), id])?);
    }
    clean::put_back(&id).map(drop).map_err(Failure::other)
}

/// Compares the packages of npm and of Python with the list of those that are malicious; `None` if there is no list yet (ADR 0065). It opens no connection.
#[tauri::command(async)]
pub fn packages() -> Result<Option<view::PackagesView>, Failure> {
    match packages::check(None, None) {
        Ok(checked) => Ok(Some(checked.into())),
        Err(packages::Trouble::NoList) => Ok(None),
        Err(packages::Trouble::Failed(why)) => Err(Failure::other(why)),
    }
}

/// Downloads that list, as the user asked. Nothing about this machine is sent.
#[tauri::command(async)]
pub fn update_packages() -> Result<(), Failure> {
    packages::update().map(drop).map_err(Failure::other)
}

/// Whether that list is downloaded each day, by what shows the notifications (ADR 0070).
#[tauri::command(async)]
pub fn packages_daily() -> bool {
    packages::daily::is_on()
}

/// Has it downloaded each day, or not any more, as the user asked.
#[tauri::command(async)]
pub fn choose_packages_daily(on: bool) -> Result<(), Failure> {
    packages::daily::choose(on).map_err(Failure::other)
}
