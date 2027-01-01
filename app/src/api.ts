// What the Rust side answers: the same names as in `src-tauri/src/view.rs`, whose tests write `fixtures/*.json`.
import { Channel, invoke } from "@tauri-apps/api/core";

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type Fact = { field: string; value: string | null };

export type Alert = {
  seq: number;
  time: number;
  feature: string;
  severity: Severity;
  title: string;
  facts: Fact[];
  facts_more: number;
  count: number | null;
  repeat: boolean;
  note: string;
  normal: Normal | null;
  process: Process | null;
};

/** The process that an alert is about, which can be stopped from it (ADR 0061). */
export type Process = {
  pid: number;
  /** `null` if its path cannot be shown. */
  program: string | null;
  /** Whether it is still there. On Windows this is not known before it is asked for. */
  there: boolean;
};

/** What was done about it, or why nothing was. */
export type StoppedNow = {
  /** `paused`, `ended` or `shut_out`; or why not, in one word. */
  state: string;
  pid: number;
  program: string | null;
  /** How many of those that it started were stopped with it, and how many go on, as they belong to someone else. */
  others: number;
  left: number;
  closed: number;
  /** Whether its program may not go to the network any more, on Windows. */
  shut_out: boolean;
};

/** What can be said to be normal in an alert (ADR 0049). */
export type Normal = {
  /** One of the lists of the configuration, such as `input`. */
  right: string;
  program: string;
  /** What the program runs, if it is Python or the like. */
  script: string | null;
  /** What is approved, wherever it is, if it lets someone control this machine. */
  tool: string | null;
  /** Why it cannot be approved from here. */
  refused: string | null;
  /** Whether it was approved, and its file is another one since. */
  changed: boolean;
};

/** What was said to be normal. */
export type Approval = {
  id: string;
  right: string;
  program: string;
  script: string | null;
  tool: string | null;
  at: number;
  /** Whether it ends when the file changes. */
  sealed: boolean;
};

export type Lane = "logins" | "programs" | "files" | "network" | "devices";
export const LANES: readonly Lane[] = ["logins", "programs", "files", "network", "devices"];

export type Slice = { at: number } & Record<Lane, number>;

export type Device = { name: string; kinds: string[]; new: boolean; since: number | null };

/** A rule that is more or less serious here than its file says. */
export type Change = { feature: string; title: string; from: Severity; to: Severity; own: boolean };

export const PROFILES = ["pc", "server", "lab"] as const;
export type ProfileName = (typeof PROFILES)[number];

/** What this machine is said to be. The name is empty if `tw-core` is too old to say it. */
export type Profile = { name: ProfileName | ""; changes: Change[]; changes_more: number };

export type State = {
  uptime_secs: number;
  sensor: boolean;
  alerts: Alert[];
  alerts_more: number;
  activity: Slice[];
  slice_ms: number;
  usb: boolean;
  devices: Device[];
  devices_more: number;
  profile: Profile;
  approvals: { list: Approval[]; more: number; trouble: string };
  /** The state is `open`, `cut`, or a word that says why it cannot be; empty from an older `tw-core`. */
  network: { state: string; since: number | null };
  stopped: Stopped[];
  /** The programs that may not go to the network, on Windows. */
  kept_out: KeptOut[];
  stopping: Stopping;
};

/** What is stopped by itself once its owner chose it (ADR 0066). */
export type Stopping = {
  /** None from an older `tw-core`. */
  threats: Threat[];
  /** Whether `tw-act` is there: without it, nothing can be stopped. */
  connected: boolean;
  /** Why the choice cannot be read; empty if it can. */
  trouble: string;
};

export type ThreatName = "ransomware" | "theft";

export type Threat = {
  threat: ThreatName;
  /** `simulate`, `off`, or how it is stopped: `pause` or `end`. */
  mode: string;
  /** Whether the configuration says its mode: nothing else then changes it. */
  is_written: boolean;
  real_since: number | null;
  /** How the simulation goes, while nothing is stopped. */
  trial: Trial | null;
};

export type Trial = {
  quiet_days: number;
  /** How many of them are advised before anything is stopped. */
  advised: number;
  /** How many programs would have been stopped, and the last one. */
  would: number;
  last: { time: number; program: string } | null;
};

/** A program that may not go to the network, and the tool that it is if it lets someone control this machine. */
export type KeptOut = {
  program: string;
  tool: string | null;
  /** Whether its owner had it stopped. */
  named: boolean;
};

/** A process that was stopped, or would have been (ADR 0030, ADR 0050, ADR 0052, ADR 0061). */
export type Stopped = {
  time: number;
  pid: number;
  program: string | null;
  role: string;
  /** The tool that it is, if it lets someone control this machine. */
  tool: string | null;
  /** What was done, or why it was not, in the words of `tw-act`. */
  outcome: string;
  /** How many of its connections were closed. */
  closed: number;
  /** Whether it is paused now. */
  paused: boolean;
  /** The alert that its owner had it stopped from. */
  alert: number | null;
  /** How many of those that it started were stopped with it. */
  others: number;
};

export type Failure = { kind: "not_running" | "not_allowed" | "declined" | "other"; message: string };

/** A `Result` of Rust. */
export type Result<T> = { Ok: T } | { Err: string };

export type CaptureUser = {
  device: "camera" | "microphone" | "screen";
  program: string;
  script: string | null;
  expected: boolean;
  /** Why it cannot be approved from here. */
  refused: string | null;
};

export type Port = { port: number; protocol: string; local: boolean; program: string | null };

export type Machine = {
  capture: Result<{ users: CaptureUser[]; partial: boolean }>;
  ports: Result<Port[]>;
};

export type ToFix = {
  feature: string;
  check: string;
  goal: string;
  severity: Severity;
  found: string;
  why: string;
  fix: string;
};

export type Score = { value: number | null; unknown: number; passed: number; failed: ToFix[] };

type SheetText = { title: string; text: string };
/** A sheet, in each language. */
export type Sheet = { topic: string; features: string[]; en: SheetText; fr: SheetText };

/** A false secret in the home of the user, and what it seems to be (ADR 0056). */
export type Decoy = { kind: "passwords" | "wallet" | "cloud"; path: string };

/** Those that are there, and what could not be done about others. */
export type Decoys = {
  list: Decoy[];
  /** Where one would go, and a file of the user is, that was left alone. */
  taken: string[];
  failed: { path: string; why: string }[];
};

/** Something that a project asks an editor, an assistant or another tool, and what is odd in it (ADR 0057). */
export type Asks = { file: string; tool: Tool; when: When; text: string; odd: Odd[] };
export type Tool =
  | "claude"
  | "gemini"
  | "qwen"
  | "codex"
  | "cursor"
  | "copilot"
  | "windsurf"
  | "grok"
  | "assistants"
  | "vscode"
  | "devcontainer"
  | "npm"
  | "git";
export type When =
  | "opened"
  | "session"
  | "step"
  | "server"
  | "container"
  | "install"
  | "git"
  | "loaded"
  | "carried"
  | "read"
  | "setting";
export type Odd =
  | "hidden_script"
  | "picture_run"
  | "fetches_and_runs"
  | "disguised"
  | "gives_a_shell"
  | "odd_place"
  | "preloads"
  | "mines"
  | "harmful"
  | "out_of_sight"
  | "invisible"
  | "unreadable"
  | "hidden_code"
  | "carried_packages"
  | "carried_program"
  | "run_at_once"
  | "sent_elsewhere"
  | "never_asks";

export type Project = { folder: string; found: Asks[] };

/** What the projects of the user, and the skills of their assistants, would run by themselves. */
export type Projects = {
  /** Those that ask for something: the odd ones first. */
  projects: Project[];
  looked_at: number;
  skills: number;
  /** Files that could not be understood: their tool may still read them. */
  unread: { file: string; why: "too_large" | "leads_out" | "refused" | "not_understood" }[];
  is_cut: boolean;
};

/** Something that happened around an alert. */
export type StoryLine = {
  /** `null` for a program that was there before Tracewarden looked. */
  at: number | null;
  /** Which program, by its short name. `null` if nobody saw who. */
  who: string | null;
  /** Where it is, on the line where it starts, and which one started it. */
  program: string | null;
  by: string | null;
  /** What it did, and about which kind of thing: `words/` says it. */
  what: string;
  which: string;
  /** What it is called: a file, what a program was asked, the title of an alert. */
  name: string | null;
  times: number;
  /** Whether it is the program of the alert. */
  is_alerted: boolean;
};

/** What happened around an alert, in the order it happened (ADR 0062). */
export type Story = {
  /** Where the first program was opened from, the nearest last. */
  from: { kind: string; program: string }[];
  lines: StoryLine[];
  /** How much is not told. */
  programs_more: number;
  steps_more: number;
};

/** What can start a program again: `other` is only told. */
export type ThingKind =
  "unit" | "file" | "line" | "value" | "task" | "service" | "cron" | "program" | "other";

/** Something that would start a program of an alert again, or that program (ADR 0063). */
export type Item = {
  id: string;
  kind: ThingKind;
  place: string;
  runs: string;
  /** `runs`: it runs one of its programs; `same`: the same command; `appeared`: right after one did something; `itself`: it is one. */
  why: "runs" | "same" | "appeared" | "itself";
  /** Who may set it aside. */
  who: "mine" | "system" | "other" | "nobody";
  is_chosen: boolean;
};

export type Looked = {
  alert: number;
  items: Item[];
  /** Files that changed at the same time, that someone has to look at. */
  changed: string[];
  looked_at: number;
  /** What could not be looked at, and why. */
  unknown: string[];
};

/** What became of one of them. */
export type SetAside = { id: string; kind: ThingKind; place: string; failed: string | null };

/** Something that was set aside. */
export type Aside = {
  id: string;
  at: number;
  alert: number;
  kind: ThingKind;
  place: string;
  runs: string;
  /** Whether it takes an administrator to put it back. */
  of_system: boolean;
};

/** The packages that are installed, compared with the list of those that are malicious (ADR 0065). */
export type Packages = {
  bad: {
    registry: "npm" | "pypi";
    name: string;
    version: string;
    folder: string;
    /** An honest package that someone took over for a while. */
    only_this_version: boolean;
  }[];
  looked_at: number;
  is_cut: boolean;
  list_made: number;
  list_names: number;
  is_old: boolean;
};

/** What a notification that was clicked is about. */
export type Asked = { screen: "home" | "alerts" | "machine"; alert: number | null };

/** What the page may ask. */
export type Api = {
  /** Calls `show` each time a notification is clicked. */
  follow(show: (asked: Asked) => void): Promise<void>;
  state(): Promise<State>;
  machine(): Promise<Machine>;
  score(): Promise<Score>;
  sheets(): Promise<Sheet[]>;
  /** What happened around this alert, or `null` if it is not known. */
  story(seq: number): Promise<Story | null>;
  /** Says that what this alert is about is normal. The desktop asks for the password of an administrator: these four wait for it, and change nothing without it. */
  approve(seq: number): Promise<void>;
  /** The same for a program that uses the webcam, the microphone or the screen now. */
  approveUser(user: CaptureUser): Promise<void>;
  /** Lets a tool that was stopped control this machine, and go on. */
  allowTool(tool: string): Promise<void>;
  /** Takes an approval back. */
  takeBack(id: string): Promise<void>;
  /** Cuts the network of this machine, now and without a password. */
  cutNetwork(): Promise<void>;
  /** Gives it back, once an administrator agrees. */
  giveNetworkBack(): Promise<void>;
  /** Stops the program of this alert, with what it started. A password is only asked for a program of someone else. */
  stop(seq: number): Promise<StoppedNow>;
  /** Lets a process that is paused go on, with what it started. */
  resume(pid: number): Promise<void>;
  /** Ends it. */
  end(pid: number): Promise<void>;
  /** Lets a program go to the network again, once an administrator agrees. */
  letIn(program: string): Promise<void>;
  /** The false secrets that are there. Each one is read: it is not to be asked all the time. */
  decoys(): Promise<Decoys>;
  /** Writes those that are missing in the home of the user, without a password. */
  putDecoys(): Promise<Decoys>;
  /** Deletes them, and nothing else. */
  removeDecoys(): Promise<Decoys>;
  /** Looks at the projects in the home of the user, which takes a few seconds, and runs nothing. */
  projects(): Promise<Projects>;
  /** What to say of this alert if it is a false alarm, without what is private. Nothing is sent. */
  report(seq: number): Promise<string>;
  /** Opens the page of GitHub where it is pasted, in the browser. */
  openReports(): Promise<void>;
  /** Looks for what would start the programs of this alert again. It changes nothing. */
  clean(seq: number): Promise<Looked>;
  /** Sets some of it aside. An administrator is only asked for what is of the system. */
  setAside(seq: number, ids: string[]): Promise<SetAside[]>;
  /** What was set aside, the latest first. */
  aside(): Promise<Aside[]>;
  /** Puts one back where it was. */
  putBack(id: string): Promise<void>;
  /** Compares the packages with the list, or `null` if it was never downloaded. It opens no connection. */
  packages(): Promise<Packages | null>;
  /** Downloads the list. Nothing about this machine is sent. */
  updatePackages(): Promise<void>;
  /** Whether it is downloaded each day, by what shows the notifications. */
  packagesDaily(): Promise<boolean>;
  /** Has it downloaded each day, or not any more. */
  choosePackagesDaily(on: boolean): Promise<void>;
  /** Has these programs stopped for real, or only told. The desktop asks for the password of an administrator. */
  chooseStopping(threats: ThreatName[], real: boolean): Promise<void>;
};

export const tauri: Api = {
  follow: (show) => invoke("follow", { page: new Channel(show) }),
  state: () => invoke("state"),
  machine: () => invoke("machine"),
  score: () => invoke("score"),
  sheets: () => invoke("sheets"),
  story: (seq) => invoke("story", { seq }),
  report: (seq) => invoke("report", { seq }),
  openReports: () => invoke("open_reports"),
  approve: (seq) => invoke("approve", { seq }),
  approveUser: ({ device, program, script }) => invoke("approve_user", { device, program, script }),
  allowTool: (tool) => invoke("allow_tool", { tool }),
  takeBack: (id) => invoke("take_back", { id }),
  cutNetwork: () => invoke("cut_network"),
  giveNetworkBack: () => invoke("give_network_back"),
  stop: (seq) => invoke("stop", { seq }),
  resume: (pid) => invoke("resume", { pid }),
  end: (pid) => invoke("end", { pid }),
  letIn: (program) => invoke("let_in", { program }),
  decoys: () => invoke("decoys"),
  putDecoys: () => invoke("put_decoys"),
  removeDecoys: () => invoke("remove_decoys"),
  projects: () => invoke("projects"),
  clean: (seq) => invoke("clean", { seq }),
  setAside: (seq, ids) => invoke("set_aside", { seq, ids }),
  aside: () => invoke("aside"),
  putBack: (id) => invoke("put_back", { id }),
  packages: () => invoke("packages"),
  updatePackages: () => invoke("update_packages"),
  packagesDaily: () => invoke("packages_daily"),
  choosePackagesDaily: (on) => invoke("choose_packages_daily", { on }),
  chooseStopping: (threats, real) => invoke("choose_stopping", { threats, real }),
};

/** What went wrong, whatever was thrown. */
export function failure(error: unknown): Failure {
  if (typeof error === "object" && error !== null && "kind" in error && "message" in error) {
    return error as Failure;
  }
  return { kind: "other", message: String(error) };
}
