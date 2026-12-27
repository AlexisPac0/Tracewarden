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
};

/** What can be said to be normal in an alert (ADR 0049). */
export type Normal = {
  /** One of the lists of the configuration, such as `input`. */
  right: string;
  program: string;
  /** What the program runs, if it is Python or the like. */
  script: string | null;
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
  /** Says that what this alert is about is normal. The desktop asks for the password of an administrator: these three wait for it, and change nothing without it. */
  approve(seq: number): Promise<void>;
  /** The same for a program that uses the webcam, the microphone or the screen now. */
  approveUser(user: CaptureUser): Promise<void>;
  /** Takes an approval back. */
  takeBack(id: string): Promise<void>;
};

export const tauri: Api = {
  follow: (show) => invoke("follow", { page: new Channel(show) }),
  state: () => invoke("state"),
  machine: () => invoke("machine"),
  score: () => invoke("score"),
  sheets: () => invoke("sheets"),
  approve: (seq) => invoke("approve", { seq }),
  approveUser: ({ device, program, script }) => invoke("approve_user", { device, program, script }),
  takeBack: (id) => invoke("take_back", { id }),
};

/** What went wrong, whatever was thrown. */
export function failure(error: unknown): Failure {
  if (typeof error === "object" && error !== null && "kind" in error && "message" in error) {
    return error as Failure;
  }
  return { kind: "other", message: String(error) };
}
