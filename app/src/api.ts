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
};

export type Failure = { kind: "not_running" | "not_allowed" | "other"; message: string };

/** A `Result` of Rust. */
export type Result<T> = { Ok: T } | { Err: string };

export type CaptureUser = { device: "camera" | "microphone" | "screen"; program: string; expected: boolean };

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

/** The five things the page may ask. */
export type Api = {
  /** Calls `show` each time a notification is clicked. */
  follow(show: (asked: Asked) => void): Promise<void>;
  state(): Promise<State>;
  machine(): Promise<Machine>;
  score(): Promise<Score>;
  sheets(): Promise<Sheet[]>;
};

export const tauri: Api = {
  follow: (show) => invoke("follow", { page: new Channel(show) }),
  state: () => invoke("state"),
  machine: () => invoke("machine"),
  score: () => invoke("score"),
  sheets: () => invoke("sheets"),
};

/** What went wrong, whatever was thrown. */
export function failure(error: unknown): Failure {
  if (typeof error === "object" && error !== null && "kind" in error && "message" in error) {
    return error as Failure;
  }
  return { kind: "other", message: String(error) };
}
