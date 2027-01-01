import type { Alert, Fact, Lane, Severity, State } from "./api";
import { LANES } from "./api";
import type { Text } from "./text";

const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** An alert of `tw-core`, whatever happens to its history: numbers start again if the journal does. */
export const keyOf = (alert: Alert) => `${alert.seq}@${alert.time}`;

/** Alerts that come from one act: adding an account changes three files, and each raises one. */
export type Group = {
  /** Its first alert: the others come after, and it stays the same. */
  key: string;
  latest: Alert;
  severity: Severity;
  /** The latest first. */
  alerts: Alert[];
};

/** Alerts of the same rule this close to each other are one thing to look at. */
const CLOSE = 10 * 60 * 1000;

/** The alerts, which come the latest first, by group. */
export function grouped(alerts: readonly Alert[]): Group[] {
  const groups: Group[] = [];
  const open = new Map<string, Group>();
  for (const alert of alerts) {
    const group = open.get(alert.feature);
    const last = group?.alerts.at(-1);
    if (group && last && last.time - alert.time <= CLOSE) {
      group.alerts.push(alert);
      group.key = keyOf(alert);
      if (RANK[alert.severity] > RANK[group.severity]) group.severity = alert.severity;
    } else {
      const next = { key: keyOf(alert), latest: alert, severity: alert.severity, alerts: [alert] };
      groups.push(next);
      open.set(alert.feature, next);
    }
  }
  return groups;
}

export const isHigh = (group: Group) => RANK[group.severity] >= RANK.high;

/** One more alert, and the group is to look at again. */
export const isSeen = (group: Group, seen: ReadonlySet<string>) =>
  group.alerts.every((alert) => seen.has(keyOf(alert)));

/** What deserves a look: medium or more, and not marked as seen. The rest is in the list, without a call. */
export const toLookAt = (groups: readonly Group[], seen: ReadonlySet<string>) =>
  groups.filter((group) => RANK[group.severity] >= RANK.medium && !isSeen(group, seen));

/** The most serious first: a glance must not miss it. */
export const worstFirst = (groups: readonly Group[]) =>
  [...groups].sort((a, b) => RANK[b.severity] - RANK[a.severity]);

/** What an alert is about, in a few words. */
export function about(alert: Alert, text: Text): string {
  const shown = ({ field, value }: Fact) => {
    if (field === "target.port_number") return text.port(value ?? "");
    if (["target.what", "target.origin", "target.trap", "target.secret"].includes(field))
      return text.values[value ?? ""] ?? value;
    // Python says nothing of what is done.
    if (field === "actor.exe" && value === alert.normal?.program) return alert.normal?.script ?? value;
    return value;
  };
  const says = ({ field, value }: Fact) =>
    // The number of a user says nothing to them.
    !["action", "actor.uid"].includes(field) &&
    value !== null &&
    !(field === "target.downloaded_from" && value === "unknown");
  const parts = alert.facts.filter(says).map(shown);
  return parts.slice(0, 2).join(", ") || alert.note;
}

const LOGINS = [
  "TW-IDN-001",
  "TW-IDN-002",
  "TW-IDN-012",
  "TW-IDN-013",
  "TW-WIN-005",
  "TW-WIN-015",
  "TW-WIN-018",
];
/** Of the programs, these are files that changed. */
const STARTUP = ["TW-EXE-008", "TW-EXE-009"];
const SECRETS = [
  "TW-FIL-004",
  "TW-FIL-014",
  "TW-FIL-015",
  "TW-FIL-016",
  "TW-FIL-017",
  "TW-FIL-018",
  "TW-FIL-019",
  "TW-FIL-020",
  "TW-FIL-021",
  "TW-FIL-022",
  "TW-DEC-002",
];

/** The lane where the events behind an alert are counted, as `tw_core::history` does. */
export function laneOf(feature: string): Lane | undefined {
  if (LOGINS.includes(feature)) return "logins";
  if (SECRETS.includes(feature) || (/^TW-(EXE|WIN|AI|SUP)-/.test(feature) && !STARTUP.includes(feature)))
    return "programs";
  if (/^TW-(NET|SVC)-/.test(feature)) return "network";
  if (feature.startsWith("TW-PHY-")) return "devices";
  if (/^TW-(FIL|IDN|EXE)-/.test(feature) || /^TW-SELF-01[123]$/.test(feature)) return "files";
  return undefined;
}

export type Mark = { at: number; events: number };
export type LaneMarks = { lane: Lane; busy: Mark[]; alerts: Alert[] };

const DAY = 24 * 3600 * 1000;

/** What to draw between `now - 24 h` and `now`. Places go from 0 to 1. */
export function lastDay(state: State, now: number): { lanes: LaneMarks[]; place(time: number): number } {
  const start = now - DAY;
  const place = (time: number) => Math.min(1, Math.max(0, (time - start) / DAY));
  const lanes = LANES.map((lane) => ({
    lane,
    busy: state.activity
      .filter((slice) => slice[lane] > 0 && slice.at + state.slice_ms > start && slice.at <= now)
      .map((slice) => ({ at: slice.at, events: slice[lane] })),
    alerts: state.alerts.filter(
      (alert) => laneOf(alert.feature) === lane && alert.time >= start && alert.time <= now,
    ),
  }));
  return { lanes, place };
}
