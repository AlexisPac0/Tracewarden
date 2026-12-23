import type { Alert, Fact, Lane, Severity, State } from "./api";
import { LANES } from "./api";
import type { Text } from "./text";

const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export const isHigh = (alert: Alert) => RANK[alert.severity] >= RANK.high;

/** An alert of `tw-core`, whatever happens to its history: numbers start again if the journal does. */
export const keyOf = (alert: Alert) => `${alert.seq}@${alert.time}`;

/** What deserves a look: medium or more, and not marked as seen. The rest is in the list, without a call. */
export function toLookAt(alerts: readonly Alert[], seen: ReadonlySet<string>): Alert[] {
  return alerts.filter((alert) => RANK[alert.severity] >= RANK.medium && !seen.has(keyOf(alert)));
}

/** What an alert is about, in a few words. */
export function about(alert: Alert, text: Text): string {
  const shown = (fact: Fact) =>
    fact.field === "target.port_number" ? text.port(fact.value ?? "") : fact.value;
  const parts = alert.facts.filter((fact) => fact.field !== "action" && fact.value !== null).map(shown);
  return parts.slice(0, 2).join(", ") || alert.note;
}

const LOGINS = ["TW-IDN-001", "TW-IDN-002", "TW-IDN-012", "TW-IDN-013"];
const SECRETS = ["TW-FIL-004", "TW-FIL-014", "TW-FIL-015"];

/** The lane where the events behind an alert are counted, as `tw_core::history` does. */
export function laneOf(feature: string): Lane | undefined {
  if (LOGINS.includes(feature)) return "logins";
  if (SECRETS.includes(feature) || ["TW-EXE-010", "TW-EXE-018"].includes(feature)) return "programs";
  if (/^TW-(NET|SVC)-/.test(feature)) return "network";
  if (feature.startsWith("TW-PHY-")) return "devices";
  if (/^TW-(FIL|IDN|EXE)-/.test(feature) || feature === "TW-SELF-011") return "files";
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
