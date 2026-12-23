import type { Api, Machine, Score, Sheet, State } from "./api";
import machine from "./fixtures/machine.json";
import score from "./fixtures/score.json";
import state from "./fixtures/state.json";

/** The moment the fixtures were written for: 2026-12-23T14:30:00Z. */
export const FIXTURES_NOW = Date.UTC(2026, 11, 23, 14, 30);

/** The fixtures, moved so that they end at `now`. */
export function stateAt(now: number): State {
  const moved = now - FIXTURES_NOW;
  const given = state as State;
  return {
    ...given,
    alerts: given.alerts.map((alert) => ({ ...alert, time: alert.time + moved })),
    activity: given.activity.map((slice) => ({ ...slice, at: slice.at + moved })),
    devices: given.devices.map((device) => ({ ...device, since: device.since && device.since + moved })),
  };
}

const sheets: Sheet[] = Object.entries(
  import.meta.glob<string>("../../learn/*.md", { query: "?raw", import: "default", eager: true }),
)
  .filter(([path]) => !path.endsWith("README.md"))
  .map(([path, text]) => ({
    topic: path.replace(/^.*\/|\.md$/g, ""),
    title: text.split("\n", 1)[0]?.replace("# ", "") ?? "",
    // The first lines name the alerts that a sheet is for.
    features: text.split("\n## ", 1)[0]?.match(/TW-[A-Z]+-\d+/g) ?? [],
    text,
  }));

const opened = Date.now();

export const demo: Api = {
  state: async () => stateAt(opened),
  machine: async () => machine as Machine,
  score: async () => score as Score,
  sheets: async () => sheets,
};
