import type { Api, Decoy, Machine, Projects, Score, Sheet, State, Story } from "./api";
import machine from "./fixtures/machine.json";
import projects from "./fixtures/projects.json";
import score from "./fixtures/score.json";
import state from "./fixtures/state.json";
import story from "./fixtures/story.json";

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
    stopped: given.stopped.map((one) => ({ ...one, time: one.time + moved })),
    devices: given.devices.map((device) => ({ ...device, since: device.since && device.since + moved })),
  };
}

/** What happened around the alert on the keyboard, moved in the same way. */
export function storyAt(now: number): Story {
  const given = story as Story;
  const moved = now - FIXTURES_NOW;
  return { ...given, lines: given.lines.map((line) => ({ ...line, at: line.at && line.at + moved })) };
}

const files = import.meta.glob<string>("../../learn/**/*.md", {
  query: "?raw",
  import: "default",
  eager: true,
});

const inLanguage = (path: string) => {
  const text = files[path] ?? "";
  return { title: text.split("\n", 1)[0]?.replace("# ", "") ?? "", text };
};

const sheets: Sheet[] = Object.keys(files)
  .map((path) => /^\.\.\/\.\.\/learn\/([a-z-]+)\.md$/.exec(path)?.[1])
  .filter((topic) => topic !== undefined)
  .map((topic) => {
    const en = inLanguage(`../../learn/${topic}.md`);
    // The first lines name the alerts that a sheet is for.
    const features = en.text.split("\n## ", 1)[0]?.match(/TW-[A-Z]+-\d+/g) ?? [];
    return { topic, features, en, fr: inLanguage(`../../learn/fr/${topic}.md`) };
  });

const opened = Date.now();

/** Those of the invented machine: the buttons work. */
let decoys: Decoy[] = [];
const those = async (list: Decoy[]) => {
  decoys = list;
  return { list, taken: [], failed: [] };
};

export const demo: Api = {
  follow: async () => {},
  state: async () => stateAt(opened),
  machine: async () => machine as Machine,
  score: async () => score as Score,
  sheets: async () => sheets,
  story: async (seq) => (seq === 130 ? storyAt(opened) : null),
  approve: async () => {},
  approveUser: async () => {},
  allowTool: async () => {},
  takeBack: async () => {},
  cutNetwork: async () => {},
  giveNetworkBack: async () => {},
  stop: async () => ({
    state: "paused",
    pid: 4100,
    program: "/usr/bin/python3.14",
    others: 1,
    left: 0,
    closed: 0,
    shut_out: false,
  }),
  resume: async () => {},
  end: async () => {},
  letIn: async () => {},
  decoys: () => those(decoys),
  putDecoys: () =>
    those([
      { kind: "passwords", path: "/home/alice/Documents/passwords.txt" },
      { kind: "wallet", path: "/home/alice/Documents/wallet private key.txt" },
      { kind: "cloud", path: "/home/alice/Downloads/rootkey.csv" },
    ]),
  removeDecoys: () => those([]),
  projects: async () => projects as Projects,
};
