import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Alert } from "./api";
import { FIXTURES_NOW, stateAt } from "./demo";
import { about, grouped, isSeen, keyOf, laneOf, lastDay, toLookAt, worstFirst } from "./groups";
import { said, titleIn } from "./words";

const state = stateAt(FIXTURES_NOW);
const alert = (change: Partial<Alert>): Alert => ({ ...(state.alerts[0] as Alert), ...change });

describe("what deserves a look", () => {
  it("is medium or more, and not seen yet", () => {
    const alerts = (["info", "low", "medium", "high", "critical"] as const).map((severity, seq) =>
      alert({ severity, seq, feature: severity }),
    );
    const seen = new Set([keyOf(alerts[3] as Alert)]);
    const left = toLookAt(grouped(alerts), seen);
    expect(left.map((group) => group.severity)).toEqual(["medium", "critical"]);
    expect(worstFirst(left).map((group) => group.severity)).toEqual(["critical", "medium"]);
  });

  it("knows an alert by its number and its time: a new journal starts again at 1", () => {
    expect(keyOf(alert({ time: 1 }))).not.toBe(keyOf(alert({ time: 2 })));
  });
});

describe("alerts of one act", () => {
  const minute = 60_000;
  const at = (minutes: number, feature = "TW-IDN-003", severity: Alert["severity"] = "medium") =>
    alert({ seq: minutes, time: minutes * minute, feature, severity });

  it("are one thing: the same rule, close to each other", () => {
    // The latest first, as `tw-core` gives them. Another one between two does not part them.
    const groups = grouped([at(50), at(41), at(40, "TW-FIL-001"), at(31), at(20), at(5)]);
    const times = groups.map((group) => group.alerts.map((one) => one.seq));
    expect(times).toEqual([[50, 41, 31], [40], [20], [5]]);
    expect(groups[0]?.latest.seq).toBe(50);
  });

  it("keep their name when one more comes, and are to look at again", () => {
    const before = grouped([at(12), at(10)]);
    const after = grouped([at(14), at(12), at(10)]);
    expect(after[0]?.key).toBe(before[0]?.key);
    const seen = new Set(before.flatMap((group) => group.alerts).map(keyOf));
    expect(before.map((group) => isSeen(group, seen))).toEqual([true]);
    expect(after.map((group) => isSeen(group, seen))).toEqual([false]);
  });

  it("are as serious as the worst of them", () => {
    const groups = grouped([at(12), at(11, "TW-IDN-003", "critical"), at(10)]);
    expect(groups.map((group) => group.severity)).toEqual(["critical"]);
  });
});

describe("the last 24 hours", () => {
  it("leave out what is older, and put the rest at its place", () => {
    const slice = { at: 0, logins: 1, programs: 0, files: 0, network: 0, devices: 0 };
    const hour = 3600_000;
    const now = 100 * hour;
    const at = [now - 25 * hour, now - 24 * hour - 60_000, now - 12 * hour, now].map((time) => ({
      ...slice,
      at: time,
    }));
    const { lanes, place } = lastDay({ ...state, activity: at, alerts: [] }, now);
    const logins = lanes[0];
    expect(logins?.lane).toBe("logins");
    // The second began before, and was not over.
    expect(logins?.busy.map((mark) => place(mark.at))).toEqual([0, 0.5, 1]);
    expect(lanes[1]?.busy).toEqual([]);
  });

  it("show each alert in the lane of what raised it", () => {
    const { lanes } = lastDay(state, FIXTURES_NOW);
    const alerts = lanes.map(({ lane, alerts }) => [lane, alerts.map((shown) => shown.feature)]);
    expect(Object.fromEntries(alerts)).toEqual({
      logins: ["TW-IDN-012"],
      programs: ["TW-EXE-018"],
      files: [],
      network: ["TW-NET-002"],
      devices: ["TW-PHY-015"],
    });
  });
});

/** The rules of Tracewarden, by feature. */
const rules = readdirSync("../rules", { recursive: true, encoding: "utf8" })
  .filter((path) => /TW-[A-Z]+-\d+\.toml$/.test(path))
  .map((path) => {
    const text = readFileSync(`../rules/${path}`, "utf8");
    return {
      feature: /^id = "(.*)"/m.exec(text)?.[1] ?? path,
      category: /^category = "(.*)"/m.exec(text)?.[1],
    };
  });

describe("each rule", () => {
  it("is found", () => expect(rules.length).toBeGreaterThan(28));

  it.each(rules)("$feature has a title in French", ({ feature }) => {
    expect(said.fr.alerts[feature]?.title).toBeTruthy();
    // The rule has the English one.
    expect(said.en.alerts[feature]?.title).toBeUndefined();
  });

  it.each(rules)("$feature is explained in both languages", ({ feature }) => {
    for (const lang of ["en", "fr"] as const) {
      expect(said[lang].alerts[feature]?.what).toMatch(/\.$/);
      expect(said[lang].alerts[feature]?.you).toMatch(/\.$/);
    }
  });

  // As `Topic::of` in crates/tw-core/src/history.rs.
  it.each(rules)("$feature is in the lane of its events", ({ feature, category }) => {
    const lanes: Record<string, string[]> = {
      authentication: ["logins"],
      port: ["network"],
      connection: ["network"],
      process: ["programs"],
      // Those about the firewall are with the network.
      system: ["programs", "network"],
      web_request: ["network"],
      device: ["devices"],
      file: ["programs", "devices", "files"],
      file_change: ["files", "programs"],
      control: ["network"],
      extension: ["programs"],
      skill: ["programs"],
      package: ["programs"],
    };
    expect(lanes[category ?? ""]).toContain(laneOf(feature));
  });
});

it("a feature with several titles has them all", () => {
  const paused = "A program was paused";
  expect(titleIn("fr", "TW-RSP-005", paused)).toBe("Un programme a été mis en pause");
  expect(titleIn("en", "TW-RSP-005", paused)).toBe(paused);
  expect(titleIn("fr", "TW-NEW-001", "Something new")).toBe("Something new");
});

it("an alert says what it is about, without the name of the action", () => {
  const facts = [
    { field: "action", value: "create" },
    { field: "target.port_number", value: "8765" },
    { field: "target.user", value: null },
    { field: "actor.exe", value: "/usr/bin/x" },
  ];
  const text = { port: (n: string) => `port ${n}` } as Parameters<typeof about>[1];
  expect(about(alert({ facts }), text)).toBe("port 8765, /usr/bin/x");
  expect(about(alert({ facts: [], note: "3 lost" }), text)).toBe("3 lost");
  const values = { task_created: "a task was made" } as Record<string, string>;
  const made = alert({ facts: [{ field: "target.what", value: "task_created" }] });
  expect(about(made, { ...text, values })).toBe("a task was made");
  const skill = [
    { field: "target.path", value: "/home/al/.claude/skills/x" },
    { field: "target.trap", value: "hidden_code" },
  ];
  expect(about(alert({ facts: skill }), { ...text, values: { hidden_code: "it hides a program" } })).toBe(
    "/home/al/.claude/skills/x, it hides a program",
  );
  // The number of a user says nothing to them.
  const files = [
    { field: "actor.uid", value: "1000" },
    { field: "actor.exe", value: "/usr/bin/x" },
  ];
  expect(about(alert({ facts: files }), text)).toBe("/usr/bin/x");
  // A site that nobody wrote down takes no room.
  const from = (value: string) => ({ field: "target.downloaded_from", value });
  const exe = { field: "target.exe", value: "/home/al/Downloads/game" };
  expect(about(alert({ facts: [from("unknown"), exe] }), text)).toBe("/home/al/Downloads/game");
  expect(about(alert({ facts: [from("https://a.example/game"), exe] }), text)).toContain("a.example");
});
