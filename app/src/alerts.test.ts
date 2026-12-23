import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { about, keyOf, laneOf, lastDay, toLookAt } from "./alerts";
import type { Alert } from "./api";
import { FIXTURES_NOW, stateAt } from "./demo";
import { titles } from "./titles.fr";
import { words } from "./words";

const state = stateAt(FIXTURES_NOW);
const alert = (change: Partial<Alert>): Alert => ({ ...(state.alerts[0] as Alert), ...change });

describe("what deserves a look", () => {
  it("is medium or more, and not seen yet", () => {
    const alerts = (["info", "low", "medium", "high", "critical"] as const).map((severity, seq) =>
      alert({ severity, seq }),
    );
    const seen = new Set([keyOf(alerts[3] as Alert)]);
    expect(toLookAt(alerts, seen).map((left) => left.severity)).toEqual(["medium", "critical"]);
  });

  it("knows an alert by its number and its time: a new journal starts again at 1", () => {
    expect(keyOf(alert({ time: 1 }))).not.toBe(keyOf(alert({ time: 2 })));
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
      devices: [],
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
    expect(titles[feature]).toBeTruthy();
  });

  it.each(rules)("$feature is explained in both languages", ({ feature }) => {
    for (const lang of ["en", "fr"] as const) {
      expect(words[feature]?.[lang].what).toMatch(/\.$/);
      expect(words[feature]?.[lang].you).toMatch(/\.$/);
    }
  });

  // As `Topic::of` in crates/tw-core/src/history.rs.
  it.each(rules)("$feature is in the lane of its events", ({ feature, category }) => {
    const lanes: Record<string, string[]> = {
      authentication: ["logins"],
      port: ["network"],
      web_request: ["network"],
      device: ["devices"],
      file: ["programs", "devices"],
      file_change: ["files", "programs"],
    };
    expect(lanes[category ?? ""]).toContain(laneOf(feature));
  });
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
});
