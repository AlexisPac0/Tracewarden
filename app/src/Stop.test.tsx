import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Alert, Api, Process, State, StoppedNow } from "./api";
import { demo, stateAt } from "./demo";

beforeEach(() => localStorage.clear());
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const KEYS = "A program listens to the keyboard";
const button = (name: string | RegExp) => screen.findByRole("button", { name });

/** The state of the demonstration, where the process of the alert on the keyboard is changed. */
const withProcess = (change: Partial<Process>, more: Partial<State> = {}): State => {
  const state = stateAt(Date.now());
  const changed = (alert: Alert) =>
    alert.process && alert.seq === 130 ? { ...alert, process: { ...alert.process, ...change } } : alert;
  return { ...state, alerts: state.alerts.map(changed), ...more };
};

const result = (change: Partial<StoppedNow>): StoppedNow => ({
  state: "paused",
  pid: 4100,
  program: "/usr/bin/python3.14",
  others: 0,
  left: 0,
  closed: 0,
  shut_out: false,
  ...change,
});

async function open(change: Partial<Api> = {}, title = KEYS) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, ...change }} />);
  await user.click(await button(/^Alerts/));
  await user.click(await button(new RegExp(title)));
  await screen.findByRole("heading", { name: title });
  return user;
}

it("stops the program at once on Linux, and only gives the number of the alert", async () => {
  const stop = vi.fn(async () => result({ others: 2 }));
  const user = await open({ stop });
  await user.click(await button("Stop this program"));
  expect(stop).toHaveBeenCalledExactlyOnceWith(130);
  const done = within(await screen.findByRole("status", { name: "What was done" }));
  expect(done.getByText("It is paused").parentElement?.textContent).toBe(
    "It is paused, with 2 programs that it started. It does nothing more, and loses nothing.",
  );
  // The alert is still to look at: stopping it is only the first step.
  expect(await button("Mark as seen")).toBeTruthy();
  await user.click(done.getByRole("button", { name: "What to do next" }));
  expect(await screen.findByRole("heading", { name: "A program that you had stopped" })).toBeTruthy();
});

it("lets it go on, or ends it for good", async () => {
  const resume = vi.fn(async () => {});
  const user = await open({ resume });
  await user.click(await button("Stop this program"));
  await user.click(await button("Let it go on"));
  expect(resume).toHaveBeenCalledExactlyOnceWith(4100);
  expect(await screen.findByText("It goes on.")).toBeTruthy();
  cleanup();
  const end = vi.fn(async () => {});
  await open({ end });
  await user.click(await button("Stop this program"));
  await user.click(await button("End the program"));
  expect(end).toHaveBeenCalledExactlyOnceWith(4100);
  expect(await screen.findByText("It is ended for good.")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Let it go on" })).toBeNull();
});

it("asks first on Windows, where what is not saved is lost", async () => {
  vi.stubGlobal("navigator", { userAgent: "Windows NT 10.0", languages: ["en"] });
  const stop = vi.fn(async () => result({ state: "ended", shut_out: true }));
  const user = await open({ stop });
  await user.click(await button("Stop this program"));
  expect(stop).not.toHaveBeenCalled();
  const asks = within(screen.getByRole("region", { name: "Stop this program" }));
  expect(asks.getByText(/what it did not save is lost/)).toBeTruthy();
  expect(asks.getByText("/usr/bin/python3.14")).toBeTruthy();
  await user.click(asks.getByRole("button", { name: "Cancel" }));
  expect(stop).not.toHaveBeenCalled();
  await user.click(await button("Stop this program"));
  await user.click(await button("Stop it now"));
  expect(stop).toHaveBeenCalledExactlyOnceWith(130);
  const done = within(await screen.findByRole("status", { name: "What was done" }));
  expect(done.getByText(/It may not go to the network any more: you can let it in/)).toBeTruthy();
  expect(done.queryByRole("button", { name: "Let it go on" })).toBeNull();
});

it.each([
  ["system", /It is a service of the system/],
  ["gone", /It was over already/],
  ["desktop", /a part of the desktop/],
  ["no_actor", /does not answer/],
] as const)("says why nothing was stopped: %s", async (state, says) => {
  const user = await open({ stop: async () => result({ state }) });
  await user.click(await button("Stop this program"));
  expect(await screen.findByText(says)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Let it go on" })).toBeNull();
});

it.each([
  ["declined", "Nothing changed: the password was not given.", false],
  ["other", "no agent", true],
] as const)("can be tried again when it is %s", async (kind, says, terminal) => {
  const user = await open({ stop: () => Promise.reject({ kind, message: "no agent" }) });
  await user.click(await button("Stop this program"));
  expect(await screen.findByText(says)).toBeTruthy();
  expect(screen.queryByText("sudo tracewarden stop 130") !== null).toBe(terminal);
  expect(await button("Stop this program")).toBeTruthy();
});

it("says what goes on because it belongs to someone else", async () => {
  const user = await open({ stop: async () => result({ left: 1 }) });
  await user.click(await button("Stop this program"));
  expect(await screen.findByText(/^1 program that it started goes on, as it belongs/)).toBeTruthy();
});

it("has no button for what is over, or when nobody knows who did it", async () => {
  await open({}, "A new program lets others connect to this machine");
  expect(await screen.findByText("This program is over: there is nothing left to stop.")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Stop this program" })).toBeNull();
  cleanup();
  await open({}, "A way to become root was left on this machine");
  expect(screen.queryByRole("button", { name: "Stop this program" })).toBeNull();
});

it("remembers what was stopped from this alert", async () => {
  const paused = {
    time: Date.now() - 60_000,
    pid: 4100,
    program: "/usr/bin/python3.14",
    role: "named",
    tool: null,
    outcome: "paused",
    closed: 0,
    paused: true,
    alert: 130,
    others: 1,
  };
  await open({ state: async () => withProcess({}, { stopped: [paused] }) });
  const done = within(await screen.findByRole("status", { name: "What was done" }));
  expect(done.getByText("It is paused").parentElement?.textContent).toMatch(
    /^It is paused, .+, with 1 program that it started\./,
  );
  expect(done.getByRole("button", { name: "Let it go on" })).toBeTruthy();
});

it("shows it among what was stopped, with what it started", async () => {
  const user = userEvent.setup();
  render(<App api={demo} />);
  await user.click(await button("My PC now"));
  const list = within(await screen.findByRole("region", { name: "What was stopped" }));
  const row = list.getByText("/home/alice/.cache/kworker").closest("tr") as HTMLElement;
  expect(within(row).getByText("You had it stopped", { exact: false })).toBeTruthy();
  expect(row.textContent).toContain("Paused, with 2 programs that it started, 1 connection closed");
});

it("gives each program of a group its button, and only counts those that are over", async () => {
  const state = withProcess({});
  const keys = state.alerts.find(({ seq }) => seq === 130) as Alert;
  const other = (seq: number, process: Process) => ({ ...keys, seq, time: keys.time - seq, process });
  const alerts = [
    keys,
    other(131, { pid: 4200, program: "/home/alice/macro", there: true }),
    other(132, { pid: 4201, program: "/home/alice/old/macro", there: true }),
    other(133, { pid: 4202, program: "/usr/bin/xev", there: false }),
    other(134, { pid: 4203, program: null, there: false }),
  ];
  const stop = vi.fn(async () => result({ pid: 4201 }));
  const user = await open({ stop, state: async () => ({ ...state, alerts }) });
  expect(await button("Stop python3.14")).toBeTruthy();
  expect(await button("Stop macro (4200)")).toBeTruthy();
  await user.click(await button("Stop macro (4201)"));
  expect(stop).toHaveBeenCalledExactlyOnceWith(132);
  expect(await screen.findByText("It is paused")).toBeTruthy();
  expect(screen.getByText("2 other programs are over.")).toBeTruthy();
});
