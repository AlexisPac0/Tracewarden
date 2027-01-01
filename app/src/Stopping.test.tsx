import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Api, State, Threat } from "./api";
import { demo, stateAt } from "./demo";

const agent = navigator.userAgent;
const on = (name: string) =>
  Object.defineProperty(navigator, "userAgent", { value: name, configurable: true });

beforeEach(() => localStorage.clear());
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  on(agent);
});

const tried = (threat: Threat["threat"], quiet_days: number, more: Partial<Threat> = {}): Threat => ({
  threat,
  mode: "simulate",
  is_written: false,
  real_since: null,
  trial: { quiet_days, advised: 14, would: 0, last: null },
  ...more,
});

const real = (threat: Threat["threat"]) =>
  tried(threat, 0, { mode: "pause", real_since: Date.now(), trial: null });

const withThese =
  (threats: Threat[], more: Partial<State["stopping"]> = {}) =>
  async () => ({
    ...stateAt(Date.now()),
    stopping: { threats, connected: true, trouble: "", ...more },
  });

async function open(change: Partial<Api>) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, ...change }} />);
  await user.click(await screen.findByRole("button", { name: "My PC now" }));
  const panel = within(await screen.findByRole("region", { name: "What is stopped by itself" }));
  return { user, panel };
}

it("says how it is for each, and what would have been stopped by mistake", async () => {
  // At noon, what was done some hours ago is of the day before: in the evening it would not be.
  const noon = new Date().setHours(12, 0, 0, 0);
  vi.useFakeTimers({ toFake: ["Date"], now: noon });
  const { panel } = await open({ state: async () => stateAt(noon) });
  const [files, passwords] = panel.getAllByRole("row");
  expect(files?.textContent).toContain("Only told: nothing is stopped");
  expect(files?.textContent).toContain("1 day without a mistake so far. 14 are advised");
  expect(files?.textContent).toMatch(/It would have stopped bash, yesterday.*say that it is normal/);
  expect(passwords?.textContent).toMatch(/Stopped for real, since yesterday/);
});

it("asks first, and warns when it was not tried for long", async () => {
  const chooseStopping = vi.fn(async () => {});
  const state = withThese([tried("ransomware", 3), tried("theft", 14)]);
  const { user, panel } = await open({ state, chooseStopping });
  await user.click(panel.getByRole("button", { name: "Stop them for real" }));
  expect(panel.getByText(/a button on this page has it go on/)).toBeTruthy();
  expect(panel.getByText(/It was not tried for long/)).toBeTruthy();
  await user.click(panel.getByRole("button", { name: "Cancel" }));
  expect(chooseStopping).not.toHaveBeenCalled();
  await user.click(panel.getByRole("button", { name: "Stop them for real" }));
  await user.click(panel.getByRole("button", { name: "Yes, stop them" }));
  expect(chooseStopping).toHaveBeenCalledExactlyOnceWith(["ransomware", "theft"], true);
  expect(panel.queryByRole("button", { name: "Yes, stop them" })).toBeNull();
});

it("goes back to being told, for those that are stopped", async () => {
  const chooseStopping = vi.fn(async () => {
    throw { kind: "other", message: "no agent" };
  });
  const state = withThese([real("ransomware"), tried("theft", 2)]);
  const { user, panel } = await open({ state, chooseStopping });
  await user.click(panel.getByRole("button", { name: "Only tell me" }));
  expect(chooseStopping).toHaveBeenCalledExactlyOnceWith(["ransomware"], false);
  expect(await panel.findByText("sudo tracewarden stopping simulate")).toBeTruthy();
});

it("leaves to the configuration what is written there", async () => {
  const off = tried("theft", 0, { mode: "off", is_written: true, trial: null });
  const { panel } = await open({ state: withThese([tried("ransomware", 20, { is_written: true }), off]) });
  expect(panel.getAllByText(/written in config.toml/)).toHaveLength(2);
  expect(panel.queryByRole("button")).toBeNull();
});

it("says when nothing can be stopped", async () => {
  const more = { connected: false, trouble: "others than root can write it" };
  const { panel } = await open({ state: withThese([tried("ransomware", 20)], more) });
  expect(panel.getByText(/does not answer: nothing can be stopped/)).toBeTruthy();
  expect(panel.getByText("others than root can write it")).toBeTruthy();
});

it("is not there with an older tw-core", async () => {
  const user = userEvent.setup();
  render(<App api={{ ...demo, state: withThese([]) }} />);
  await user.click(await screen.findByRole("button", { name: "My PC now" }));
  await screen.findByRole("region", { name: "Decoys" });
  expect(screen.queryByRole("region", { name: "What is stopped by itself" })).toBeNull();
});

it("is proposed on the first page once it was tried for long enough", async () => {
  const user = userEvent.setup();
  render(<App api={{ ...demo, state: withThese([tried("ransomware", 16), tried("theft", 14)]) }} />);
  const said = await screen.findByText(/^For 14 days, nothing of yours/);
  expect(said).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "See and choose" }));
  const panel = within(await screen.findByRole("region", { name: "What is stopped by itself" }));
  await user.click(panel.getByRole("button", { name: "Stop them for real" }));
  expect(panel.queryByText(/It was not tried for long/)).toBeNull();
});

it("is not proposed too early, nor when nobody could stop anything", async () => {
  for (const state of [
    withThese([tried("ransomware", 13), real("theft")]),
    withThese([tried("ransomware", 20)], { connected: false }),
    withThese([tried("ransomware", 20, { is_written: true })]),
  ]) {
    render(<App api={{ ...demo, state }} />);
    await screen.findByRole("region", { name: "Now" });
    expect(screen.queryByRole("button", { name: "See and choose" })).toBeNull();
    cleanup();
  }
});

it("says on Windows what is lost", async () => {
  on("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
  const { user, panel } = await open({ state: withThese([tried("ransomware", 14)]) });
  await user.click(panel.getByRole("button", { name: "Stop them for real" }));
  expect(panel.getByText(/what it had not saved is lost/)).toBeTruthy();
});
