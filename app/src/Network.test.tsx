import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Api, State } from "./api";
import { demo, stateAt } from "./demo";

beforeEach(() => localStorage.clear());
afterEach(cleanup);

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const withState = (change: Partial<State>): Partial<Api> => ({
  state: async () => ({ ...stateAt(Date.now()), ...change }),
});
const open = (change: Partial<Api> = {}) => {
  render(<App api={{ ...demo, ...change }} />);
  return userEvent.setup();
};
const isCut = (since: number | null = Date.now()) => withState({ network: { state: "cut", since } });

it("cuts the network in two clicks, from any screen", async () => {
  const cutNetwork = vi.fn(async () => {});
  const user = open({ cutNetwork });
  await user.click(await button("Sheets to learn"));
  await user.click(await button("Cut the network"));
  expect(screen.getByText(/your local network included/)).toBeTruthy();
  expect(cutNetwork).not.toHaveBeenCalled();
  await user.click(await button("Cancel"));
  await user.click(await button("Cut the network"));
  await user.click(await button("Cut it now"));
  expect(cutNetwork).toHaveBeenCalledOnce();
  // Once it is back, nothing is half asked.
  expect(await button("Cut the network")).toBeTruthy();
});

it("says why it could not, and what does the same", async () => {
  const cutNetwork = () => Promise.reject({ kind: "other", message: "nftables is not installed" });
  const user = open({ cutNetwork });
  await user.click(await button("Cut the network"));
  await user.click(await button("Cut it now"));
  expect(await screen.findByText("nftables is not installed")).toBeTruthy();
  expect(screen.getByText("tracewarden internet off")).toBeTruthy();
});

it("says on every screen that it is cut, and gives it back", async () => {
  const giveNetworkBack = vi.fn(async () => {});
  const user = open({ ...isCut(), giveNetworkBack });
  const banner = within(await screen.findByRole("region", { name: "The network is cut on this PC" }));
  expect(banner.getByText(/^Since today/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Cut the network" })).toBeNull();
  await user.click(banner.getByRole("button", { name: "What to do now" }));
  expect(await screen.findByRole("heading", { name: "The network is cut", level: 1 })).toBeTruthy();
  await user.click(await button("Give it back"));
  expect(giveNetworkBack).toHaveBeenCalledOnce();
});

it("stays cut when nobody gives the password", async () => {
  const user = open({
    ...isCut(null),
    giveNetworkBack: () => Promise.reject({ kind: "declined", message: "" }),
  });
  await user.click(await button("Give it back"));
  expect(await screen.findByText("Nothing changed: the password was not given.")).toBeTruthy();
});

it("has no button with a tw-core that cannot", async () => {
  open(withState({ network: { state: "", since: null } }));
  await button("My PC now");
  expect(screen.queryByRole("button", { name: "Cut the network" })).toBeNull();
});

const stopped = async (change: Partial<Api> = {}) => {
  const user = open(change);
  await user.click(await button("My PC now"));
  return { user, list: within(await screen.findByRole("region", { name: "What was stopped" })) };
};

it("lets a program that is paused go on, or ends it", async () => {
  const [resume, end] = [vi.fn(async () => {}), vi.fn(async () => {})];
  const { user, list } = await stopped({ resume, end });
  expect(list.getByText("/home/alice/Downloads/game")).toBeTruthy();
  expect(list.getByText(/Paused, 1 connection closed/)).toBeTruthy();
  // The one of a simulation is only told.
  expect(list.getByText("Would have been paused")).toBeTruthy();
  const row = within(list.getByText("/home/alice/Downloads/game").closest("tr") as HTMLElement);
  await user.click(row.getByRole("button", { name: "Let it go on" }));
  expect(resume).toHaveBeenCalledExactlyOnceWith(4242);
  await user.click(row.getByRole("button", { name: "End the program" }));
  expect(end).toHaveBeenCalledExactlyOnceWith(4242);
});

it("has one row for a tool that controls this machine, and never lets it go on without a yes", async () => {
  const [allowTool, end] = [vi.fn(async () => {}), vi.fn(async (_: number) => {})];
  const { user, list } = await stopped({ allowTool, end });
  const row = within(list.getByText("AnyDesk").closest("tr") as HTMLElement);
  expect(row.getByText("Lets someone control this PC")).toBeTruthy();
  expect(row.getByText("Paused, 3 connections closed")).toBeTruthy();
  expect(row.queryByRole("button", { name: "Let it go on" })).toBeNull();
  await user.click(row.getByRole("button", { name: "End the program" }));
  expect(end.mock.calls).toEqual([[5120], [5118]]);
  await user.click(row.getByRole("button", { name: "Allow AnyDesk" }));
  const asks = within(list.getByRole("region", { name: "Allow AnyDesk" }));
  expect(asks.getByText(/Say no, and hang up/)).toBeTruthy();
  expect(allowTool).not.toHaveBeenCalled();
  await user.click(asks.getByRole("button", { name: "Yes, allow it" }));
  expect(allowTool).toHaveBeenCalledExactlyOnceWith("AnyDesk");
});

it("allows a tool that Windows keeps out", async () => {
  const kept_out = [{ program: "C:\\Users\\al\\Downloads\\help.exe", tool: "AnyDesk", named: false }];
  const allowTool = vi.fn(async () => {});
  const { user, list } = await stopped({ ...withState({ stopped: [], kept_out }), allowTool });
  expect(list.getByText("Kept out of the network")).toBeTruthy();
  expect(list.queryByRole("button", { name: "Let it in again" })).toBeNull();
  await user.click(list.getByRole("button", { name: "Allow AnyDesk" }));
  await user.click(list.getByRole("button", { name: "Yes, allow it" }));
  expect(allowTool).toHaveBeenCalledExactlyOnceWith("AnyDesk");
});

it("lets a program in that was kept out", async () => {
  const letIn = vi.fn(async () => {});
  const program = "C:\\Users\\al\\x.exe";
  const { user, list } = await stopped({
    ...withState({ stopped: [], kept_out: [{ program, tool: null, named: false }] }),
    letIn,
  });
  await user.click(list.getByRole("button", { name: "Let it in again" }));
  expect(letIn).toHaveBeenCalledExactlyOnceWith(program);
});

it("says nothing of it when nothing was stopped", async () => {
  const user = open(withState({ stopped: [] }));
  await user.click(await button("My PC now"));
  await screen.findByRole("region", { name: "What you said is normal" });
  expect(screen.queryByRole("region", { name: "What was stopped" })).toBeNull();
});

it("says it all in French", async () => {
  localStorage.setItem("language", "fr");
  const user = open(isCut());
  expect(await button("Remettre Internet")).toBeTruthy();
  await user.click(await button("Mon PC en ce moment"));
  const list = within(await screen.findByRole("region", { name: "Ce qui a été arrêté" }));
  expect(list.getByText(/Mis en pause, 1 connexion fermée/)).toBeTruthy();
  expect(list.getByText("Aurait été mis en pause (simulation)")).toBeTruthy();
  await user.click(list.getByRole("button", { name: "Autoriser AnyDesk" }));
  expect(list.getByText(/Dis non, et raccroche/)).toBeTruthy();
});
