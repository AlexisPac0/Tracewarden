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
  expect(list.getAllByRole("button")).toHaveLength(2);
  await user.click(list.getByRole("button", { name: "Let it go on" }));
  expect(resume).toHaveBeenCalledExactlyOnceWith(4242);
  await user.click(list.getByRole("button", { name: "End the program" }));
  expect(end).toHaveBeenCalledExactlyOnceWith(4242);
});

it("lets a program in that was kept out", async () => {
  const letIn = vi.fn(async () => {});
  const program = "C:\\Users\\al\\x.exe";
  const { user, list } = await stopped({ ...withState({ stopped: [], kept_out: [program] }), letIn });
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
});
