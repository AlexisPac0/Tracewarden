import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Api, Decoys } from "./api";
import { demo } from "./demo";

beforeEach(() => localStorage.clear());
afterEach(cleanup);

const none: Decoys = { list: [], taken: [], failed: [] };
const one: Decoys = {
  ...none,
  list: [{ kind: "wallet", path: "/home/alice/Documents/wallet private key.txt" }],
};

async function open(change: Partial<Api> = {}) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, ...change }} />);
  await user.click(await screen.findByRole("button", { name: "My PC now" }));
  const panel = within(await screen.findByRole("region", { name: "Decoys" }));
  return { user, panel };
}

it("says what they are for, puts them, and takes them away", async () => {
  const { user, panel } = await open();
  expect(panel.getByText(/No honest program has a reason to read them/)).toBeTruthy();
  expect(panel.queryByRole("button", { name: "Remove the decoys" })).toBeNull();
  await user.click(panel.getByRole("button", { name: "Put the decoys" }));
  expect(await panel.findByText("/home/alice/Downloads/rootkey.csv")).toBeTruthy();
  expect(panel.getAllByRole("rowheader")).toHaveLength(3);
  // All of them are there.
  expect(panel.queryByRole("button", { name: /^Put/ })).toBeNull();
  await user.click(panel.getByRole("button", { name: "Remove the decoys" }));
  expect(await panel.findByRole("button", { name: "Put the decoys" })).toBeTruthy();
});

it("says which file of the user was in the way, and what could not be written", async () => {
  const putDecoys = vi.fn(async () => ({
    ...one,
    taken: ["/home/alice/Documents/passwords.txt"],
    failed: [{ path: "/home/alice/Downloads/rootkey.csv", why: "No space left on device" }],
  }));
  const { user, panel } = await open({ decoys: async () => none, putDecoys });
  await user.click(panel.getByRole("button", { name: "Put the decoys" }));
  expect(await panel.findByText(/passwords.txt is a file of yours, and was left alone/)).toBeTruthy();
  expect(panel.getByText(/rootkey.csv: No space left on device/)).toBeTruthy();
  expect(panel.getByRole("rowheader", { name: "The key of a wallet" })).toBeTruthy();
  await user.click(panel.getByRole("button", { name: "Put those that are missing" }));
  expect(putDecoys).toHaveBeenCalledTimes(2);
});

it("reads them when the screen opens, and not all the time", async () => {
  const decoys = vi.fn(async () => one);
  const { user } = await open({ decoys });
  expect(decoys).toHaveBeenCalledOnce();
  await user.click(screen.getByRole("button", { name: /^Alerts/ }));
  await user.click(screen.getByRole("button", { name: "My PC now" }));
  await screen.findByRole("region", { name: "Decoys" });
  expect(decoys).toHaveBeenCalledTimes(2);
});

it("says why it could not look, and keeps what it knew", async () => {
  const message = "nothing says where your home is";
  const lost = () => Promise.reject({ kind: "other", message });
  const { panel } = await open({ decoys: lost });
  expect(await panel.findByText(message)).toBeTruthy();
  cleanup();
  const { user, panel: known } = await open({ decoys: async () => one, removeDecoys: lost });
  await user.click(known.getByRole("button", { name: "Remove the decoys" }));
  expect(await known.findByText(message)).toBeTruthy();
  expect(known.getAllByRole("rowheader")).toHaveLength(1);
});
