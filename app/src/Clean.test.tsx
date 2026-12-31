import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Api, Looked } from "./api";
import { demo } from "./demo";
import found from "./fixtures/clean.json";

beforeEach(() => localStorage.clear());
afterEach(cleanup);

const looked = found as Looked;
const [shortcut, unit, program] = looked.items.map(({ id }) => id) as [string, string, string];
const button = (name: string | RegExp) => screen.findByRole("button", { name });

async function open(change: Partial<Api> = {}) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, ...change }} />);
  await user.click(await button(/^Alerts/));
  await user.click(await button(/A program listens to the keyboard/));
  await user.click(await button("Look for what would start it again"));
  return user;
}

it("shows what would start a program again, and sets aside what is chosen", async () => {
  const setAside = vi.fn(demo.setAside);
  const clean = vi.fn(demo.clean);
  const user = await open({ clean, setAside });
  expect(clean).toHaveBeenCalledExactlyOnceWith(130);
  const list = within(await screen.findByRole("region", { name: "What would start it again" }));
  const boxes = list.getAllByRole<HTMLInputElement>("checkbox");
  // The program itself is only shown.
  expect(boxes.map((box) => box.checked)).toEqual([true, true, false]);
  expect(list.getByText(/the password of an administrator is asked/)).toBeTruthy();
  expect(list.getByText("/home/alice/.bashrc")).toBeTruthy();
  await user.click(boxes[1] as HTMLInputElement);
  await user.click(boxes[2] as HTMLInputElement);
  await user.click(await button("Set 2 aside"));
  expect(setAside).toHaveBeenCalledExactlyOnceWith(130, [shortcut, program]);
  const done = within(await screen.findByRole("status", { name: "Set aside" }));
  expect(done.getByText("/home/alice/keys.py")).toBeTruthy();
  // It can be put back.
  await user.click(await button("My PC now"));
  const aside = within(await screen.findByRole("region", { name: "What was set aside" }));
  const [first] = aside.getAllByRole("button", { name: "Put it back" });
  await user.click(first as HTMLElement);
  expect(aside.getByText(/only if you know what it is/)).toBeTruthy();
  await user.click(aside.getAllByRole("button", { name: "Put it back" })[0] as HTMLElement);
  await vi.waitFor(() => expect(aside.getAllByRole("row")).toHaveLength(2));
});

it("says what was not set aside, and why", async () => {
  const user = await open({
    setAside: async () => [
      { id: shortcut, kind: "file", place: "/a", failed: null },
      { id: unit, kind: "unit", place: "/b", failed: "declined" },
    ],
  });
  await user.click(await button("Set 2 aside"));
  const done = within(await screen.findByRole("status", { name: "Set aside" }));
  expect(done.getByText(/^Not set aside/).textContent).toBe(
    "Not set aside: /b (an administrator did not agree)",
  );
});

it("says when nothing starts it again", async () => {
  await open({ clean: async () => ({ ...looked, items: [], changed: [] }) });
  expect(await screen.findByText(/^Nothing: I looked at 3 things/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: /aside/ })).toBeNull();
});

it("says what went wrong", async () => {
  await open({ clean: () => Promise.reject({ kind: "other", message: "there is no story" }) });
  expect((await screen.findByRole("alert")).textContent).toContain("there is no story");
});
