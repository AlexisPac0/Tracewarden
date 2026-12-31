import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Api, Story, StoryLine } from "./api";
import { demo, storyAt } from "./demo";

beforeEach(() => localStorage.clear());
afterEach(cleanup);

const KEYS = "A program listens to the keyboard";

async function open(change: Partial<Api> = {}, title = KEYS) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, ...change }} />);
  await user.click(await screen.findByRole("button", { name: /^Alerts/ }));
  await user.click(await screen.findByRole("button", { name: new RegExp(title) }));
  await screen.findByRole("heading", { name: title });
  return user;
}

const section = async () => {
  const heading = await screen.findByRole("heading", { name: "What happened" });
  return within(heading.parentElement as HTMLElement);
};

/** Each line, without its time. */
const lines = (story: Awaited<ReturnType<typeof section>>) =>
  story.getAllByRole("listitem").map((line) => line.lastElementChild?.textContent);

it("tells what happened around an alert, in order", async () => {
  const story = vi.fn(demo.story);
  await open({ story });
  const shown = await section();
  expect(story).toHaveBeenCalledWith(130);
  expect(shown.getByText(/^Opened from/).textContent).toBe(
    "Opened from a terminal /usr/bin/ptyxis › /usr/bin/bash",
  );
  expect(lines(shown)).toEqual([
    "setup.py is started by bashsetup.py",
    "setup.py goes to 203.0.113.7:443, 2 times",
    "keys.py is started by setup.py, the alert is about this one/home/alice/keys.py --quiet",
    "keys.py listens to the keyboard",
    `Tracewarden tells you: ${KEYS}`,
    "a file appeared (nobody saw who did it)/etc/cron.d/keys",
  ]);
  expect(shown.getByText("1 more thing happened")).toBeTruthy();
});

it("says nothing of an alert that has no story", async () => {
  await open({ story: async () => null });
  expect(screen.queryByRole("heading", { name: "What happened" })).toBeNull();
  cleanup();
  await open({ story: () => Promise.reject({ kind: "other", message: "x" }) });
  expect(screen.queryByRole("heading", { name: "What happened" })).toBeNull();
});

it("shows the first lines of a long one, and the rest when it is asked for", async () => {
  const one = storyAt(Date.now()).lines[1] as StoryLine;
  const long: Story = {
    from: [],
    lines: Array.from({ length: 20 }, (_, at) => ({ ...one, which: `203.0.113.${at}:443` })),
    programs_more: 2,
    steps_more: 0,
  };
  const user = await open({ story: async () => long });
  const shown = await section();
  expect(shown.getAllByRole("listitem")).toHaveLength(12);
  await user.click(shown.getByRole("button", { name: "Show everything that happened" }));
  expect(shown.getAllByRole("listitem")).toHaveLength(20);
  expect(shown.getByText("2 more programs started")).toBeTruthy();
});
