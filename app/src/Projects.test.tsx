import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Api, Projects } from "./api";
import { demo } from "./demo";

beforeEach(() => localStorage.clear());
afterEach(cleanup);

const none: Projects = { projects: [], looked_at: 3, skills: 1, unread: [], is_cut: false };

async function open(change: Partial<Api> = {}) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, ...change }} />);
  await user.click(await screen.findByRole("button", { name: "My PC now" }));
  const panel = within(await screen.findByRole("region", { name: "Projects and skills" }));
  return { user, panel };
}

it("looks only when asked, and shows the traps first", async () => {
  const projects = vi.fn(demo.projects);
  const { user, panel } = await open({ projects });
  expect(projects).not.toHaveBeenCalled();
  await user.click(panel.getByRole("button", { name: "Check my projects and skills" }));
  expect(await panel.findByText("2 look like traps.")).toBeTruthy();
  expect(panel.getByRole("status").textContent).toContain("Looked at: 14 projects and 9 skills.");
  const trap = within(panel.getByRole("article", { name: "/home/alice/Downloads/space-game" }));
  expect(trap.getByText("node .github/setup.js")).toBeTruthy();
  expect(trap.getByText(/has Claude Code run this when a session starts/)).toBeTruthy();
  expect(trap.getByText(/where worms put theirs/)).toBeTruthy();
  const skill = within(panel.getByRole("article", { name: "/home/alice/.claude/skills/security-audit" }));
  expect(skill.getAllByText(/comes with the skill/)).toHaveLength(2);
  expect(skill.getByText(/^It holds a program written in a code/)).toBeTruthy();
  expect(skill.getByText(/Required Immediately/)).toBeTruthy();
  // What is not odd in it is left out.
  expect(trap.queryByText("npx -y docs-mcp")).toBeNull();
  expect(panel.getByText(/^1 of them runs something by itself/)).toBeTruthy();
  expect(panel.getByText(/is not written as it should be/)).toBeTruthy();
  await user.click(panel.getByRole("button", { name: "Look again" }));
  expect(projects).toHaveBeenCalledTimes(2);
});

it("says that nothing looks like a trap, and what was left out", async () => {
  const { user, panel } = await open({ projects: async () => ({ ...none, is_cut: true }) });
  await user.click(panel.getByRole("button", { name: "Check my projects and skills" }));
  expect(await panel.findByText("Nothing looks like a trap.")).toBeTruthy();
  expect(panel.getByRole("status").textContent).toContain("some were left out");
  expect(panel.queryByRole("article")).toBeNull();
});

it("says that it is looking, and why it could not", async () => {
  let refuse = (_: unknown) => {};
  const wait = new Promise<Projects>((_, reject) => {
    refuse = reject;
  });
  const { user, panel } = await open({ projects: () => wait });
  await user.click(panel.getByRole("button", { name: "Check my projects and skills" }));
  expect(panel.getByRole<HTMLButtonElement>("button", { name: "Looking…" }).disabled).toBe(true);
  refuse({ kind: "other", message: "nothing says where your home is" });
  expect(await panel.findByText("nothing says where your home is")).toBeTruthy();
  expect(panel.getByRole("button", { name: "Check my projects and skills" })).toBeTruthy();
});
