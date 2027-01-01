import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Api } from "./api";
import { demo } from "./demo";

beforeEach(() => localStorage.clear());
afterEach(cleanup);

async function open(change: Partial<Api>) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, ...change }} />);
  await user.click(await screen.findByRole("button", { name: /^Alerts/ }));
  return user;
}

it("writes a text to copy, and opens the page only when asked", async () => {
  const report = vi.fn(async () => "rule: TW-FIL-004, high\n");
  const openReports = vi.fn(async () => {});
  const user = await open({ report, openReports });
  expect(report).not.toHaveBeenCalled();
  await user.click(await screen.findByRole("button", { name: "Report a false alarm" }));
  const panel = within(await screen.findByRole("region", { name: "Report a false alarm" }));
  expect(report).toHaveBeenCalledOnce();
  expect(panel.getByText(/^rule: TW-FIL-004, high/)).toBeTruthy();
  expect(panel.getByText(/^Nothing is sent/)).toBeTruthy();
  await user.click(panel.getByRole("button", { name: "Copy" }));
  expect(await navigator.clipboard.readText()).toBe("rule: TW-FIL-004, high\n");
  expect(openReports).not.toHaveBeenCalled();
  await user.click(panel.getByRole("button", { name: "Open the page of GitHub" }));
  expect(openReports).toHaveBeenCalledOnce();
});

it("says why it cannot, with the command that does", async () => {
  const user = await open({ report: () => Promise.reject({ kind: "other", message: "no such alert" }) });
  await user.click(await screen.findByRole("button", { name: "Report a false alarm" }));
  expect((await screen.findByRole("alert")).textContent).toContain("no such alert");
  expect(screen.getByText(/^tracewarden report \d+$/)).toBeTruthy();
});
