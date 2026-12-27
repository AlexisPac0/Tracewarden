import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { CaptureUser, Machine, Port, Profile } from "./api";
import { checks } from "./checks.fr";
import { demo } from "./demo";
import names from "./fixtures/checks.json";
import ofWindows from "./fixtures/checks.windows.json";

beforeEach(() => localStorage.clear());
afterEach(cleanup);

async function open(change: Partial<Machine> = {}) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, machine: async () => ({ ...(await demo.machine()), ...change }) }} />);
  await user.click(await screen.findByRole("button", { name: "My PC now" }));
  await screen.findByRole("heading", { name: "My PC now", level: 1 });
  return user;
}

const user = (device: CaptureUser["device"], expected: boolean) => ({
  device,
  program: "/usr/bin/ffmpeg",
  script: null,
  expected,
  refused: expected ? null : "tool",
});

it("says who films, and that nobody listens", async () => {
  await open();
  expect(await screen.findByText("firefox is filming")).toBeTruthy();
  expect(screen.getByText("expected")).toBeTruthy();
  expect(screen.getByText("Nobody is listening")).toBeTruthy();
});

it("stands out when a program is not expected", async () => {
  await open({ capture: { Ok: { users: [user("microphone", false)], partial: false } } });
  const who = await screen.findByText("ffmpeg is listening");
  expect(who.closest(".eye-odd")).toBeTruthy();
});

it("says who records the screen, where it is known", async () => {
  await open({ capture: { Ok: { users: [user("screen", false)], partial: false } } });
  const who = await screen.findByText("ffmpeg is recording");
  expect(who.closest(".eye-odd")).toBeTruthy();
  expect(screen.getByRole("region", { name: "Webcam, microphone, screen" })).toBeTruthy();
  cleanup();
  vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
  await open();
  expect(await screen.findByText("Nobody is listening")).toBeTruthy();
  expect(screen.queryByText("Nobody is recording")).toBeNull();
  vi.restoreAllMocks();
});

it("never says that nobody listens when PipeWire is silent", async () => {
  await open({ capture: { Ok: { users: [], partial: true } } });
  expect(await screen.findByText(/PipeWire did not answer/)).toBeTruthy();
  expect(screen.queryByText("Nobody is listening")).toBeNull();
  expect(screen.queryByText("Nobody is filming")).toBeNull();
});

it("puts first what the network can reach, and one line for IPv4 and IPv6", async () => {
  const port = (number: number, local: boolean): Port => ({
    port: number,
    protocol: "tcp",
    local,
    program: "x",
  });
  await open({ ports: { Ok: [port(80, true), port(9000, false), port(9000, false)] } });
  const cell = await screen.findByText("9000");
  const rows = within(cell.closest("tbody") as HTMLElement).getAllByRole("row");
  expect(rows.map((row) => row.textContent)).toEqual(["x9000The whole network", "x80This PC only"]);
  expect(screen.queryByText("sudo tracewarden ports")).toBeNull();
});

it("says why something is not known", async () => {
  await open({ ports: { Err: "cannot read /proc/net/tcp" }, capture: { Err: "no rule" } });
  expect(await screen.findByText("cannot read /proc/net/tcp")).toBeTruthy();
  expect(screen.getByText("no rule")).toBeTruthy();
});

it("tells what is to fix, and how", async () => {
  await open();
  expect(await screen.findByText("2 checks are good, 1 to fix.")).toBeTruthy();
  expect(screen.getByText("sudo tracewarden audit")).toBeTruthy();
  expect(screen.getByText("A firewall starts with the machine")).toBeTruthy();
  expect(screen.getByText("sudo systemctl enable --now firewalld")).toBeTruthy();
});

it("has each check in French, and no other", () => {
  expect(Object.keys(checks).sort()).toEqual([...new Set([...names, ...ofWindows])].sort());
});

const change = { feature: "TW-NET-002", title: "t", from: "medium", to: "high", own: false } as const;

async function openAs(profile: Profile) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, state: async () => ({ ...(await demo.state()), profile }) }} />);
  await screen.findByRole("heading", { level: 1 });
  return user;
}

it("says what this machine is, and how to say something else", async () => {
  const user = await openAs({ name: "server", changes: [change], changes_more: 2 });
  expect(screen.getByRole("heading", { level: 1 }).textContent).toContain("Your server is watched.");
  await user.click(screen.getByRole("button", { name: "My PC now" }));
  const chosen = screen.getByText("This machine").closest("li");
  expect(chosen?.textContent).toContain("A server");
  expect(chosen?.getAttribute("aria-current")).toBe("true");
  // Only for the two others.
  expect(screen.getAllByText("To choose it")).toHaveLength(2);
  expect(screen.getByText(/tracewarden profile lab --set/)).toBeTruthy();
  const row = screen.getByRole("rowheader", { name: "t" }).closest("tr");
  expect(row?.textContent).toBe("tMediumHigh");
  expect(screen.getByText("3 alerts are more or less serious here")).toBeTruthy();
  expect(screen.getByText("and 2 more")).toBeTruthy();
});

it("says which alerts the owner changed, in French too", async () => {
  const user = await openAs({ name: "pc", changes: [{ ...change, own: true }], changes_more: 0 });
  await user.click(screen.getByRole("button", { name: "Français" }));
  await user.click(screen.getByRole("button", { name: "Mon PC en ce moment" }));
  expect(screen.getByText("Un nouveau programme accepte des connexions")).toBeTruthy();
  expect(screen.getByText("tu l’as choisi")).toBeTruthy();
  expect(screen.getByText("1 alerte est plus ou moins grave ici")).toBeTruthy();
});

it("shows no profile when tw-core is too old to have one", async () => {
  const user = await openAs({ name: "", changes: [], changes_more: 0 });
  expect(screen.getByRole("heading", { level: 1 }).textContent).toContain("Your PC is watched.");
  await user.click(screen.getByRole("button", { name: "My PC now" }));
  expect(screen.queryByText("What this machine is")).toBeNull();
});
