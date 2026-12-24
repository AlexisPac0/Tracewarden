import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it } from "vitest";
import { App } from "./App";
import type { Machine, Port } from "./api";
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

const user = (device: "camera" | "microphone", expected: boolean) => ({
  device,
  program: "/usr/bin/ffmpeg",
  expected,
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
