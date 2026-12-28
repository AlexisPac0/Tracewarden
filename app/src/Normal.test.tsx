import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Alert, Api, Normal, State } from "./api";
import { demo, stateAt } from "./demo";

beforeEach(() => localStorage.clear());
afterEach(cleanup);

const KEYS = "A program listens to the keyboard";
const button = (name: string | RegExp) => screen.findByRole("button", { name });

/** The state of the demonstration, where the alert on the keyboard is changed. */
const withKeys = (change: Partial<Normal>, more: Partial<State> = {}): State => {
  const state = stateAt(Date.now());
  const changed = (alert: Alert) =>
    alert.normal ? { ...alert, normal: { ...alert.normal, ...change } } : alert;
  return { ...state, alerts: state.alerts.map(changed), ...more };
};

async function openKeys(change: Partial<Api> = {}) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, ...change }} />);
  await user.click(await button(new RegExp(KEYS)));
  await screen.findByRole("heading", { name: KEYS });
  return user;
}

it("says what is about to be approved, then only gives the number of the alert", async () => {
  const approve = vi.fn(async () => {});
  const user = await openKeys({ approve });
  await user.click(await button("It is normal"));
  const asks = within(screen.getByRole("region", { name: "Not to be told again" }));
  expect(asks.getByText("/home/alice/keys.py").parentElement?.textContent).toBe(
    "/home/alice/keys.py, run by python3.14",
  );
  expect(asks.getByText(/listen to the keyboard, and read all that you copy/)).toBeTruthy();
  expect(approve).not.toHaveBeenCalled();
  await user.click(asks.getByRole("button", { name: "Yes, it is mine" }));
  expect(approve).toHaveBeenCalledExactlyOnceWith(130);
  // It is not to look at any more.
  expect(await button("Look at it again")).toBeTruthy();
});

it("allows a tool that controls this machine by its name, and warns of who asks for it", async () => {
  const approve = vi.fn(async () => {});
  const normal = {
    right: "control",
    program: "/home/alice/Downloads/anydesk",
    script: null,
    tool: "AnyDesk",
  };
  const user = await openKeys({ approve, state: async () => withKeys(normal) });
  await user.click(await button("Allow AnyDesk"));
  const asks = within(screen.getByRole("region", { name: "Allow AnyDesk" }));
  expect(asks.getByText(/^AnyDesk will let someone elsewhere see this PC/)).toBeTruthy();
  expect(asks.getByText(/It is a scam/)).toBeTruthy();
  expect(asks.queryByText(/If its file changes/)).toBeNull();
  await user.click(asks.getByRole("button", { name: "Yes, allow it" }));
  expect(approve).toHaveBeenCalledExactlyOnceWith(130);
});

it("changes nothing when it is cancelled", async () => {
  const approve = vi.fn(async () => {});
  const user = await openKeys({ approve });
  await user.click(await button("It is normal"));
  await user.click(await button("Cancel"));
  expect(await button("It is normal")).toBeTruthy();
  expect(approve).not.toHaveBeenCalled();
});

it.each([
  ["declined", "Nothing changed: the password was not given.", false],
  ["other", "no agent", true],
] as const)("says what to do when it is %s", async (kind, says, terminal) => {
  const user = await openKeys({ approve: () => Promise.reject({ kind, message: "no agent" }) });
  await user.click(await button("It is normal"));
  await user.click(await button("Yes, it is mine"));
  expect(await screen.findByText(says)).toBeTruthy();
  expect(screen.queryByText("sudo tracewarden approve 130") !== null).toBe(terminal);
  // It is still to look at.
  expect(await button("Mark as seen")).toBeTruthy();
});

it("says why something cannot be approved, without a button", async () => {
  await openKeys({ state: async () => withKeys({ script: null, refused: "interpreter" }) });
  expect(await screen.findByText(/which one is not known/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "It is normal" })).toBeNull();
});

it("tells a file that changed from one that was approved since", async () => {
  await openKeys({ state: async () => withKeys({ changed: true }) });
  expect(await screen.findByText(/the file is not the same any more/)).toBeTruthy();
  expect(await button("It is normal")).toBeTruthy();
  cleanup();
  const approval = {
    id: "1",
    right: "input",
    program: "/usr/bin/python3.14",
    script: "/home/alice/keys.py",
    tool: null,
  };
  const list = [{ ...approval, at: Date.now(), sealed: true }];
  await openKeys({ state: async () => withKeys({}, { approvals: { list, more: 0, trouble: "" } }) });
  expect(await screen.findByText(/You said that this is normal, today/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "It is normal" })).toBeNull();
});

it("lists what was approved, and takes it back", async () => {
  const takeBack = vi.fn(async () => {});
  const user = userEvent.setup();
  render(<App api={{ ...demo, takeBack }} />);
  await user.click(await button("My PC now"));
  const list = within(await screen.findByRole("region", { name: "What you said is normal" }));
  // A tool that controls this machine has only its name, wherever it is.
  expect(list.getByText("RustDesk")).toBeTruthy();
  expect(list.queryByText("/usr/bin/rustdesk")).toBeNull();
  const row = list.getByText("/home/alice/timelapse.py").closest("tr") as HTMLElement;
  await user.click(within(row).getByRole("button", { name: "Take back" }));
  expect(takeBack).toHaveBeenCalledExactlyOnceWith("01JF7Q2X9M4K8T3V5B6N0P1R2S");
});

it("says that nothing counts when the list cannot be read", async () => {
  const approvals = { list: [], more: 0, trouble: "it is not in the format" };
  const user = userEvent.setup();
  render(<App api={{ ...demo, state: async () => ({ ...stateAt(Date.now()), approvals }) }} />);
  await user.click(await button("My PC now"));
  expect(await screen.findByText(/nothing in it counts: it is not in the format/)).toBeTruthy();
});

it("approves who records the screen now, and not a tool that thieves use", async () => {
  const approveUser = vi.fn(async () => {});
  const user = userEvent.setup();
  const film = {
    device: "screen",
    program: "/usr/bin/python3.14",
    script: "/home/alice/film.py",
    refused: null,
  } as const;
  const ffmpeg = { device: "microphone", program: "/usr/bin/ffmpeg", script: null, refused: "tool" } as const;
  const users = [film, ffmpeg].map((one) => ({ ...one, expected: false }));
  const machine = async () => ({ ...(await demo.machine()), capture: { Ok: { users, partial: false } } });
  render(<App api={{ ...demo, approveUser, machine }} />);
  await user.click(await button("My PC now"));
  expect(await screen.findByText("film.py is recording")).toBeTruthy();
  expect(screen.getByText(/Everyone has this tool/)).toBeTruthy();
  await user.click(await button("film.py: it is normal"));
  await user.click(await button("Yes, it is mine"));
  expect(approveUser).toHaveBeenCalledExactlyOnceWith(
    expect.objectContaining({ device: "screen", script: "/home/alice/film.py" }),
  );
});
