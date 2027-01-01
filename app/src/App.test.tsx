import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Api, Asked, Failure, State } from "./api";
import { demo, stateAt } from "./demo";
import { languageOf } from "./text";

beforeEach(() => localStorage.clear());
afterEach(cleanup);

const answering = (change: Partial<State>): Api => ({
  ...demo,
  state: async () => ({ ...stateAt(Date.now()), ...change }),
});
const failing = (failure: Failure): Api => ({ ...demo, state: () => Promise.reject(failure) });

it("says whether the machine is watched and how much there is to look at", async () => {
  render(<App api={demo} />);
  const title = await screen.findByRole("heading", { level: 1 });
  expect(title.textContent).toBe("Your PC is watched.Four things to look at.");
  expect(screen.getByText("Without a break for 6 days.")).toBeTruthy();
  expect(screen.getByText("A way to become root was left on this machine")).toBeTruthy();
  expect(await screen.findByText("firefox, webcam; film.py, screen")).toBeTruthy();
  expect(screen.getByText("89 out of 100")).toBeTruthy();
  // Port 22 belongs to another account, so its program is not seen; 5173 is for this machine only.
  expect(screen.getByText("2 programs")).toBeTruthy();
  expect(screen.getByText("3 devices, 1 new")).toBeTruthy();
});

it("shows what attackers write as text, never as HTML", async () => {
  const { container } = render(<App api={demo} />);
  expect(await screen.findByText("sudo, \\u{202e}<b>root</b>")).toBeTruthy();
  expect(container.querySelector("b")).toBeNull();
});

it("never says that all is well when the sensor is silent", async () => {
  render(<App api={answering({ sensor: false, alerts: [] })} />);
  const title = await screen.findByRole("heading", { level: 1 });
  expect(title.textContent).toBe("Your PC is not watched.");
  expect(screen.getByText("sudo systemctl restart tw-sensor")).toBeTruthy();
});

it.each([
  ["not_running", "Your PC is not watched.", "sudo systemctl enable --now tw-core tw-sensor"],
  ["not_allowed", "You cannot see the alerts yet.", 'sudo usermod -aG tracewarden "$USER"'],
] as const)("says how to solve %s", async (kind, title, command) => {
  render(<App api={failing({ kind, message: "why" })} />);
  expect((await screen.findByRole("heading", { level: 1 })).textContent).toBe(title);
  expect(screen.getByText(command)).toBeTruthy();
  expect(screen.getByText("why")).toBeTruthy();
});

it("speaks French when asked, and remembers it", async () => {
  const user = userEvent.setup();
  const first = render(<App api={demo} />);
  await user.click(screen.getByRole("button", { name: "Français" }));
  expect(await screen.findByText("Un nouveau programme accepte des connexions")).toBeTruthy();
  first.unmount();
  render(<App api={demo} />);
  expect((await screen.findByRole("heading", { level: 1 })).textContent).toContain("Ton PC est surveillé.");
});

it("starts in the language of the session", () => {
  expect(languageOf(["fr-FR", "en"])).toBe("fr");
  expect(languageOf(["de-DE", "fr"])).toBe("en");
  expect(languageOf([])).toBe("en");
});

it("copies a command", async () => {
  const user = userEvent.setup();
  render(<App api={failing({ kind: "not_running", message: "" })} />);
  await user.click(await screen.findByRole("button", { name: "Copy" }));
  expect(await navigator.clipboard.readText()).toBe("sudo systemctl enable --now tw-core tw-sensor");
  expect(screen.getByRole("button", { name: "Copied" })).toBeTruthy();
});

it("asks again by itself, not while nobody sees the window, and at once when someone does", async () => {
  vi.useFakeTimers();
  try {
    const state = vi.fn(demo.state);
    render(<App api={{ ...demo, state }} />);
    await vi.advanceTimersByTimeAsync(5_000);
    const before = state.mock.calls.length;
    expect(before).toBeGreaterThan(1);
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
    await vi.advanceTimersByTimeAsync(20_000);
    expect(state.mock.calls.length).toBe(before);
    hidden.mockReturnValue(false);
    document.dispatchEvent(new Event("visibilitychange"));
    expect(state.mock.calls.length).toBe(before + 1);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(state.mock.calls.length).toBe(before + 2);
  } finally {
    vi.useRealTimers();
  }
});

const menu = (name: RegExp) => screen.getByRole("button", { name });
const heading = (name: string) => screen.findByRole("heading", { name });

it("goes from the home screen to an alert, then to its sheet", async () => {
  const user = userEvent.setup();
  render(<App api={demo} />);
  await user.click(await screen.findByRole("button", { name: /A new program lets others connect/ }));
  await heading("A new program lets others connect to this machine");
  expect(screen.getByText("/usr/bin/python3.14")).toBeTruthy();
  expect(screen.getByText(/if you just started a small server/)).toBeTruthy();
  await user.click(menu(/Read the whole sheet/));
  await heading("Open ports");
  await heading("How to defend");
});

it("gives the sheets in French to a French session", async () => {
  vi.spyOn(navigator, "languages", "get").mockReturnValue(["fr-FR"]);
  try {
    const user = userEvent.setup();
    render(<App api={demo} />);
    await user.click(
      await screen.findByRole("button", { name: /Un nouveau programme accepte des connexions/ }),
    );
    // The start of the sheet, in the alert itself.
    expect(screen.getByText(/Un programme s'est mis à attendre/)).toBeTruthy();
    await user.click(menu(/Lire la fiche entière/));
    await heading("Ports ouverts");
    await heading("Comment se défendre");
  } finally {
    vi.restoreAllMocks();
  }
});

it("counts what is left to look at, and remembers what was seen", async () => {
  const user = userEvent.setup();
  // The same moment both times: an alert is known by its time too.
  const state = stateAt(Date.now());
  const api = { ...demo, state: async () => state };
  const first = render(<App api={api} />);
  await user.click(await screen.findByRole("button", { name: "Alerts 4" }));
  await user.click(menu(/^Mark as seen/));
  expect(menu(/^Alerts 3/)).toBeTruthy();
  await user.click(menu(/^To look at/));
  expect(screen.queryByRole("button", { name: /A way to become root/ })).toBeNull();
  first.unmount();

  render(<App api={api} />);
  await user.click(await screen.findByRole("button", { name: "Alerts 3" }));
  await user.click(menu(/Mark all as seen/));
  expect(menu(/^Alerts$/)).toBeTruthy();
  await user.click(menu(/Look at it again/));
  expect(menu(/^Alerts 1/)).toBeTruthy();
});

it("shows how often, and how much more there is", async () => {
  const user = userEvent.setup();
  render(<App api={demo} />);
  await user.click(await screen.findByRole("button", { name: /Many failed sudo/ }));
  expect(screen.getByText("7 events, again")).toBeTruthy();
  expect(screen.getByText("\\u{202e}<b>root</b> and 2 more")).toBeTruthy();
});

it("keeps the sheets at hand when tw-core does not answer", async () => {
  const user = userEvent.setup();
  render(<App api={failing({ kind: "other", message: "" })} />);
  await user.click(menu(/Sheets to learn/));
  expect(await heading("Accounts and sudo")).toBeTruthy();
});

it("starts with nothing seen when what it remembered is broken", async () => {
  localStorage.setItem("seen", "{broken");
  render(<App api={demo} />);
  expect(await screen.findByRole("button", { name: "Alerts 4" })).toBeTruthy();
});

it("takes the alerts of one act for one thing, and shows them all", async () => {
  const user = userEvent.setup();
  const now = Date.now();
  const [first] = stateAt(now).alerts;
  if (!first) throw new Error("no alert in the fixture");
  const files = ["/etc/group", "/etc/shadow", "/etc/passwd"].map((value, index) => ({
    ...first,
    seq: 200 - index,
    time: now - index,
    feature: "TW-IDN-003",
    severity: "medium" as const,
    title: "User accounts changed",
    facts: [{ field: "target.path", value }],
  }));
  render(<App api={answering({ alerts: [...files, first] })} />);
  const rows = await screen.findAllByRole("button", { name: /^(High|Medium)/ });
  // The most serious first, though it is older.
  expect(rows.map((row) => row.textContent)).toEqual([
    expect.stringContaining("A way to become root"),
    expect.stringContaining("/etc/group and 2 more"),
  ]);
  await user.click(rows[1] as HTMLElement);
  // The sheet names these files too.
  const others = (await heading("And at the same time")).parentElement as HTMLElement;
  expect(
    within(others)
      .getAllByRole("listitem")
      .map((item) => item.firstChild?.textContent),
  ).toEqual(["/etc/shadow", "/etc/passwd"]);
  await user.click(menu(/^Mark as seen/));
  expect(menu(/^Alerts 1/)).toBeTruthy();
});

it("shows the alert of a notification that is clicked, whatever is on screen", async () => {
  const [first] = stateAt(Date.now()).alerts;
  if (!first) throw new Error("no alert in the fixture");
  const files = ["/etc/group", "/etc/shadow", "/etc/passwd"].map((value, index) => ({
    ...first,
    seq: 200 - index,
    time: first.time - index,
    feature: "TW-IDN-003",
    title: "User accounts changed",
    facts: [{ field: "target.path", value }],
  }));
  let show: (asked: Asked) => void = () => {};
  const follow: Api["follow"] = async (next) => {
    show = next;
  };
  const state = vi.fn(answering({ alerts: [first, ...files] }).state);
  render(<App api={{ ...demo, follow, state }} />);
  await screen.findByRole("button", { name: /^Alerts \d/ });
  const before = state.mock.calls.length;

  act(() => show({ screen: "alerts", alert: 199 }));
  await heading("User accounts changed");
  // It is more recent than what was on screen.
  expect(state.mock.calls.length).toBeGreaterThan(before);
  // The one that was clicked is told first, though another of the same act came after it.
  expect(screen.getAllByRole("definition")[0]?.textContent).toBe("/etc/shadow");
  const others = (await heading("And at the same time")).parentElement as HTMLElement;
  expect(
    within(others)
      .getAllByRole("listitem")
      .map((item) => item.firstChild?.textContent),
  ).toEqual(["/etc/group", "/etc/passwd"]);

  act(() => show({ screen: "machine", alert: null }));
  await heading("My PC now");
  // Several alerts at once: the latest.
  act(() => show({ screen: "alerts", alert: null }));
  await heading(first.title);
});

it("waits for an alert that it does not have yet", async () => {
  vi.useFakeTimers();
  try {
    const [latest, ...before] = stateAt(Date.now()).alerts;
    if (!latest) throw new Error("no alert in the fixture");
    let alerts = before;
    const follow: Api["follow"] = async (show) => show({ screen: "alerts", alert: latest.seq });
    const state = () => answering({ alerts }).state();
    render(<App api={{ ...demo, follow, state }} />);
    await act(() => vi.advanceTimersByTimeAsync(100));
    expect(screen.queryByRole("heading", { name: latest.title })).toBeNull();
    alerts = [latest, ...before];
    await act(() => vi.advanceTimersByTimeAsync(5_000));
    expect(screen.getByRole("heading", { name: latest.title })).toBeTruthy();
  } finally {
    vi.useRealTimers();
  }
});

it("says what was done in plain words", async () => {
  const [first] = stateAt(Date.now()).alerts;
  if (!first) throw new Error("no alert in the fixture");
  const alert = { ...first, facts: [{ field: "target.what", value: "task_created" }] };
  const user = userEvent.setup();
  render(<App api={answering({ alerts: [alert] })} />);
  await user.click(await screen.findByRole("button", { name: /^Alerts/ }));
  expect(screen.getByRole("definition").textContent).toBe("a scheduled task was made");
});

it("calls a package a package, and says why it is told", async () => {
  const [first] = stateAt(Date.now()).alerts;
  if (!first) throw new Error("no alert in the fixture");
  const facts = [
    { field: "target.name", value: "@example/colors@1.4.1" },
    { field: "target.path", value: "/home/alice/app/node_modules/@example/colors" },
    { field: "target.trap", value: "known_malicious" },
    { field: "actor.exe", value: "unknown" },
  ];
  const user = userEvent.setup();
  render(<App api={answering({ alerts: [{ ...first, feature: "TW-SUP-001", facts }] })} />);
  await user.click(await screen.findByRole("button", { name: /^Alerts/ }));
  expect(screen.getAllByRole("term").map((term) => term.textContent)).toEqual(["Package", "Folder", "Why"]);
  expect(screen.getByText("it is on the public list of malicious packages")).toBeTruthy();
});
