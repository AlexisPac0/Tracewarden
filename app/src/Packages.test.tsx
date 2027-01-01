import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { Api, Packages } from "./api";
import { demo } from "./demo";
import fixture from "./fixtures/packages.json";

beforeEach(() => localStorage.clear());
afterEach(cleanup);

const found = fixture as Packages;

async function open(change: Partial<Api>) {
  const user = userEvent.setup();
  render(<App api={{ ...demo, ...change }} />);
  await user.click(await screen.findByRole("button", { name: "My PC now" }));
  const panel = within(await screen.findByRole("region", { name: "Packages of npm and Python" }));
  return { user, panel };
}

it("asks before it downloads the list, then says which packages are on it", async () => {
  let hasList = false;
  const packages = vi.fn(async () => (hasList ? found : null));
  const updatePackages = vi.fn(async () => {
    hasList = true;
  });
  const { user, panel } = await open({ packages, updatePackages });
  expect(packages).not.toHaveBeenCalled();
  await user.click(panel.getByRole("button", { name: "Check my packages" }));
  expect(await panel.findByText(/Nothing about this PC is sent/)).toBeTruthy();
  expect(updatePackages).not.toHaveBeenCalled();
  await user.click(panel.getByRole("button", { name: "Download the list" }));
  expect(await panel.findByText("2 are malicious.")).toBeTruthy();
  expect(panel.getByRole("status").textContent).toContain("1843 packages compared with the 252,000 names");
  const [first, second] = panel.getAllByRole("listitem");
  expect(first?.textContent).toBe("chalk 5.6.1 (npm, this version only)/home/alice/app/node_modules/chalk");
  expect(second?.textContent).toContain("requessts 1.0.0 (Python)");
  await user.click(panel.getByRole("button", { name: "What to do" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Malicious packages" })).toBeTruthy();
});

it("offers the list of today once this one is old", async () => {
  const updatePackages = vi.fn(async () => {});
  const packages = async () => ({ ...found, bad: [], is_old: true });
  const { user, panel } = await open({ packages, updatePackages });
  await user.click(panel.getByRole("button", { name: "Check my packages" }));
  expect(await panel.findByText("None is on the list.")).toBeTruthy();
  await user.click(panel.getByRole("button", { name: "Download the one of today" }));
  expect(updatePackages).toHaveBeenCalledOnce();
});

it("says why the list could not be downloaded, and that the terminal can", async () => {
  const { user, panel } = await open({
    packages: async () => null,
    updatePackages: () => Promise.reject({ kind: "other", message: "no network" }),
  });
  await user.click(panel.getByRole("button", { name: "Check my packages" }));
  await user.click(await panel.findByRole("button", { name: "Download the list" }));
  expect((await panel.findByRole("alert")).textContent).toContain("no network");
  expect(panel.getByText("tracewarden packages --update")).toBeTruthy();
});

it("has the list downloaded each day once the owner asks, and not before", async () => {
  const choosePackagesDaily = vi.fn(async () => {});
  const updatePackages = vi.fn(async () => {});
  const packages = async () => ({ ...found, bad: [] });
  const { user, panel } = await open({ packages, updatePackages, choosePackagesDaily });
  const box = panel.getByRole("checkbox", { name: /Download the list each day/ }) as HTMLInputElement;
  expect(box.checked).toBe(false);
  expect(choosePackagesDaily).not.toHaveBeenCalled();
  await user.click(box);
  expect(choosePackagesDaily).toHaveBeenCalledWith(true);
  expect(updatePackages).toHaveBeenCalledOnce();
  expect(await panel.findByText("None is on the list.")).toBeTruthy();
  expect(box.checked).toBe(true);
  await user.click(box);
  expect(choosePackagesDaily).toHaveBeenLastCalledWith(false);
  expect(updatePackages).toHaveBeenCalledOnce();
  expect(box.checked).toBe(false);
});

it("says so when it was already asked", async () => {
  const { panel } = await open({ packagesDaily: async () => true });
  const box = panel.getByRole("checkbox") as HTMLInputElement;
  await vi.waitFor(() => expect(box.checked).toBe(true));
});
