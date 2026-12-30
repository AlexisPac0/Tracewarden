import { expect, it } from "vitest";
import build from "../src-tauri/build.rs?raw";
import { permissions } from "../src-tauri/capabilities/main.json";
import main from "../src-tauri/src/main.rs?raw";
import page from "./api.ts?raw";

/** What `pattern` finds in `text`, in order. */
const all = (text: string, pattern: RegExp) =>
  [...text.matchAll(pattern)].map((found) => found[1] ?? "").sort();

// A command that is missing from one of these is refused, and only the real application says so.
it("calls only commands that exist and that it is allowed to call", () => {
  const called = all(page, /invoke\("(\w+)"/g);
  expect(called).toHaveLength(19);
  expect(all(main, /commands::(\w+)/g)).toEqual(called);
  expect(all(build, /^ {8}"(\w+)",$/gm)).toEqual(called);
  expect(permissions.map((one) => one.replace("allow-", "").replaceAll("-", "_")).sort()).toEqual(called);
});
