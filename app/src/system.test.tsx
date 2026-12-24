import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { Trouble } from "./Home";
import { fileName } from "./system";
import { LanguageContext } from "./text";

afterEach(cleanup);

it("names a file of either system", () => {
  expect(fileName("/usr/bin/firefox")).toBe("firefox");
  expect(fileName("C:\\Program Files\\x\\y.exe")).toBe("y.exe");
  expect(fileName("python3.14")).toBe("python3.14");
});

it.each([
  ["en", "in a terminal of an administrator"],
  ["fr", "dans un terminal d’administrateur"],
] as const)("gives the commands of Windows there (%s)", (lang, where) => {
  vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
  render(
    <LanguageContext value={lang}>
      <Trouble failure={{ kind: "not_running", message: "x" }} />
    </LanguageContext>,
  );
  expect(screen.getByText("Start-Service TracewardenCore, TracewardenSensor")).toBeTruthy();
  expect(screen.getByText(new RegExp(where))).toBeTruthy();
});
