import { expect, it } from "vitest";
import type { Language, Text } from "./text";
import { lasting, when } from "./time";

const text = {
  lang: "en" as Language,
  today: "today",
  yesterday: "yesterday",
  days: (n: number) => `${n} d`,
  hours: (n: number) => `${n} h`,
  minutes: (n: number) => `${n} min`,
} as Text & { lang: Language };

it("says a day as people do", () => {
  const now = new Date(2026, 11, 23, 0, 30).getTime();
  const at = (day: number, hour: number) => when(new Date(2026, 11, day, hour, 5).getTime(), now, text);
  expect(at(23, 0)).toBe("today, 00:05");
  // Less than an hour before, and yesterday all the same.
  expect(at(22, 23)).toBe("yesterday, 23:05");
  expect(at(21, 9)).toBe("Monday, 09:05");
  expect(at(10, 9)).toBe("December 10, 2026, 09:05");
});

it("says a length in the largest unit that fits", () => {
  expect([5, 3_599, 3_600, 86_399, 86_400].map((s) => lasting(s, text))).toEqual([
    "1 min",
    "59 min",
    "1 h",
    "23 h",
    "1 d",
  ]);
});
