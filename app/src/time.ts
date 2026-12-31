import type { Language, Text } from "./text";

const MINUTE = 60;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** A length of time, in the largest unit that fits. */
export function lasting(seconds: number, text: Text): string {
  if (seconds >= DAY) return text.days(Math.floor(seconds / DAY));
  if (seconds >= HOUR) return text.hours(Math.floor(seconds / HOUR));
  return text.minutes(Math.max(1, Math.floor(seconds / MINUTE)));
}

export const clock = (time: number, lang: Language) =>
  new Intl.DateTimeFormat(lang, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(time);

/** The same, to the second. */
const second = (time: number, lang: Language) =>
  new Intl.DateTimeFormat(lang, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  }).format(time);

/** When something of a story happened: to the second on the day of the alert, at `alert`. */
export const inStory = (time: number, alert: number, now: number, text: Text & { lang: Language }) =>
  new Date(time).toDateString() === new Date(alert).toDateString()
    ? second(time, text.lang)
    : when(time, now, text);

/** The day and the hour of `time`, as someone would say them at `now`. */
export function when(time: number, now: number, text: Text & { lang: Language }): string {
  const midnight = (at: number) => new Date(at).setHours(0, 0, 0, 0);
  // Rounded: a day is not always 24 hours.
  const days = Math.round((midnight(now) - midnight(time)) / (DAY * 1000));
  const hour = clock(time, text.lang);
  if (days === 0) return `${text.today}, ${hour}`;
  if (days === 1) return `${text.yesterday}, ${hour}`;
  const format: Intl.DateTimeFormatOptions =
    days > 1 && days < 7 ? { weekday: "long" } : { day: "numeric", month: "long", year: "numeric" };
  return `${new Intl.DateTimeFormat(text.lang, format).format(time)}, ${hour}`;
}
