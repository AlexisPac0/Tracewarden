import en from "../../words/en.json";
import fr from "../../words/fr.json";
import type { Language } from "./text";

/** What an alert means, and when it is only you. */
export type Words = { title?: string; what: string; you: string };

/** What is said of the alerts, in one language. The notifications of `tw-cli` read the same files (ADR 0044). */
export type Said = {
  /** By feature. A test checks that each rule has its words in both languages. */
  alerts: Record<string, Words>;
  /** The titles in this language, by their title in English: for a feature that has several. */
  others?: Record<string, string>;
  /** What is said of what is about to be approved (ADR 0049), and all that is said of a tool that controls this machine (ADR 0052). */
  approve: { rights: Record<string, string>; run_by: string; then: string; until: string; control: string };
};

export const said: Record<Language, Said> = { en, fr };

/** The title of an alert, which is written in English where it is raised. */
export const titleIn = (lang: Language, feature: string, title: string) =>
  said[lang].alerts[feature]?.title ?? said[lang].others?.[title] ?? title;
