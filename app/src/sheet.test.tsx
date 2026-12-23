import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { demo } from "./demo";
import { Markdown } from "./Markdown";
import { inline, parse, section } from "./sheet";

afterEach(cleanup);

describe("a list", () => {
  it("keeps what is indented under an item in that item", () => {
    const text = "- one\n  goes on\n\n  ```sh\n  ls\n    -l\n  ```\n\n- two\n\nafter";
    expect(parse(text)).toEqual([
      {
        is: "list",
        ordered: false,
        items: [
          [
            { is: "text", text: "one goes on" },
            { is: "code", text: "ls\n  -l" },
          ],
          [{ is: "text", text: "two" }],
        ],
      },
      { is: "text", text: "after" },
    ]);
  });
});

it("a table has its head and its rows, and `\\|` is a bar", () => {
  expect(parse("| a | b |\n| --- | --- |\n| `x \\| y` | |")).toEqual([
    { is: "table", head: ["a", "b"], rows: [["`x | y`", ""]] },
  ]);
});

it("a section stops at the next heading of its level", () => {
  const all = parse("# t\n\n## a\n\none\n\n### b\n\ntwo\n\n## c\n\nthree");
  expect(section(all, "a").map((block) => "text" in block && block.text)).toEqual(["one", "b", "two"]);
  expect(section(all, "c")).toHaveLength(1);
  expect(section(all, "missing")).toEqual([]);
});

it("marks inside code are only text", () => {
  expect(inline("a `**b**` **c `d`**")).toEqual([
    { is: "plain", text: "a " },
    { is: "code", text: "**b**" },
    { is: "plain", text: " " },
    {
      is: "strong",
      inside: [
        { is: "plain", text: "c " },
        { is: "code", text: "d" },
      ],
    },
  ]);
});

it("HTML in a sheet is only text, and a link shows where it goes without going there", () => {
  const { container } = render(<Markdown blocks={parse("<img src=x> [site](https://example.org)")} />);
  expect(container.querySelector("img, a")).toBeNull();
  expect(screen.getByText("https://example.org")).toBeTruthy();
});

const sheets = await demo.sheets();

describe("each sheet", () => {
  it("is there", () => expect(sheets.length).toBeGreaterThan(14));

  const texts = sheets.flatMap(({ topic, en, fr }) => [
    { topic, lang: "en", start: "What happened", ...en },
    { topic, lang: "fr", start: "Ce qui s'est passé", ...fr },
  ]);

  it.each(texts)("$topic is read whole in $lang, with no mark left", ({ title, text, start }) => {
    expect(title).not.toBe("");
    const { container } = render(<Markdown blocks={parse(text)} />);
    for (const code of container.querySelectorAll("code")) code.remove();
    expect(container.textContent).not.toMatch(/\*\*|\]\(|`|^\s*\||^#/m);
    expect(section(parse(text), start).length).toBeGreaterThan(0);
  });
});
