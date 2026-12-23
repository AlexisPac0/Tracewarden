// The Markdown of our sheets, and no more: headings, paragraphs, lists, tables, code. It gives data, never HTML.

export type Block =
  | { is: "heading"; level: number; text: string }
  | { is: "text"; text: string }
  | { is: "code"; text: string }
  | { is: "list"; ordered: boolean; items: Block[][] }
  | { is: "table"; head: string[]; rows: string[][] };

const ITEM = /^(-|\d+\.) +/;

export function parse(markdown: string): Block[] {
  return blocks(markdown.split("\n"));
}

function blocks(lines: string[]): Block[] {
  const found: Block[] = [];
  let at = 0;
  /** Takes the lines from `at` as long as they fit. */
  const take = (fits: (line: string) => boolean) => {
    const from = at;
    while (at < lines.length && fits(lines[at] ?? "")) at += 1;
    return lines.slice(from, at);
  };
  while (at < lines.length) {
    const line = lines[at] ?? "";
    const heading = /^(#+) (.*)$/.exec(line);
    if (line.trim() === "") {
      at += 1;
    } else if (heading) {
      found.push({ is: "heading", level: heading[1]?.length ?? 1, text: heading[2] ?? "" });
      at += 1;
    } else if (line.startsWith("```")) {
      at += 1;
      found.push({ is: "code", text: take((inside) => !inside.startsWith("```")).join("\n") });
      at += 1;
    } else if (line.startsWith("|")) {
      const [head = [], , ...rows] = take((row) => row.startsWith("|")).map(cells);
      found.push({ is: "table", head, rows });
    } else if (ITEM.test(line)) {
      found.push(list(take((item) => item.trim() === "" || ITEM.test(item) || item.startsWith(" "))));
    } else {
      const text = take((more) => more.trim() !== "" && !/^(#|```|\|)/.test(more) && !ITEM.test(more));
      found.push({ is: "text", text: text.join(" ") });
    }
  }
  return found;
}

function list(lines: string[]): Block {
  const items: string[][] = [];
  let indent = 0;
  for (const line of lines) {
    const mark = ITEM.exec(line)?.[0];
    if (mark) {
      indent = mark.length;
      items.push([line.slice(indent)]);
    } else {
      // What belongs to an item is indented as its text is.
      items.at(-1)?.push(line.slice(Math.min(indent, line.search(/\S|$/))));
    }
  }
  return { is: "list", ordered: /^\d/.test(lines[0] ?? ""), items: items.map(blocks) };
}

/** `\|` is a bar inside a cell. */
const cells = (row: string) =>
  row
    .replace(/^\||\|\s*$/g, "")
    .split(/(?<!\\)\|/)
    .map((cell) => cell.trim().replaceAll("\\|", "|"));

export type Inline =
  | { is: "plain" | "code"; text: string }
  | { is: "strong" | "em"; inside: Inline[] }
  | { is: "link"; inside: Inline[]; to: string };

const INLINE = /`([^`]+)`|\*\*(.+?)\*\*|\*([^*\s][^*]*)\*|\[((?:`[^`]*`|[^\]])+)\]\(([^)\s]+)\)/g;

export function inline(text: string): Inline[] {
  const found: Inline[] = [];
  let at = 0;
  for (const match of text.matchAll(INLINE)) {
    if (match.index > at) found.push({ is: "plain", text: text.slice(at, match.index) });
    const [whole, code, strong, em, name, to] = match;
    if (code !== undefined) found.push({ is: "code", text: code });
    else if (strong !== undefined) found.push({ is: "strong", inside: inline(strong) });
    else if (em !== undefined) found.push({ is: "em", inside: inline(em) });
    else found.push({ is: "link", inside: inline(name ?? ""), to: to ?? "" });
    at = match.index + whole.length;
  }
  if (at < text.length) found.push({ is: "plain", text: text.slice(at) });
  return found;
}

/** What is under the heading `title`, up to the next one of the same level. */
export function section(all: Block[], title: string): Block[] {
  const from = all.findIndex((block) => block.is === "heading" && block.text === title);
  if (from < 0) return [];
  const start = all[from];
  const level = start?.is === "heading" ? start.level : 0;
  const length = all.slice(from + 1).findIndex((block) => block.is === "heading" && block.level <= level);
  return all.slice(from + 1, length < 0 ? undefined : from + 1 + length);
}
