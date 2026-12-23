import type { Sheet } from "./api";
import { Markdown } from "./Markdown";
import { parse } from "./sheet";
import { useText } from "./text";

type Props = { sheets: Sheet[]; topic: string | undefined; read: (topic: string) => void };

/** The sheets of `tracewarden learn`. */
export function Learn({ sheets, topic, read }: Props) {
  const text = useText();
  const sheet = sheets.find((sheet) => sheet.topic === topic) ?? sheets[0];
  return (
    <main className="split">
      <section className="list" aria-label={text.learn}>
        <h1>{text.learn}</h1>
        {text.sheetLanguage && <p className="quiet note">{text.sheetLanguage}</p>}
        {sheets.map((one) => (
          <button
            type="button"
            className="item"
            key={one.topic}
            aria-current={one === sheet ? "true" : undefined}
            onClick={() => read(one.topic)}
          >
            <span className="item-title" lang="en">
              {one.title}
            </span>
          </button>
        ))}
      </section>
      {sheet && (
        <article className="detail prose" lang="en" key={sheet.topic}>
          <Markdown blocks={parse(sheet.text)} />
        </article>
      )}
    </main>
  );
}
