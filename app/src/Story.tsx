import { useCallback, useState } from "react";
import type { Alert, Api, StoryLine } from "./api";
import { usePoll } from "./hooks";
import { useText } from "./text";
import { inStory } from "./time";
import { said, stepIn, titleIn } from "./words";

/** How often it is asked again: its programs may still be there. */
const EVERY = 10_000;

/** Most lines before the rest is asked for. */
const MOST = 12;

type Props = { alert: Alert; ask: Api["story"]; now: number };

/** What happened around an alert (ADR 0062): where its program was opened from, what started it, and what each did. */
export function StoryOf({ alert, ask, now }: Props) {
  const text = useText();
  const { seq } = alert;
  const { data: story } = usePoll(
    useCallback(() => ask(seq), [ask, seq]),
    EVERY,
  );
  const [isWhole, setWhole] = useState(false);
  if (!story || story.lines.length === 0) return null;
  const { from, lines, programs_more, steps_more } = story;
  const { openers } = said[text.lang].story;
  // The nearest says it: the others are what it was in.
  const opened = from.at(-1);
  // One line more takes no more room than what would hide it.
  const shown = isWhole || lines.length <= MOST + 1 ? lines : lines.slice(0, MOST);
  const more = text.storyMore(programs_more, steps_more);
  return (
    <section>
      <h3>{text.story}</h3>
      {opened && (
        <p className="quiet">
          {text.openedFrom(openers[opened.kind] ?? opened.kind)}{" "}
          <code>{from.map(({ program }) => program).join(" › ")}</code>
        </p>
      )}
      <ol className="story">
        {shown.map((line, index) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: they are in the order they happened, and nothing else tells two of them apart.
          <li key={index} className={line.what === "alert" ? "story-alert" : undefined}>
            <span className="quiet story-at">
              {line.at === null ? text.before : inStory(line.at, alert.time, now, text)}
            </span>
            <span>
              <Line line={line} />
            </span>
          </li>
        ))}
      </ol>
      {shown.length < lines.length ? (
        <button type="button" className="second" onClick={() => setWhole(true)}>
          {text.wholeStory}
        </button>
      ) : (
        more && <p className="quiet">{more}</p>
      )}
    </section>
  );
}

/** What is told of the system, and not of the program that did it. */
const OF_THE_SYSTEM = new Set(["changed", "file", "extension"]);

function Line({ line }: { line: StoryLine }) {
  const text = useText();
  const { who, program, by, what, which, name, times } = line;
  const did = stepIn(text.lang, what, which);
  if (what === "alert" || what === "stopped") {
    return (
      <>
        {did}
        {what === "alert" && `${text.colon} ${titleIn(text.lang, which, name ?? which)}`}
      </>
    );
  }
  const starts = what === "starts";
  return (
    <>
      {who !== null && (
        <>
          <b title={program ?? undefined}>{who}</b>
          {OF_THE_SYSTEM.has(what) && text.colon}{" "}
        </>
      )}
      {by === null ? did : text.startedByOne(by)}
      {who === null && ` (${text.nobodySaw})`}
      {times > 1 && `, ${text.times(times)}`}
      {starts && line.is_alerted && `, ${text.thisOne}`}
      {name !== null && <code className="story-name">{name}</code>}
    </>
  );
}
