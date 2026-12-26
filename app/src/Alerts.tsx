import { useState } from "react";
import type { Alert, Fact, Sheet } from "./api";
import { about, type Group, isHigh, isSeen, keyOf } from "./groups";
import { Markdown } from "./Markdown";
import { Level } from "./parts";
import { parse, section } from "./sheet";
import { useText } from "./text";
import { clock, when } from "./time";
import { said } from "./words";

const FILTERS = ["all", "waiting", "high"] as const;
type Filter = (typeof FILTERS)[number];

/** The key of a group, or the number of an alert in one. */
export type Picked = string | number;

type Props = {
  groups: Group[];
  /** Those that are to look at. */
  waiting: Group[];
  /** How many alerts are only in the journal. */
  older: number;
  sheets: Sheet[];
  seen: ReadonlySet<string>;
  setSeen: (keys: readonly string[], seen: boolean) => void;
  picked: Picked | undefined;
  pick: (key: string) => void;
  read: (topic: string) => void;
  now: number;
};

export function Alerts(props: Props) {
  const { groups, waiting, older, sheets, seen, setSeen, picked, pick, read, now } = props;
  const text = useText();
  const [filter, setFilter] = useState<Filter>("all");
  const shown = { all: groups, waiting, high: groups.filter(isHigh) }[filter];
  // One picked before stays, even if the filter now leaves it out.
  const isPicked = (group: Group) =>
    typeof picked === "number" ? group.alerts.some(({ seq }) => seq === picked) : group.key === picked;
  const group = groups.find(isPicked) ?? shown[0];
  return (
    <main className="split">
      <section className="list" aria-label={text.alerts}>
        <h1>{text.alerts}</h1>
        <fieldset className="filters">
          <legend>{text.filter}</legend>
          {FILTERS.map((name) => (
            <button type="button" key={name} aria-pressed={name === filter} onClick={() => setFilter(name)}>
              {text.filters[name]}
            </button>
          ))}
        </fieldset>
        {shown.length === 0 && <p className="quiet note">{text.noAlerts}</p>}
        {shown.map((one) => {
          const { key, latest, severity, alerts } = one;
          return (
            <button
              type="button"
              className="item"
              key={key}
              aria-current={one === group ? "true" : undefined}
              onClick={() => pick(key)}
            >
              <span className="item-top">
                <span>
                  <Level severity={severity} />
                  {isSeen(one, seen) && <span className="quiet">, {text.seen}</span>}
                </span>
                <span className="quiet">{when(latest.time, now, text)}</span>
              </span>
              <span className="item-title">
                {text.title(latest.feature, latest.title)}
                {alerts.length > 1 && <span className="quiet times"> {text.times(alerts.length)}</span>}
              </span>
            </button>
          );
        })}
        {filter === "all" && older > 0 && <p className="quiet note">{text.olderAlerts(older)}</p>}
        {waiting.length > 1 && (
          <button
            type="button"
            className="second"
            onClick={() => setSeen(waiting.flatMap((group) => group.alerts).map(keyOf), true)}
          >
            {text.markAllSeen}
          </button>
        )}
      </section>
      {group && (
        <Detail
          key={group.key}
          group={group}
          alert={group.alerts.find(({ seq }) => seq === picked) ?? group.latest}
          sheet={sheets.find((sheet) => sheet.features.includes(group.latest.feature))}
          seen={isSeen(group, seen)}
          setSeen={(now) => setSeen(group.alerts.map(keyOf), now)}
          read={read}
          now={now}
        />
      )}
    </main>
  );
}

type DetailProps = {
  group: Group;
  /** The one of the group to tell first. */
  alert: Alert;
  sheet: Sheet | undefined;
  seen: boolean;
  setSeen: (seen: boolean) => void;
  read: (topic: string) => void;
  now: number;
};

/** Most others of a group told one by one. */
const MOST = 20;

function Detail({ group, alert, sheet, seen, setSeen, read, now }: DetailProps) {
  const text = useText();
  const others = group.alerts.filter((other) => other !== alert);
  const plain = said[text.lang].alerts[alert.feature];
  return (
    <article className="detail">
      <header>
        <p className="line">
          <Level severity={group.severity} />
          <span className="quiet">{when(alert.time, now, text)}</span>
          <span className="quiet">{alert.feature}</span>
        </p>
        <h2 className="big">{text.title(alert.feature, alert.title)}</h2>
        {plain && <p className="lead">{plain.what}</p>}
      </header>
      <Facts alert={alert} />
      {others.length > 0 && (
        <section>
          <h3>{text.sameTime}</h3>
          <ul className="others">
            {others.slice(0, MOST).map((other) => (
              <li key={keyOf(other)}>
                <span>{about(other, text)}</span>
                <span className="quiet">{clock(other.time, text.lang)}</span>
              </li>
            ))}
          </ul>
          {others.length > MOST && <p className="quiet">{text.more(others.length - MOST)}</p>}
        </section>
      )}
      {plain && (
        <section>
          <h3>{text.wasItYou}</h3>
          <p>{plain.you}</p>
        </section>
      )}
      <div className="actions">
        <button type="button" className="first" onClick={() => setSeen(!seen)}>
          {seen ? text.markNotSeen : text.markSeen}
        </button>
        {sheet && (
          <button type="button" className="second" onClick={() => read(sheet.topic)}>
            {text.readSheet}
          </button>
        )}
      </div>
      {sheet && (
        <section className="prose">
          <h3>{text.whatToDo}</h3>
          <Markdown blocks={section(parse(sheet[text.lang].text), text.sheetStart)} />
        </section>
      )}
    </article>
  );
}

function Facts({ alert }: { alert: Alert }) {
  const text = useText();
  // The values of a field one under the other: many names typed, many pages asked for.
  const fields = new Map<string, Fact[]>();
  for (const fact of alert.facts) fields.set(fact.field, [...(fields.get(fact.field) ?? []), fact]);
  const count = (alert.count ?? 1) > 1 || alert.repeat;
  if (fields.size === 0 && !count && !alert.note) return null;
  const value = (fact: Fact) =>
    fact.value === null
      ? text.absent
      : fact.field === "action" || fact.field === "target.what"
        ? (text.values[fact.value] ?? fact.value)
        : fact.value;
  return (
    <dl>
      {[...fields].map(([field, facts], index) => (
        <div key={field}>
          <dt>
            {field === "actor.exe" && fields.has("target.exe")
              ? text.startedBy
              : (text.fields[field] ?? field)}
          </dt>
          <dd>
            {facts.map(value).join(", ")}
            {alert.facts_more > 0 && index === fields.size - 1 && ` ${text.more(alert.facts_more)}`}
          </dd>
        </div>
      ))}
      {count && (
        <div>
          <dt>{text.count}</dt>
          <dd>
            {text.events(alert.count ?? 1)}
            {alert.repeat && `, ${text.again}`}
          </dd>
        </div>
      )}
      {alert.note && (
        <div>
          <dt>{text.note}</dt>
          <dd>{alert.note}</dd>
        </div>
      )}
    </dl>
  );
}
