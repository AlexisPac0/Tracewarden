import { useState } from "react";
import type { Alert, Api, Approval, Fact, Sheet, Stopped } from "./api";
import { Clean } from "./Clean";
import { about, type Group, isHigh, isSeen, keyOf } from "./groups";
import { Markdown } from "./Markdown";
import { ItIsNormal, isSame } from "./Normal";
import { Level } from "./parts";
import { Report } from "./Report";
import { type StopActs, Stops } from "./Stop";
import { StoryOf } from "./Story";
import { parse, section } from "./sheet";
import { commands } from "./system";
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
  /** What was said to be normal. */
  approvals: readonly Approval[];
  /** Says that what an alert is about is normal. */
  approve: (seq: number) => Promise<void>;
  /** Once something was approved, or stopped. */
  approved: () => void;
  /** Stops the program of an alert, and sets aside what would start it again. */
  acts: StopActs & Pick<Api, "clean" | "setAside">;
  /** What happened around an alert. */
  story: Api["story"];
  /** Tells a false alarm. */
  reports: Pick<Api, "report" | "openReports">;
  /** What was stopped lately. */
  stopped: readonly Stopped[];
  now: number;
};

export function Alerts(props: Props) {
  const { groups, waiting, older, sheets, seen, setSeen, picked, pick, read, now } = props;
  const { approvals, approve, approved, acts, story, reports, stopped } = props;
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
          setSeen={(alerts, now) => setSeen(alerts.map(keyOf), now)}
          read={read}
          approvals={approvals}
          approve={approve}
          approved={approved}
          acts={acts}
          story={story}
          reports={reports}
          stopped={stopped}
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
  setSeen: (alerts: readonly Alert[], seen: boolean) => void;
} & Pick<
  Props,
  "read" | "approvals" | "approve" | "approved" | "acts" | "story" | "reports" | "stopped" | "now"
>;

/** Most others of a group told one by one. */
const MOST = 20;

/** Most programs of a group that have their button. */
const MOST_NORMAL = 5;

function Detail(props: DetailProps) {
  const { group, alert, sheet, seen, setSeen, read, acts, story, reports, stopped, approved, now } = props;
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
      <StoryOf key={alert.seq} alert={alert} ask={story} now={now} />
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
      <Stops
        api={acts}
        alerts={[alert, ...group.alerts]}
        stopped={stopped}
        done={approved}
        next={() => read("stopped-programs")}
        now={now}
      />
      {alert.process && <Clean key={`clean ${alert.seq}`} api={acts} seq={alert.seq} done={approved} />}
      <Normals {...props} />
      <Report key={`report ${alert.seq}`} api={reports} seq={alert.seq} />
      <div className="actions">
        <button type="button" className="first" onClick={() => setSeen(group.alerts, !seen)}>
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

/** What can be said to be normal in a group: a rule often tells several programs at the same time. */
function Normals({ group, alert, setSeen, approvals, approve, approved, now }: DetailProps) {
  const text = useText();
  // Of each, the alert that is shown, or the latest.
  const alerts = [alert, ...group.alerts];
  const subjects = alerts.flatMap(({ normal, seq }, index) => {
    const isFirst =
      alerts.findIndex((other) => normal && other.normal && isSame(other.normal, normal)) === index;
    return normal && isFirst ? [{ normal, seq }] : [];
  });
  return subjects.slice(0, MOST_NORMAL).map(({ normal, seq }) => {
    const about = group.alerts.filter((other) => other.normal && isSame(other.normal, normal));
    const last = Math.max(...about.map(({ time }) => time));
    const known = approvals.find((approval) => isSame(approval, normal) && approval.at >= last);
    if (known) {
      return (
        <p key={seq} className="quiet refused">
          {text.saidNormal(when(known.at, now, text))}
        </p>
      );
    }
    return (
      <ItIsNormal
        key={seq}
        subject={normal}
        refused={normal.refused}
        changed={normal.changed}
        named={subjects.length > 1}
        act={() => approve(seq)}
        done={() => {
          setSeen(about, true);
          approved();
        }}
        command={commands().approve(seq)}
      />
    );
  });
}

/** The fields whose values have words of their own. */
const VALUED = new Set([
  "action",
  "target.what",
  "target.origin",
  "target.downloaded_from",
  "target.trap",
  "target.secret",
]);

function Facts({ alert }: { alert: Alert }) {
  const text = useText();
  // The values of a field one under the other: many names typed, many pages asked for.
  const fields = new Map<string, Fact[]>();
  // What is not known says nothing beside the rest.
  const known = alert.facts.filter((fact) => fact.value !== null);
  for (const fact of known.length > 0 ? known : alert.facts)
    fields.set(fact.field, [...(fields.get(fact.field) ?? []), fact]);
  const script = alert.normal?.script;
  if (script) fields.set("target.script", [{ field: "target.script", value: script }]);
  const count = (alert.count ?? 1) > 1 || alert.repeat;
  const isTrap = fields.has("target.trap");
  // On Windows, nobody knows who wrote it.
  if (isTrap && fields.get("actor.exe")?.[0]?.value === "unknown") fields.delete("actor.exe");
  if (fields.size === 0 && !count && !alert.note) return null;
  const value = (fact: Fact) =>
    fact.value === null
      ? text.absent
      : VALUED.has(fact.field)
        ? (text.values[fact.value] ?? fact.value)
        : fact.value;
  return (
    <dl>
      {[...fields].map(([field, facts], index) => (
        <div key={field}>
          <dt>
            {field === "actor.exe" && fields.has("target.exe")
              ? text.startedBy
              : (((isTrap && text.trapFields[field]) || text.fields[field]) ?? field)}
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
