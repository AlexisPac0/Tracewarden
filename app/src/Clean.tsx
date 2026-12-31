import { useState } from "react";
import type { Api, Item, Looked, SetAside } from "./api";
import { Trouble, useAct } from "./Normal";
import { commands } from "./system";
import { useText } from "./text";

type Props = {
  api: Pick<Api, "clean" | "setAside">;
  /** The number of the alert. */
  seq: number;
  /** Once something was set aside. */
  done: () => void;
};

const isMovable = ({ who }: Item) => who === "mine" || who === "system";

/** What would start the programs of an alert again, and a button to set it aside (ADR 0063). */
export function Clean({ api, seq, done }: Props) {
  const text = useText();
  const words = text.clean;
  const [looked, setLooked] = useState<Looked>();
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  const [result, setResult] = useState<SetAside[]>();
  const { waiting, trouble, run } = useAct();
  const look = () =>
    run(
      async () => {
        const found = await api.clean(seq);
        setLooked(found);
        const wanted = found.items.filter((item) => item.is_chosen && isMovable(item));
        setChosen(new Set(wanted.map(({ id }) => id)));
      },
      () => {},
    );
  const aside = () => run(async () => setResult(await api.setAside(seq, [...chosen])), done);
  if (result) return <Result result={result} />;
  if (!looked) {
    return (
      <div className="normal">
        <button type="button" className="second" disabled={waiting} onClick={look}>
          {waiting ? words.looking : words.look}
        </button>
        <Trouble trouble={trouble} command={commands().clean(seq)} />
      </div>
    );
  }
  const starts = looked.items.filter(({ why }) => why !== "itself");
  const programs = looked.items.filter(({ why }) => why === "itself");
  const toggle = (id: string) =>
    setChosen((all) => (all.has(id) ? new Set([...all].filter((one) => one !== id)) : new Set(all).add(id)));
  const list = (items: Item[]) => (
    <ul className="things">
      {items.map((item) => (
        <Thing key={item.id} item={item} isChosen={chosen.has(item.id)} toggle={() => toggle(item.id)} />
      ))}
    </ul>
  );
  return (
    <section className="stopped-now" aria-label={words.title}>
      <h3>{words.title}</h3>
      {starts.length === 0 ? <p role="status">{words.nothing(looked.looked_at)}</p> : list(starts)}
      {programs.length > 0 && (
        <>
          <p>{words.itself}</p>
          {list(programs)}
        </>
      )}
      <Paths title={words.changed} paths={looked.changed} />
      <Paths title={words.unknown} paths={looked.unknown} />
      {looked.items.some(isMovable) && (
        <>
          <p className="quiet">{words.note}</p>
          <div className="actions">
            <button type="button" className="first" disabled={waiting || chosen.size === 0} onClick={aside}>
              {waiting ? words.setting : words.aside(chosen.size)}
            </button>
          </div>
        </>
      )}
      <Trouble trouble={trouble} command={commands().clean(seq)} />
    </section>
  );
}

function Paths({ title, paths }: { title: string; paths: string[] }) {
  if (paths.length === 0) return null;
  return (
    <div>
      <p>{title}</p>
      <ul className="others">
        {paths.map((path) => (
          <li key={path}>
            <code>{path}</code>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Thing({ item, isChosen, toggle }: { item: Item; isChosen: boolean; toggle: () => void }) {
  const { clean: words, colon } = useText();
  const { kind, place, runs, why, who } = item;
  const isProgram = why === "itself";
  const said = (
    <span>
      <span>
        {words.kinds[kind] ?? kind}
        {colon} <code>{place}</code>
      </span>
      {!isProgram && runs !== place && (
        <span>
          {words.runs}
          {colon} <code>{runs}</code>
        </span>
      )}
      <span className="quiet">
        {words.why[why]} {words.who[who]}
      </span>
    </span>
  );
  if (!isMovable(item)) return <li>{said}</li>;
  return (
    <li>
      <label>
        <input type="checkbox" checked={isChosen} onChange={toggle} />
        {said}
      </label>
    </li>
  );
}

function Result({ result }: { result: SetAside[] }) {
  const { clean: words, colon } = useText();
  const done = result.filter(({ failed }) => failed === null);
  const failed = result.filter(({ failed }) => failed !== null);
  return (
    <section className="stopped-now" aria-label={words.done} role="status">
      {done.length > 0 && (
        <>
          <p>
            <b>{words.done}</b>
            {colon}
          </p>
          <ul className="others">
            {done.map(({ id, place }) => (
              <li key={id}>
                <code>{place}</code>
              </li>
            ))}
          </ul>
          <p>
            {words.note} {words.where}
          </p>
        </>
      )}
      {failed.map(({ id, place, failed }) => (
        <p key={id} className="changed">
          {words.failed}
          {colon} <code>{place}</code> ({failed === "declined" ? words.declined : failed})
        </p>
      ))}
    </section>
  );
}
