import { useCallback, useEffect, useState } from "react";
import type { Api, Aside as One } from "./api";
import { Trouble, useAct } from "./Normal";
import { commands } from "./system";
import { useText } from "./text";
import { when } from "./time";

type Acts = Pick<Api, "aside" | "putBack">;

/** What was set aside, with a button to put each back (ADR 0063). Nothing when there is none. */
export function Aside({ api, now }: { api: Acts; now: number }) {
  const text = useText();
  const [all, setAll] = useState<One[]>([]);
  const look = useCallback(() => {
    api.aside().then(setAll, () => {});
  }, [api]);
  useEffect(look, [look]);
  if (all.length === 0) return null;
  return (
    <section className="panel" aria-label={text.aside}>
      <div className="heading">
        <h2>{text.aside}</h2>
        <p>{text.asideNote}</p>
      </div>
      <div className="scroll">
        <table className="boxed">
          <thead>
            <tr>
              <th scope="col">{text.asideWhat}</th>
              <th scope="col">{text.asideRuns}</th>
              <th scope="col">{text.asideWhen}</th>
              <td />
            </tr>
          </thead>
          <tbody>
            {all.map((one) => (
              <Row key={one.id} one={one} api={api} done={look} now={now} />
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Row({ one, api, done, now }: { one: One; api: Acts; done: () => void; now: number }) {
  const text = useText();
  const [asks, setAsks] = useState(false);
  const { waiting, trouble, run } = useAct();
  const { id, kind, place, runs, at, of_system } = one;
  return (
    <tr>
      <th scope="row">
        {text.clean.kinds[kind] ?? kind}
        <br />
        <code>{place}</code>
      </th>
      <td>
        <code>{runs}</code>
      </td>
      <td>{when(at, now, text)}</td>
      <td>
        {asks ? (
          <div className="normal-ask">
            <p>{text.putBackAsks}</p>
            <div className="actions">
              <button
                type="button"
                className="second"
                disabled={waiting}
                onClick={() => run(() => api.putBack(id), done)}
              >
                {waiting ? text.puttingBack : text.putBack}
              </button>
              {!waiting && (
                <button type="button" className="second" onClick={() => setAsks(false)}>
                  {text.cancel}
                </button>
              )}
            </div>
            <Trouble trouble={trouble} command={commands().putBack(id, of_system)} />
          </div>
        ) : (
          <button type="button" className="second" onClick={() => setAsks(true)}>
            {text.putBack}
          </button>
        )}
      </td>
    </tr>
  );
}
