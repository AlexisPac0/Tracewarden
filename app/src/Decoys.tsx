import { useCallback, useEffect, useState } from "react";
import { type Decoys as Answer, type Api, type Failure, failure } from "./api";
import { useText } from "./text";

/** How many there are once all of them are put. */
const ALL = 3;

type Props = { api: Pick<Api, "decoys" | "putDecoys" | "removeDecoys"> };

/** The false secrets in the home of the user (ADR 0056): what they are for, where they are, and two buttons. */
export function Decoys({ api }: Props) {
  const text = useText();
  const [answer, setAnswer] = useState<Answer>();
  const [unknown, setUnknown] = useState<Failure>();
  const [waiting, setWaiting] = useState(false);
  const ask = useCallback((what: () => Promise<Answer>) => {
    setWaiting(true);
    setUnknown(undefined);
    what()
      .then(setAnswer, (error: unknown) => setUnknown(failure(error)))
      .finally(() => setWaiting(false));
  }, []);
  // Once when the screen opens: to look is to read them.
  useEffect(() => ask(api.decoys), [ask, api]);
  if (!answer && !unknown) return null;
  const { list, taken, failed } = answer ?? { list: [], taken: [], failed: [] };
  return (
    <section className="panel" aria-label={text.decoys}>
      <div className="heading">
        <h2>{text.decoys}</h2>
        <p>{text.decoysNote}</p>
      </div>
      {list.length === 0 ? <p className="empty">{text.noDecoys}</p> : <Those list={list} />}
      <div className="actions under">
        {list.length < ALL && (
          <button type="button" className="first" disabled={waiting} onClick={() => ask(api.putDecoys)}>
            {list.length === 0 ? text.putDecoys : text.putMissing}
          </button>
        )}
        {list.length > 0 && (
          <button type="button" className="second" disabled={waiting} onClick={() => ask(api.removeDecoys)}>
            {text.removeDecoys}
          </button>
        )}
      </div>
      <div role="alert">
        {taken.map((path) => (
          <p key={path}>{text.isYours(path)}</p>
        ))}
        {failed.map(({ path, why }) => (
          <p key={path}>
            {text.didNotWork}{" "}
            <span className="message">
              {path}: {why}
            </span>
          </p>
        ))}
        {unknown && (
          <p>
            {text.didNotWork} <span className="message">{unknown.message}</span>
          </p>
        )}
      </div>
    </section>
  );
}

function Those({ list }: Pick<Answer, "list">) {
  const text = useText();
  return (
    <>
      <div className="scroll">
        <table className="boxed">
          <thead>
            <tr>
              <th scope="col">{text.looksLike}</th>
              <th scope="col">{text.where}</th>
            </tr>
          </thead>
          <tbody>
            {list.map(({ kind, path }) => (
              <tr key={path}>
                <th scope="row">{text.decoyKinds[kind]}</th>
                <td>
                  <code>{path}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="quiet under">{text.neverWrite}</p>
    </>
  );
}
