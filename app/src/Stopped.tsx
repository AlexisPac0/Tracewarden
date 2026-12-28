import type { Api, Stopped as One, State } from "./api";
import { Trouble, useAct } from "./Normal";
import { useText } from "./text";
import { when } from "./time";

type Acts = Pick<Api, "resume" | "end" | "letIn">;
type Props = {
  api: Acts;
  state: Pick<State, "stopped" | "kept_out">;
  /** Once one goes on, or is ended. */
  done: () => void;
  now: number;
};

/** The programs that encrypted files or took passwords away, and what was done (ADR 0030, ADR 0050). Nothing when there is none. */
export function Stopped({ api, state: { stopped, kept_out }, done, now }: Props) {
  const text = useText();
  if (stopped.length === 0 && kept_out.length === 0) return null;
  return (
    <section className="panel" aria-label={text.stopped}>
      <div className="heading">
        <h2>{text.stopped}</h2>
        <p>{text.stoppedNote}</p>
      </div>
      <div className="scroll">
        <table className="boxed">
          <thead>
            <tr>
              <th scope="col">{text.program}</th>
              <th scope="col">{text.whatItDid}</th>
              <th scope="col">{text.whatWasDone}</th>
              <td />
            </tr>
          </thead>
          <tbody>
            {kept_out.map((program) => (
              <KeptOut key={program} program={program} letIn={api.letIn} done={done} />
            ))}
            {stopped.map((one) => (
              <Row key={`${one.time} ${one.pid} ${one.role}`} one={one} api={api} done={done} now={now} />
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Row({ one, api, done, now }: { one: One; api: Acts; done: () => void; now: number }) {
  const text = useText();
  const { waiting, trouble, run } = useAct();
  return (
    <tr>
      <th scope="row">{one.program === null ? text.alreadyGone : <code>{one.program}</code>}</th>
      <td>
        {text.roles[one.role] ?? one.role}
        <br />
        <span className="quiet">{when(one.time, now, text)}</span>
      </td>
      <td>
        {text.outcomes(one.outcome)}
        {one.closed > 0 && `, ${text.closedConnections(one.closed)}`}
      </td>
      <td>
        {one.paused && (
          <div className="actions">
            <button
              type="button"
              className="second"
              disabled={waiting}
              onClick={() => run(() => api.resume(one.pid), done)}
            >
              {text.letItGoOn}
            </button>
            <button
              type="button"
              className="first"
              disabled={waiting}
              onClick={() => run(() => api.end(one.pid), done)}
            >
              {text.endIt}
            </button>
          </div>
        )}
        <Trouble
          trouble={trouble}
          command={`sudo tracewarden resume ${one.pid}   # ${text.or} sudo kill -KILL ${one.pid}`}
        />
      </td>
    </tr>
  );
}

type KeptOutProps = { program: string; letIn: Api["letIn"]; done: () => void };

function KeptOut({ program, letIn, done }: KeptOutProps) {
  const text = useText();
  const { waiting, trouble, run } = useAct();
  return (
    <tr>
      <th scope="row">
        <code>{program}</code>
      </th>
      <td>{text.roles.reader}</td>
      <td>
        <strong>{text.isKeptOut}</strong>
      </td>
      <td>
        <button
          type="button"
          className="second"
          disabled={waiting}
          onClick={() => run(() => letIn(program), done)}
        >
          {waiting ? text.waitsForPassword : text.letItIn}
        </button>
        <Trouble trouble={trouble} command={`tracewarden resume "${program}"`} />
      </td>
    </tr>
  );
}
