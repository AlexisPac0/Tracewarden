import { useState } from "react";
import type { Api, KeptOut as Kept, Stopped as One, State } from "./api";
import { Ask, Trouble, useAct } from "./Normal";
import { commands } from "./system";
import { useText } from "./text";
import { when } from "./time";

type Acts = Pick<Api, "resume" | "end" | "letIn" | "allowTool">;
type Props = {
  api: Acts;
  state: Pick<State, "stopped" | "kept_out">;
  /** Once one goes on, or is ended. */
  done: () => void;
  now: number;
};

/** What was stopped, the latest first. A tool that controls this machine runs several processes, and is one thing to answer: they are together. */
function byTool(stopped: readonly One[]): [One, ...One[]][] {
  const rows: [One, ...One[]][] = [];
  for (const one of stopped) {
    const same = one.tool === null ? undefined : rows.find(([first]) => first.tool === one.tool);
    if (same) same.push(one);
    else rows.push([one]);
  }
  return rows;
}

/** The programs that encrypted files, took passwords away or controlled this machine, or that their owner had stopped, and what was done (ADR 0030, ADR 0050, ADR 0052,
 * ADR 0061). Nothing when there is none. */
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
            {kept_out.map((kept) => (
              <KeptOut key={kept.program} kept={kept} api={api} done={done} />
            ))}
            {byTool(stopped).map((all) => (
              <Row
                key={`${all[0].time} ${all[0].pid} ${all[0].role}`}
                all={all}
                api={api}
                done={done}
                now={now}
              />
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

type RowProps = { all: [One, ...One[]]; api: Acts; done: () => void; now: number };

function Row({ all, api, done, now }: RowProps) {
  const text = useText();
  const [asks, setAsks] = useState(false);
  const { waiting, trouble, run } = useAct();
  const [one] = all;
  const { tool } = one;
  const paused = all.filter((process) => process.paused).map((process) => process.pid);
  const closed = all.reduce((sum, process) => sum + process.closed, 0);
  const end = async () => {
    for (const pid of paused) await api.end(pid);
  };
  return (
    <>
      <tr>
        <th scope="row">
          <Program program={one.program} tool={tool} />
        </th>
        <td>
          {text.roles[one.role] ?? one.role}
          <br />
          <span className="quiet">{when(one.time, now, text)}</span>
        </td>
        <td>
          {text.outcomes(one.outcome)}
          {one.others > 0 && `, ${text.withOthers(one.others)}`}
          {closed > 0 && `, ${text.closedConnections(closed)}`}
        </td>
        <td>
          {paused.length > 0 && (
            <div className="actions">
              <button
                type="button"
                className="second"
                disabled={waiting || asks}
                onClick={() => (tool === null ? run(() => api.resume(one.pid), done) : setAsks(true))}
              >
                {tool === null ? text.letItGoOn : text.allow(tool)}
              </button>
              <button type="button" className="first" disabled={waiting} onClick={() => run(end, done)}>
                {text.endIt}
              </button>
            </div>
          )}
          <Trouble
            trouble={trouble}
            command={
              tool === null
                ? `sudo tracewarden resume ${one.pid}   # ${text.or} sudo kill -KILL ${one.pid}`
                : `sudo kill -KILL ${paused.join(" ")}`
            }
          />
        </td>
      </tr>
      {asks && tool !== null && paused.length > 0 && (
        <Allow tool={tool} program={one.program} api={api} done={done} cancel={() => setAsks(false)} />
      )}
    </>
  );
}

function Program({ program, tool }: { program: string | null; tool: string | null }) {
  const text = useText();
  const path = program === null ? text.alreadyGone : <code>{program}</code>;
  if (tool === null) return path;
  return (
    <>
      <b>{tool}</b>
      <br />
      {path}
    </>
  );
}

type AllowProps = {
  tool: string;
  program: string | null;
  api: Acts;
  done: () => void;
  cancel: () => void;
};

/** Its name is enough, wherever it is: the question warns of those who call and ask for it. */
function Allow({ tool, program, api, done, cancel }: AllowProps) {
  return (
    <tr>
      <td colSpan={4}>
        <Ask
          subject={{ right: "control", program: program ?? "", script: null, tool }}
          act={() => api.allowTool(tool)}
          done={done}
          cancel={cancel}
          command={commands().allow(tool)}
        />
      </td>
    </tr>
  );
}

type KeptOutProps = { kept: Kept; api: Acts; done: () => void };

function KeptOut({ kept: { program, tool, named }, api, done }: KeptOutProps) {
  const text = useText();
  const [asks, setAsks] = useState(false);
  const { waiting, trouble, run } = useAct();
  const letIn = tool === null ? text.letItIn : text.allow(tool);
  return (
    <>
      <tr>
        <th scope="row">
          <Program program={program} tool={tool} />
        </th>
        <td>{tool !== null ? text.roles.controller : named ? text.roles.named : text.roles.reader}</td>
        <td>
          <strong>{text.isKeptOut}</strong>
        </td>
        <td>
          <button
            type="button"
            className="second"
            disabled={waiting || asks}
            onClick={() => (tool === null ? run(() => api.letIn(program), done) : setAsks(true))}
          >
            {waiting ? text.waitsForPassword : letIn}
          </button>
          <Trouble trouble={trouble} command={`tracewarden resume "${program}"`} />
        </td>
      </tr>
      {asks && tool !== null && (
        <Allow tool={tool} program={program} api={api} done={done} cancel={() => setAsks(false)} />
      )}
    </>
  );
}
