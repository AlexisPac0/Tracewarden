import { useState } from "react";
import type { Alert, Api, Process, Stopped, StoppedNow } from "./api";
import { Trouble, useAct } from "./Normal";
import { commands, fileName, onWindows } from "./system";
import { useText } from "./text";
import { when } from "./time";

export type StopActs = Pick<Api, "stop" | "resume" | "end">;

type Props = {
  api: StopActs;
  /** The alerts to look at: a rule often tells several programs at the same time. */
  alerts: readonly Alert[];
  /** What was stopped lately. */
  stopped: readonly Stopped[];
  /** Once something was stopped, goes on or is ended. */
  done: () => void;
  /** Opens the sheet on what comes next. */
  next: () => void;
  now: number;
};

/** Most programs of a group that have their button. */
const MOST = 5;

/** What is still paused since it was stopped from this alert, if it was. */
const isStoppedFrom = (stopped: readonly Stopped[], seq: number, pid: number) =>
  stopped.find((one) => one.alert === seq && one.pid === pid && one.paused);

const nameOf = ({ pid, program }: Process) => (program === null ? String(pid) : fileName(program));

/** Has the program of an alert stopped, with what it started (ADR 0061). */
export function Stops({ alerts, ...props }: Props) {
  const text = useText();
  // Those that were stopped from here stay, whatever became of them.
  const [touched, setTouched] = useState<ReadonlySet<number>>(new Set());
  // Of each process, the alert that is shown, or the latest.
  const each = alerts.flatMap(({ process, seq }, index) => {
    const isFirst = alerts.findIndex((other) => other.process?.pid === process?.pid) === index;
    return process && isFirst ? [{ process, seq }] : [];
  });
  if (each.length === 0) return null;
  const isShown = ({ process, seq }: (typeof each)[number]) =>
    process.there || touched.has(process.pid) || isStoppedFrom(props.stopped, seq, process.pid);
  const shown = each.filter(isShown).slice(0, MOST);
  const over = each.filter((one) => !isShown(one)).length;
  const names = shown.map(({ process }) => nameOf(process));
  return (
    <>
      {shown.map(({ process, seq }) => {
        const name = nameOf(process);
        const isAlone = names.filter((other) => other === name).length === 1;
        return (
          <Stop
            key={process.pid}
            process={process}
            seq={seq}
            name={each.length === 1 ? null : isAlone ? name : `${name} (${process.pid})`}
            touch={() => setTouched((all) => new Set(all).add(process.pid))}
            {...props}
          />
        );
      })}
      {over > 0 && <p className="quiet refused">{each.length === 1 ? text.isOver : text.areOver(over)}</p>}
    </>
  );
}

type StopProps = Omit<Props, "alerts"> & {
  process: Process;
  seq: number;
  /** What to call it, when others are next to it. */
  name: string | null;
  /** Once it was asked for. */
  touch: () => void;
};

function Stop({ api, process, seq, name, touch, stopped, done, next, now }: StopProps) {
  const text = useText();
  const [asks, setAsks] = useState(false);
  const [result, setResult] = useState<StoppedNow>();
  const { waiting, trouble, run } = useAct();
  const label = name === null ? text.stopIt : text.stopThis(name);
  const stop = () =>
    run(
      async () => {
        setResult(await api.stop(seq));
        touch();
      },
      () => {
        setAsks(false);
        done();
      },
    );
  if (result) return <Done api={api} result={result} done={done} next={next} />;
  const known = isStoppedFrom(stopped, seq, process.pid);
  if (known) {
    const before = { ...known, state: "paused", left: 0, shut_out: false };
    return <Done api={api} result={before} since={when(known.time, now, text)} done={done} next={next} />;
  }
  // What is ended there is lost, and nothing is on Linux.
  const needsYes = onWindows();
  return (
    <div className="normal">
      {asks ? (
        <section className="normal-ask" aria-label={label}>
          <h3>{label}</h3>
          <p>
            <code>{process.program ?? process.pid}</code>
          </p>
          <p>{text.stopEnds}</p>
          <div className="actions">
            <button type="button" className="first stop" disabled={waiting} onClick={stop}>
              {waiting ? text.stopping : text.stopNow}
            </button>
            {!waiting && (
              <button type="button" className="second" onClick={() => setAsks(false)}>
                {text.cancel}
              </button>
            )}
          </div>
        </section>
      ) : (
        <button
          type="button"
          className="second stop"
          disabled={waiting}
          onClick={() => (needsYes ? setAsks(true) : stop())}
        >
          {waiting ? text.stopping : label}
        </button>
      )}
      <Trouble trouble={trouble} command={commands().stop(seq)} />
    </div>
  );
}

type DoneProps = {
  api: StopActs;
  result: Pick<StoppedNow, "state" | "pid" | "program" | "others" | "left" | "shut_out">;
  /** Since when, if it was not just now. */
  since?: string;
  done: () => void;
  next: () => void;
};

/** What was done, or why nothing was, and what one can still do about it. */
function Done({ api, result, since, done, next }: DoneProps) {
  const text = useText();
  const [after, setAfter] = useState<"goesOn" | "ended">();
  const { waiting, trouble, run } = useAct();
  const { state, pid, others, left, shut_out } = result;
  const why = text.notStopped[state];
  if (why !== undefined) {
    return (
      <p className="stopped-now" role="status">
        {why}
      </p>
    );
  }
  const did = (what: "goesOn" | "ended") => () => {
    setAfter(what);
    done();
  };
  return (
    <section className="stopped-now" aria-label={text.wasStopped} role="status">
      {after ? (
        <p>{text.afterStop[after]}</p>
      ) : (
        <>
          <p>
            <b>{text.stoppedAs[state] ?? state}</b>
            {since && `, ${since}`}
            {others > 0 && `, ${text.withOthers(others)}`}. {state === "paused" && text.losesNothing}
            {shut_out && ` ${text.andShutOut}`}
          </p>
          {left > 0 && <p>{text.leftOthers(left)}</p>}
        </>
      )}
      <div className="actions">
        {state === "paused" && !after && (
          <>
            <button
              type="button"
              className="second"
              disabled={waiting}
              onClick={() => run(() => api.resume(pid), did("goesOn"))}
            >
              {text.letItGoOn}
            </button>
            <button
              type="button"
              className="second stop"
              disabled={waiting}
              onClick={() => run(() => api.end(pid), did("ended"))}
            >
              {text.endIt}
            </button>
          </>
        )}
        {after !== "goesOn" && (
          <button type="button" className="second" onClick={next}>
            {text.whatStartsIt}
          </button>
        )}
      </div>
      <Trouble trouble={trouble} command={`sudo tracewarden resume ${pid}`} />
    </section>
  );
}
