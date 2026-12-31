import { useState } from "react";
import type { Api, State, Threat, Trial } from "./api";
import { Trouble, useAct } from "./Normal";
import { commands, fileName, onWindows } from "./system";
import { useText } from "./text";
import { when } from "./time";

type Props = {
  api: Pick<Api, "chooseStopping">;
  stopping: State["stopping"];
  /** Once it was chosen. */
  done: () => void;
  now: number;
};

const isReal = ({ mode }: Threat) => mode === "pause" || mode === "end";
const canChoose = (threat: Threat) => !threat.is_written && (isReal(threat) || threat.mode === "simulate");

/** Those that went on for long enough without a mistake, and are still only told. */
export const ready = ({ threats, connected }: State["stopping"]) =>
  threats.filter(
    (threat) =>
      connected &&
      canChoose(threat) &&
      !isReal(threat) &&
      threat.trial !== null &&
      threat.trial.quiet_days >= threat.trial.advised,
  );

/** Whether ransomware and thieves of passwords are stopped for real or only told, how the simulation goes, and to choose (ADR 0066). */
export function Stopping({ api, stopping, done, now }: Props) {
  const text = useText();
  const words = text.byItself;
  const [asks, setAsks] = useState(false);
  /** What was asked last, for the command to copy if it did not work. */
  const [wanted, setWanted] = useState(true);
  const { waiting, trouble, run } = useAct();
  const { threats, connected, trouble: unread } = stopping;
  // An older tw-core does not say it.
  if (threats.length === 0) return null;
  const told = threats.filter((threat) => canChoose(threat) && !isReal(threat));
  const real = threats.filter((threat) => canChoose(threat) && isReal(threat));
  const isReady = told.length > 0 && ready(stopping).length === told.length;
  const choose = (which: Threat[], toReal: boolean) => {
    setWanted(toReal);
    run(
      () =>
        api.chooseStopping(
          which.map(({ threat }) => threat),
          toReal,
        ),
      () => {
        setAsks(false);
        done();
      },
    );
  };
  return (
    <section className="panel" aria-label={words.title}>
      <div className="heading">
        <h2>{words.title}</h2>
        <p>{words.note}</p>
      </div>
      <div className="scroll">
        <table className="boxed">
          <tbody>
            {threats.map((threat) => (
              <Row key={threat.threat} threat={threat} now={now} />
            ))}
          </tbody>
        </table>
      </div>
      {unread && (
        <p role="alert">
          {words.unread} <span className="message">{unread}</span>
        </p>
      )}
      {!connected && <p role="alert">{words.nobody}</p>}
      {asks ? (
        <section className="normal-ask under" aria-label={words.forReal}>
          <h3>{words.forReal}</h3>
          <p>{words.mistake(onWindows())}</p>
          {!isReady && <p>{words.early}</p>}
          <p className="quiet">{words.asks(onWindows())}</p>
          <div className="actions">
            <button type="button" className="first" disabled={waiting} onClick={() => choose(told, true)}>
              {waiting ? text.waitsForPassword : words.yes}
            </button>
            {!waiting && (
              <button type="button" className="second" onClick={() => setAsks(false)}>
                {text.cancel}
              </button>
            )}
          </div>
        </section>
      ) : (
        <div className="actions under">
          {told.length > 0 && (
            <button
              type="button"
              className={isReady ? "first" : "second"}
              disabled={waiting}
              onClick={() => setAsks(true)}
            >
              {words.forReal}
            </button>
          )}
          {real.length > 0 && (
            <button type="button" className="second" disabled={waiting} onClick={() => choose(real, false)}>
              {waiting ? text.waitsForPassword : words.onlyTell}
            </button>
          )}
        </div>
      )}
      <Trouble trouble={trouble} command={commands().stopping(wanted)} />
    </section>
  );
}

function Row({ threat, now }: { threat: Threat; now: number }) {
  const text = useText();
  const words = text.byItself;
  const { mode, real_since, trial, is_written } = threat;
  return (
    <tr>
      <th scope="row">{words.who[threat.threat] ?? threat.threat}</th>
      <td>
        <b>{isReal(threat) ? words.real : mode === "off" ? words.off : words.told}</b>
        {real_since !== null && `, ${words.since(when(real_since, now, text))}`}
        {is_written && (
          <>
            <br />
            <span className="quiet">{words.written}</span>
          </>
        )}
        {!isReal(threat) && trial && <Goes trial={trial} now={now} />}
      </td>
    </tr>
  );
}

/** How the simulation goes. */
function Goes({ trial: { quiet_days, advised, would, last }, now }: { trial: Trial; now: number }) {
  const text = useText();
  const words = text.byItself;
  return (
    <>
      <br />
      <span className="quiet">
        {quiet_days >= advised ? words.enough(quiet_days) : words.days(quiet_days, advised)}
      </span>
      {last && (
        <>
          <br />
          {words.would(would)} <code title={last.program}>{fileName(last.program)}</code>,{" "}
          {when(last.time, now, text)}. {words.ifYours}
        </>
      )}
    </>
  );
}
