import { useState } from "react";
import type { Api, State } from "./api";
import { Trouble, useAct } from "./Normal";
import { commands } from "./system";
import { useText } from "./text";
import { when } from "./time";

type CutProps = { network: State["network"]; cut: Api["cutNetwork"]; done: () => void };

/** Cuts the network, in the menu: two clicks away from every screen, and no password (ADR 0051). */
export function CutNetwork({ network, cut, done }: CutProps) {
  const text = useText();
  const [open, setOpen] = useState(false);
  const { waiting, trouble, run } = useAct();
  const cutIt = () => {
    setOpen(false);
    done();
  };
  // An older tw-core does not say it, and cannot cut it.
  if (network.state === "" || network.state === "cut") return null;
  if (!open) {
    return (
      <button type="button" className="cut" onClick={() => setOpen(true)}>
        {text.cutNetwork}
      </button>
    );
  }
  return (
    <section className="cut-ask" aria-label={text.cutNetwork}>
      <p>{text.cutMeans}</p>
      <button type="button" className="cut cut-now" disabled={waiting} onClick={() => run(cut, cutIt)}>
        {waiting ? text.cutting : text.cutNow}
      </button>
      {!waiting && (
        <button type="button" className="second" onClick={() => setOpen(false)}>
          {text.cancel}
        </button>
      )}
      <Trouble trouble={trouble} command={commands().cut} />
    </section>
  );
}

type IsCutProps = {
  network: State["network"];
  giveBack: Api["giveNetworkBack"];
  done: () => void;
  /** Opens the sheet on what to do meanwhile. */
  read: () => void;
  now: number;
};

/** Says on every screen that the network is cut, and gives it back. */
export function NetworkIsCut({ network, giveBack, done, read, now }: IsCutProps) {
  const text = useText();
  const { waiting, trouble, run } = useAct();
  if (network.state !== "cut") return null;
  return (
    <section className="is-cut" aria-label={text.networkIsCut}>
      <div>
        <h2>{text.networkIsCut}</h2>
        <p>
          {network.since !== null && `${text.cutSince(when(network.since, now, text))} `}
          {text.nothingLeaves}
        </p>
      </div>
      <div className="actions">
        <button type="button" className="second" onClick={read}>
          {text.whatNow}
        </button>
        <button type="button" className="first" disabled={waiting} onClick={() => run(giveBack, done)}>
          {waiting ? text.waitsForPassword : text.giveNetworkBack}
        </button>
      </div>
      <Trouble trouble={trouble} command={commands().giveBack} />
    </section>
  );
}
