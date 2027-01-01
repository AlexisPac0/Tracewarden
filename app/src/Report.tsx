import { useState } from "react";
import type { Api } from "./api";
import { Trouble, useAct } from "./Normal";
import { Command } from "./parts";
import { commands } from "./system";
import { useText } from "./text";

type Props = {
  api: Pick<Api, "report" | "openReports">;
  /** The number of the alert. */
  seq: number;
};

/** A text that tells a false alarm, to copy on GitHub. It is read before, and nothing is sent from here (ADR 0068). */
export function Report({ api, seq }: Props) {
  const text = useText();
  const words = text.report;
  const [told, setTold] = useState<string>();
  const { waiting, trouble, run } = useAct();
  const write = () =>
    run(
      async () => setTold(await api.report(seq)),
      () => {},
    );
  if (told === undefined) {
    return (
      <div className="normal">
        <button type="button" className="second" disabled={waiting} onClick={write}>
          {waiting ? words.writing : words.write}
        </button>
        <Trouble trouble={trouble} command={commands().report(seq)} />
      </div>
    );
  }
  return (
    <section className="stopped-now" aria-label={words.title}>
      <h3>{words.title}</h3>
      <p>{words.note}</p>
      <Command>{told}</Command>
      <div className="actions">
        <button
          type="button"
          className="second"
          disabled={waiting}
          onClick={() =>
            run(
              () => api.openReports(),
              () => {},
            )
          }
        >
          {words.open}
        </button>
      </div>
      <Trouble trouble={trouble} />
    </section>
  );
}
