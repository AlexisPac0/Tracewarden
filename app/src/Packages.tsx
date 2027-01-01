import { useEffect, useState } from "react";
import type { Packages as Answer, Api } from "./api";
import { Trouble, useAct } from "./Normal";
import { useText } from "./text";
import { when } from "./time";

type Props = {
  api: Pick<Api, "packages" | "updatePackages" | "packagesDaily" | "choosePackagesDaily">;
  /** Opens the sheet on what to do. */
  read: (topic: string) => void;
  now: number;
};

/** The packages of npm and Python, compared with the list of those that are malicious (ADR 0065). Only when asked, and it asks before the one connection that it needs. */
export function Packages({ api, read, now }: Props) {
  const text = useText();
  const words = text.packages;
  // `null` once we know that there is no list.
  const [answer, setAnswer] = useState<Answer | null>();
  const [downloads, setDownloads] = useState(false);
  const [isDaily, setIsDaily] = useState(false);
  const { waiting, trouble, run } = useAct();
  useEffect(() => {
    let left = false;
    // Off is what it is for nearly everyone.
    api.packagesDaily().then(
      (on) => left || setIsDaily(on),
      () => {},
    );
    return () => {
      left = true;
    };
  }, [api]);
  const look = async () => setAnswer(await api.packages());
  const check = () => {
    setDownloads(false);
    run(look, () => {});
  };
  const update = () => {
    setDownloads(true);
    run(
      async () => {
        await api.updatePackages();
        await look();
      },
      () => {},
    );
  };
  const choose = (on: boolean) => {
    setDownloads(on);
    run(
      async () => {
        await api.choosePackagesDaily(on);
        setIsDaily(on);
        // That of today is of use now.
        if (on && (!answer || answer.is_old)) {
          await api.updatePackages();
          await look();
        }
      },
      () => {},
    );
  };
  const working = downloads ? words.downloading : text.looking;
  return (
    <section className="panel" aria-label={words.title}>
      <div className="heading">
        <h2>{words.title}</h2>
        <p>{words.note}</p>
      </div>
      {answer ? (
        <Found answer={answer} now={now} />
      ) : (
        <p className="empty">{answer === null ? words.needsList : words.means}</p>
      )}
      <div className="actions under">
        {answer === null || answer?.is_old ? (
          <button type="button" className="first" disabled={waiting} onClick={update}>
            {waiting ? working : answer === null ? words.download : words.update}
          </button>
        ) : (
          <button type="button" className={answer ? "second" : "first"} disabled={waiting} onClick={check}>
            {waiting ? working : answer ? text.lookAgain : words.check}
          </button>
        )}
        {answer && answer.bad.length > 0 && (
          <button type="button" className="first" onClick={() => read("malicious-packages")}>
            {words.next}
          </button>
        )}
      </div>
      <label className="choice">
        <input
          type="checkbox"
          checked={isDaily}
          disabled={waiting}
          onChange={(event) => choose(event.target.checked)}
        />
        <span>
          <strong>{words.daily}</strong>
          <span className="quiet">{words.dailyMeans}</span>
        </span>
      </label>
      <Trouble trouble={trouble} command="tracewarden packages --update" />
    </section>
  );
}

function Found({ answer, now }: { answer: Answer; now: number }) {
  const text = useText();
  const words = text.packages;
  const { bad, looked_at, list_names, list_made, is_cut, is_old } = answer;
  const count = (n: number) => new Intl.NumberFormat(text.lang).format(n);
  return (
    <div className="projects">
      <p role="status">
        <strong>{bad.length > 0 ? words.some(bad.length) : words.none}</strong>{" "}
        {words.compared(looked_at, count(list_names), when(list_made, now, text))}
        {is_cut && ` ${text.tooMany}`}
      </p>
      {is_old && <p>{words.old}</p>}
      {bad.length > 0 && (
        <>
          <p>{words.done}</p>
          <ul>
            {bad.map(({ registry, name, version, folder, only_this_version }) => (
              <li key={`${registry} ${name} ${version} ${folder}`}>
                <strong>
                  {name} {version}
                </strong>{" "}
                ({registry === "npm" ? "npm" : "Python"}
                {only_this_version && `, ${words.oneVersion}`})<br />
                <code>{folder}</code>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
