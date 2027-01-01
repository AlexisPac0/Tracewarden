import { useEffect, useState } from "react";
import { Alerts, type Picked } from "./Alerts";
import type { Api } from "./api";
import { grouped, toLookAt } from "./groups";
import { Home, Trouble } from "./Home";
import { useOnce, usePoll, useStored } from "./hooks";
import { Learn } from "./Learn";
import { MachineNow } from "./MachineNow";
import { CutNetwork, NetworkIsCut } from "./Network";
import { Logo } from "./parts";
import { LANGUAGES, type Language, LanguageContext, languageOf, useText } from "./text";

const readLanguage = (stored: string | null): Language =>
  stored === "en" || stored === "fr" ? stored : languageOf(navigator.languages);
const writeLanguage = (lang: Language) => lang;

export function App({ api }: { api: Api }) {
  const [lang, setLang] = useStored("language", readLanguage, writeLanguage);
  return (
    <LanguageContext value={lang}>
      <div className="app" lang={lang}>
        <Screens api={api} setLang={setLang} />
      </div>
    </LanguageContext>
  );
}

const SCREENS = ["home", "alerts", "machine", "learn"] as const;
type Screen = (typeof SCREENS)[number];

/** Most alerts remembered as seen: as many as `tw-core` keeps. */
const MOST_SEEN = 500;

const readSeen = (stored: string | null): ReadonlySet<string> => {
  const keys: unknown = JSON.parse(stored ?? "[]");
  return new Set(Array.isArray(keys) ? keys.filter((key) => typeof key === "string") : []);
};
const writeSeen = (seen: ReadonlySet<string>) => JSON.stringify([...seen].slice(-MOST_SEEN));

function Screens({ api, setLang }: { api: Api; setLang: (lang: Language) => void }) {
  const text = useText();
  const [screen, setScreen] = useState<Screen>("home");
  const [picked, setPicked] = useState<Picked>();
  // Changes each time that what is on screen is known to be old.
  const [turn, setTurn] = useState(0);
  const [topic, setTopic] = useState<string>();
  const [seen, setSeen] = useStored("seen", readSeen, writeSeen);
  const state = usePoll(api.state, 5_000, turn);
  const machine = usePoll(api.machine, 10_000, turn);
  // It reads many files, and changes when someone fixes something.
  const score = usePoll(api.score, 600_000);
  const sheets = useOnce(api.sheets) ?? [];
  const groups = grouped(state.data?.alerts ?? []);
  const waiting = toLookAt(groups, seen);
  const now = Date.now();

  useEffect(() => {
    // Without it, the application opens on its first screen.
    api
      .follow((asked) => {
        // The alert of a notification is more recent than what is on screen.
        setTurn((turn) => turn + 1);
        setScreen(asked.screen);
        setPicked(asked.alert ?? undefined);
      })
      .catch(() => {});
  }, [api]);

  const mark = (keys: readonly string[], isSeen: boolean) => {
    const next = new Set(seen);
    for (const key of keys) isSeen ? next.add(key) : next.delete(key);
    setSeen(next);
  };
  const look = (key: string) => {
    setPicked(key);
    setScreen("alerts");
  };
  const read = (name: string) => {
    setTopic(name);
    setScreen("learn");
  };

  // tw-core sees each change within a second or two.
  const approved = () => {
    setTimeout(() => setTurn((turn) => turn + 1), 2_000);
  };

  const shown = () => {
    // The sheets are in the application: they can be read whatever happens.
    if (screen === "learn") return <Learn sheets={sheets} topic={topic} read={read} />;
    if (state.failure) return <Trouble failure={state.failure} />;
    if (!state.data) return <main className="home quiet">{text.loading}</main>;
    if (screen === "alerts") {
      const props = { groups, waiting, sheets, seen, setSeen: mark, picked, pick: look, read, now };
      const { alerts_more, approvals, stopped } = state.data;
      return (
        <Alerts
          older={alerts_more}
          approvals={approvals.list}
          approve={api.approve}
          approved={approved}
          acts={api}
          story={api.story}
          reports={api}
          stopped={stopped}
          {...props}
        />
      );
    }
    if (screen === "machine") {
      const props = { state: state.data, machine: machine.data, score: score.data, now };
      return <MachineNow api={api} approved={approved} read={read} {...props} />;
    }
    return (
      <Home
        state={state.data}
        machine={machine.data}
        score={score.data}
        waiting={waiting}
        look={look}
        choose={() => setScreen("machine")}
        now={now}
      />
    );
  };
  return (
    <>
      <nav aria-label={text.screens}>
        <div className="brand">
          <Logo />
          Tracewarden
        </div>
        {SCREENS.map((name) => (
          <button
            type="button"
            key={name}
            aria-current={name === screen ? "page" : undefined}
            onClick={() => setScreen(name)}
          >
            {text[name]}
            {name === "alerts" && waiting.length > 0 && <span className="badge">{waiting.length}</span>}
          </button>
        ))}
        {state.data && (
          <CutNetwork
            network={state.data.network}
            cut={api.cutNetwork}
            done={() => setTurn((turn) => turn + 1)}
          />
        )}
        <LanguagePicker setLang={setLang} />
      </nav>
      <div className="screen">
        {state.data && (
          <NetworkIsCut
            network={state.data.network}
            giveBack={api.giveNetworkBack}
            done={approved}
            read={() => read("network-cut")}
            now={now}
          />
        )}
        {shown()}
      </div>
    </>
  );
}

function LanguagePicker({ setLang }: { setLang: (lang: Language) => void }) {
  const text = useText();
  return (
    <fieldset className="languages">
      <legend>{text.language}</legend>
      {(Object.keys(LANGUAGES) as Language[]).map((lang) => (
        <button
          type="button"
          key={lang}
          lang={lang}
          aria-pressed={lang === text.lang}
          onClick={() => setLang(lang)}
        >
          {LANGUAGES[lang]}
        </button>
      ))}
    </fieldset>
  );
}
