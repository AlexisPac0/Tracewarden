import { useState } from "react";
import type { Api } from "./api";
import { Home, Trouble } from "./Home";
import { usePoll, useStored } from "./hooks";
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

const NONE: ReadonlySet<string> = new Set();

const SCREENS = ["home"] as const;
type Screen = (typeof SCREENS)[number];

function Screens({ api, setLang }: { api: Api; setLang: (lang: Language) => void }) {
  const text = useText();
  const [screen, setScreen] = useState<Screen>("home");
  const state = usePoll(api.state, 5_000);
  const machine = usePoll(api.machine, 10_000);
  // It reads many files, and changes when someone fixes something.
  const score = usePoll(api.score, 600_000);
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
          </button>
        ))}
        <LanguagePicker setLang={setLang} />
      </nav>
      {state.failure ? (
        <Trouble failure={state.failure} />
      ) : state.data ? (
        <Home state={state.data} machine={machine.data} score={score.data} seen={NONE} now={Date.now()} />
      ) : (
        <main className="home quiet">{text.loading}</main>
      )}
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
