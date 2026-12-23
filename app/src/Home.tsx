import type { ReactNode } from "react";
import { about, type Group, worstFirst } from "./alerts";
import type { Failure, Machine, Score, State } from "./api";
import { Command, Level } from "./parts";
import { Timeline } from "./Timeline";
import { useText } from "./text";
import { lasting, when } from "./time";

/** Most alerts on this screen: more is a list, not a glance. */
const MOST = 4;

type Props = {
  state: State;
  machine: Machine | undefined;
  score: Score | undefined;
  /** What is to look at. */
  waiting: Group[];
  look: (key: string) => void;
  now: number;
};

export function Home({ state, machine, score, waiting, look, now }: Props) {
  const text = useText();
  return (
    <main className="home">
      <header>
        <h1>
          {state.sensor ? text.watched : text.notWatched}
          <br />
          {/* Without the sensor, "nothing" only means that nobody looks. */}
          {(state.sensor || waiting.length > 0) && text.toLookAt(waiting.length)}
        </h1>
        {state.sensor ? (
          <p>{text.since(lasting(state.uptime_secs, text))}</p>
        ) : (
          <Advice says={text.noSensor} command="sudo systemctl restart tw-sensor" />
        )}
      </header>
      {waiting.length > 0 && (
        <section className="rows" aria-label={text.alertsToLookAt}>
          {worstFirst(waiting)
            .slice(0, MOST)
            .map(({ key, latest, severity, alerts }) => (
              <button type="button" className="row" key={key} onClick={() => look(key)}>
                <Level severity={severity} />
                <span className="row-what">
                  <strong>{text.title(latest.feature, latest.title)}</strong>
                  <span className="row-about">
                    {about(latest, text)}
                    {alerts.length > 1 && ` ${text.more(alerts.length - 1)}`}
                  </span>
                </span>
                <span className="quiet">{when(latest.time, now, text)}</span>
              </button>
            ))}
          {waiting.length > MOST && <p className="row quiet">{text.more(waiting.length - MOST)}</p>}
        </section>
      )}
      <Timeline state={state} now={now} />
      <Now state={state} machine={machine} score={score} />
    </main>
  );
}

function Now({ state, machine, score }: Pick<Props, "state" | "machine" | "score">) {
  const text = useText();
  const fresh = state.devices.filter((device) => device.new).length;
  return (
    <section className="facts" aria-label={text.now}>
      <FactBox name={text.cameraAndMicrophone}>{machine && <InUse machine={machine} />}</FactBox>
      <FactBox name={text.openPorts}>{machine && openToAll(machine, text)}</FactBox>
      <FactBox name={text.usb}>
        {state.usb ? text.usbDevices(state.devices.length + state.devices_more, fresh) : text.usbOff}
      </FactBox>
      <FactBox name={text.score}>
        {score && (score.value === null ? text.notKnown : text.outOf(score.value))}
      </FactBox>
    </section>
  );
}

function FactBox({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div>
      <div className="quiet">{name}</div>
      <div className="fact">{children ?? "…"}</div>
    </div>
  );
}

function InUse({ machine }: { machine: Machine }) {
  const text = useText();
  if ("Err" in machine.capture) return text.notKnown;
  const { users, partial } = machine.capture.Ok;
  if (users.length === 0) return partial ? text.notKnown : text.nobody;
  return users.map((user) => `${fileName(user.program)}, ${text[user.device]}`).join("; ");
}

/** How many programs the network can reach. One can have several ports. */
function openToAll(machine: Machine, text: ReturnType<typeof useText>): string {
  if ("Err" in machine.ports) return text.notKnown;
  const open = machine.ports.Ok.filter((port) => !port.local);
  // The user does not see the programs of others: each of their ports then counts for one.
  return text.programs(new Set(open.map((port) => port.program ?? port.port)).size);
}

export const fileName = (path: string) => path.split("/").at(-1) || path;

function Advice({ says, command }: { says: string; command: string }) {
  return (
    <div className="advice">
      <p>{says}</p>
      <Command>{command}</Command>
    </div>
  );
}

/** When `tw-core` cannot be asked: what to do about it. */
export function Trouble({ failure }: { failure: Failure }) {
  const text = useText();
  return (
    <main className="home">
      <header>
        <h1>
          {{ not_running: text.notWatched, not_allowed: text.cannotSee, other: text.noAnswer }[failure.kind]}
        </h1>
        {failure.kind === "not_running" && (
          <Advice says={text.notRunning} command="sudo systemctl enable --now tw-core tw-sensor" />
        )}
        {failure.kind === "not_allowed" && (
          <Advice says={text.notAllowed} command='sudo usermod -aG tracewarden "$USER"' />
        )}
        <p className="quiet message">{failure.message}</p>
      </header>
    </main>
  );
}
