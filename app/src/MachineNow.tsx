import type { ReactNode } from "react";
import { Aside } from "./Aside";
import {
  type Api,
  type CaptureUser,
  type Device,
  type Machine,
  type Port,
  PROFILES,
  type Profile,
  type ProfileName,
  type Score,
  type State,
} from "./api";
import { Decoys } from "./Decoys";
import { Words } from "./Markdown";
import { Approvals, ItIsNormal } from "./Normal";
import { Packages } from "./Packages";
import { Projects } from "./Projects";
import { Command, Level } from "./parts";
import { Stopped } from "./Stopped";
import { Stopping } from "./Stopping";
import { commands, fileName, onWindows } from "./system";
import { useText } from "./text";
import { when } from "./time";

type Props = {
  api: Pick<
    Api,
    | "approveUser"
    | "allowTool"
    | "takeBack"
    | "resume"
    | "end"
    | "letIn"
    | "decoys"
    | "putDecoys"
    | "removeDecoys"
    | "projects"
    | "aside"
    | "putBack"
    | "packages"
    | "updatePackages"
    | "packagesDaily"
    | "choosePackagesDaily"
    | "chooseStopping"
  >;
  /** Once something was approved, taken back, or let go on. */
  approved: () => void;
  /** Opens a sheet. */
  read: (topic: string) => void;
  state: State;
  machine: Machine | undefined;
  score: Score | undefined;
  now: number;
};

/** What the machine does now, and how well it is closed. */
export function MachineNow({ api, approved, read, state, machine, score, now }: Props) {
  const text = useText();
  return (
    <main className="home">
      <h1>{text.machine}</h1>
      <Stopped api={api} state={state} done={approved} now={now} />
      <Aside api={api} now={now} />
      <Stopping api={api} stopping={state.stopping} done={approved} now={now} />
      {machine && <Capture machine={machine} approve={api.approveUser} approved={approved} />}
      {machine && <Ports ports={machine.ports} />}
      <Devices state={state} now={now} />
      <Decoys api={api} />
      <Projects api={api} />
      <Packages api={api} read={read} now={now} />
      <Approvals approvals={state.approvals} takeBack={api.takeBack} done={approved} now={now} />
      {score && <Security score={score} />}
      {state.profile.name && <WhatItIs profile={state.profile} />}
    </main>
  );
}

type CaptureProps = {
  machine: Machine;
  approve: Api["approveUser"];
  approved: () => void;
};

function Capture({ machine: { capture }, approve, approved }: CaptureProps) {
  const text = useText();
  // Windows says when a program starts to record the screen, not who does now.
  const screen = !onWindows();
  const name = text.watching(screen);
  if ("Err" in capture) return <Unknown name={name} why={capture.Err} />;
  const { users, partial } = capture.Ok;
  // One button for each, even for the webcam and the microphone at once.
  const odd = new Map(
    users.filter((user) => !user.expected).map((user) => [`${user.program} ${user.script}`, user]),
  );
  return (
    <section aria-label={name}>
      <div className="eyes">
        <Eye device="camera" name={text.webcam} users={users} partial={partial} />
        <Eye device="microphone" name={text.mic} users={users} partial={partial} />
        {screen && <Eye device="screen" name={text.display} users={users} partial={partial} />}
      </div>
      {partial && <p className="quiet under">{text.noPipewire}</p>}
      {[...odd].map(([key, user]) => (
        <ItIsNormal
          key={key}
          subject={{ right: "capture", program: user.program, script: user.script, tool: null }}
          refused={user.refused}
          named
          act={() => approve(user)}
          done={approved}
        />
      ))}
    </section>
  );
}

/** A webcam, a microphone and a screen. */
const EYES: Record<CaptureUser["device"], string> = {
  camera: "M52 27a20 20 0 1 1-40 0 20 20 0 0 1 40 0ZM41 27a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM20 58h24M32 47v11",
  microphone: "M23 15a9 9 0 0 1 18 0v12a9 9 0 0 1-18 0ZM14 28a18 18 0 0 0 36 0M32 46v12M22 58h20",
  screen: "M8 12h48v32H8ZM32 44v12M20 56h24",
};

type EyeProps = { device: CaptureUser["device"]; name: string; users: CaptureUser[]; partial: boolean };

function Eye({ device, name, users, partial }: EyeProps) {
  const text = useText();
  const using = users.filter((user) => user.device === device);
  const names = [...new Set(using.map((user) => fileName(user.script ?? user.program)))].join(", ");
  const isExpected = using.every((user) => user.expected);
  return (
    <div className={`eye ${using.length === 0 ? "" : isExpected ? "eye-used" : "eye-odd"}`}>
      <svg aria-hidden="true" width="56" height="56" viewBox="6 4 56 56">
        <path d={EYES[device]} />
      </svg>
      <div>
        <h2>{name}</h2>
        <div className="eye-who">
          {using.length > 0 ? text.uses[device](names) : partial ? text.notKnown : text.idle[device]}
        </div>
        {using.length > 0 && <div>{isExpected ? text.expected : text.unexpected}</div>}
      </div>
    </div>
  );
}

function Ports({ ports }: { ports: Machine["ports"] }) {
  const text = useText();
  if ("Err" in ports) return <Unknown name={text.waitingPrograms} why={ports.Err} />;
  // Those the network can reach first.
  const sorted = [...ports.Ok].sort((a, b) => Number(a.local) - Number(b.local) || a.port - b.port);
  const key = (port: Port) => `${port.port} ${port.protocol} ${port.local} ${port.program}`;
  // A program often has the same port on IPv4 and IPv6.
  const rows = [...new Map(sorted.map((port) => [key(port), port])).values()];
  return (
    <Panel name={text.waitingPrograms} note={text.firewallNote}>
      {rows.length === 0 ? (
        <p className="empty">{text.noPorts}</p>
      ) : (
        <Table head={[text.program, text.portNumber, text.whoCanCome]}>
          {rows.map((port) => (
            <tr key={key(port)}>
              <th scope="row" className={port.program === null ? "quiet" : undefined}>
                {port.program ?? text.hiddenProgram}
              </th>
              <td>
                {port.port}
                {port.protocol === "tcp" ? "" : ` ${port.protocol}`}
              </td>
              <td>{port.local ? text.onlyThisPc : <strong>{text.everyone}</strong>}</td>
            </tr>
          ))}
        </Table>
      )}
      {rows.some((port) => port.program === null) && (
        <AsRoot says={text.hiddenPrograms} command={commands().ports} />
      )}
    </Panel>
  );
}

function Devices({ state, now }: { state: State; now: number }) {
  const text = useText();
  const kinds = (device: Device) =>
    device.kinds.length === 0
      ? text.otherKind
      : device.kinds.map((kind) => text.kinds[kind] ?? kind).join(", ");
  return (
    <Panel name={text.usb}>
      {state.devices.length === 0 ? (
        <p className="empty">{state.usb ? text.noDevices : text.usbOff}</p>
      ) : (
        <Table head={[text.device, text.canDo, text.known]}>
          {state.devices.map((device, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: two of the same model have the same name.
            <tr key={index}>
              <th scope="row">{device.name}</th>
              <td>{kinds(device)}</td>
              <td>
                {device.new ? (
                  <strong>{text.isNew(device.since === null ? "" : when(device.since, now, text))}</strong>
                ) : (
                  text.isKnown
                )}
              </td>
            </tr>
          ))}
        </Table>
      )}
    </Panel>
  );
}

/** A screen, a rack and a flask. */
const PICTURES: Record<ProfileName, string> = {
  pc: "M8 12h48v32H8ZM32 44v10M20 54h24",
  server: "M10 10h44v18H10ZM10 36h44v18H10ZM20 19h.1M20 45h.1M32 19h14M32 45h14",
  lab: "M24 8h16M27 8v18L12 50a4 4 0 0 0 4 6h32a4 4 0 0 0 4-6L37 26V8M20 40h24",
};

/** What this machine is said to be, what that changes, and how to choose another. */
function WhatItIs({ profile }: { profile: Profile }) {
  const text = useText();
  const count = profile.changes.length + profile.changes_more;
  return (
    <Panel name={text.profile} note={text.profileNote}>
      <ul className="profiles">
        {PROFILES.map((name) => {
          const isChosen = name === profile.name;
          return (
            <li
              key={name}
              className={isChosen ? "profile profile-chosen" : "profile"}
              aria-current={isChosen}
            >
              <svg aria-hidden="true" width="56" height="56" viewBox="0 0 64 64">
                <path d={PICTURES[name]} />
              </svg>
              <h3>{text.profiles[name].name}</h3>
              <p>{text.profiles[name].about}</p>
              {isChosen ? (
                <p className="profile-now">{text.chosen}</p>
              ) : (
                <details>
                  <summary>{text.choose}</summary>
                  <Command>{commands().profile(name)}</Command>
                </details>
              )}
            </li>
          );
        })}
      </ul>
      {count === 0 ? (
        <p className="quiet under">{text.asWritten}</p>
      ) : (
        <details className="under">
          <summary>{text.changed(count)}</summary>
          <Table head={[text.alert, text.usually, text.here]}>
            {profile.changes.map((change) => (
              <tr key={change.feature}>
                <th scope="row">{text.title(change.feature, change.title)}</th>
                <td>
                  <Level severity={change.from} />
                </td>
                <td>
                  <Level severity={change.to} />
                  {change.own && <span className="quiet"> {text.youChose}</span>}
                </td>
              </tr>
            ))}
          </Table>
          {profile.changes_more > 0 && <p className="quiet">{text.more(profile.changes_more)}</p>}
        </details>
      )}
    </Panel>
  );
}

function Security({ score }: { score: Score }) {
  const text = useText();
  return (
    <section className="score">
      <div className="score-sum">
        <h2>{text.score}</h2>
        {score.value === null ? (
          <p>{text.notKnown}</p>
        ) : (
          <p className="score-value">
            <span>{score.value}</span> {text.outOf100}
          </p>
        )}
        <p>{text.checks(score.passed, score.failed.length)}</p>
        {score.unknown > 0 && <AsRoot says={text.unknownChecks(score.unknown)} command={commands().audit} />}
      </div>
      <div className="score-list">
        <h3>{score.failed.length === 0 ? text.allTrue : text.notTrueYet}</h3>
        {score.failed.map((one) => {
          const name = `${one.feature} ${one.check}`;
          return (
            <details key={name}>
              <summary>{text.goal(name, one.goal)}</summary>
              <p>
                <Words text={text.why(name, one.why)} />
              </p>
              <p className="quiet">{text.foundNow}</p>
              <p lang="en">
                <Words text={one.found} />
              </p>
              <p className="quiet">{text.howTo}</p>
              <p lang="en">
                <Words text={one.fix} />
              </p>
            </details>
          );
        })}
      </div>
    </section>
  );
}

function Panel({ name, note, children }: { name: string; note?: string; children: ReactNode }) {
  return (
    <section className="panel">
      <div className="heading">
        <h2>{name}</h2>
        {note && <p>{note}</p>}
      </div>
      {children}
    </section>
  );
}

function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="scroll">
      <table className="boxed">
        <thead>
          <tr>
            {head.map((name) => (
              <th scope="col" key={name}>
                {name}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

function Unknown({ name, why }: { name: string; why: string }) {
  const text = useText();
  return (
    <Panel name={name}>
      <p className="empty">
        {text.notKnown}
        <br />
        <span className="quiet message">{why}</span>
      </p>
    </Panel>
  );
}

function AsRoot({ says, command }: { says: string; command: string }) {
  return (
    <div className="as-root">
      <p>{says}</p>
      <Command>{command}</Command>
    </div>
  );
}
