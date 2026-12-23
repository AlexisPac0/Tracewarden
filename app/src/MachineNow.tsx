import type { ReactNode } from "react";
import type { CaptureUser, Device, Machine, Port, Score, State } from "./api";
import { fileName } from "./Home";
import { Words } from "./Markdown";
import { Command } from "./parts";
import { useText } from "./text";
import { when } from "./time";

type Props = { state: State; machine: Machine | undefined; score: Score | undefined; now: number };

/** What the machine does now, and how well it is closed. */
export function MachineNow({ state, machine, score, now }: Props) {
  const text = useText();
  return (
    <main className="home">
      <h1>{text.machine}</h1>
      {machine && <Capture machine={machine} />}
      {machine && <Ports ports={machine.ports} />}
      <Devices state={state} now={now} />
      {score && <Security score={score} />}
    </main>
  );
}

function Capture({ machine: { capture } }: { machine: Machine }) {
  const text = useText();
  if ("Err" in capture) return <Unknown name={text.cameraAndMicrophone} why={capture.Err} />;
  const { users, partial } = capture.Ok;
  return (
    <section aria-label={text.cameraAndMicrophone}>
      <div className="eyes">
        <Eye device="camera" name={text.webcam} users={users} partial={partial} />
        <Eye device="microphone" name={text.mic} users={users} partial={partial} />
      </div>
      {partial && <p className="quiet under">{text.noPipewire}</p>}
    </section>
  );
}

type EyeProps = { device: CaptureUser["device"]; name: string; users: CaptureUser[]; partial: boolean };

function Eye({ device, name, users, partial }: EyeProps) {
  const text = useText();
  const using = users.filter((user) => user.device === device);
  const names = [...new Set(using.map((user) => fileName(user.program)))].join(", ");
  const isExpected = using.every((user) => user.expected);
  return (
    <div className={`eye ${using.length === 0 ? "" : isExpected ? "eye-used" : "eye-odd"}`}>
      <svg aria-hidden="true" width="64" height="64" viewBox="0 0 64 64">
        {device === "camera" ? (
          <path d="M52 27a20 20 0 1 1-40 0 20 20 0 0 1 40 0ZM41 27a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM20 58h24M32 47v11" />
        ) : (
          <path d="M23 15a9 9 0 0 1 18 0v12a9 9 0 0 1-18 0ZM14 28a18 18 0 0 0 36 0M32 46v12M22 58h20" />
        )}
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
        <AsRoot says={text.hiddenPrograms} command="sudo tracewarden ports" />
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
        {score.unknown > 0 && (
          <AsRoot says={text.unknownChecks(score.unknown)} command="sudo tracewarden audit" />
        )}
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
