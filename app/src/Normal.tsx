import { useState } from "react";
import { type Approval, type Failure, failure } from "./api";
import { Command } from "./parts";
import { fileName } from "./system";
import { useText } from "./text";
import { when } from "./time";
import { said } from "./words";

/** A program or a script, and what it would be allowed to do. A tool that controls this machine is allowed by its name (ADR 0052). */
export type Subject = { right: string; program: string; script: string | null; tool: string | null };

export const isSame = (one: Subject, other: Subject) =>
  one.right === other.right &&
  one.tool === other.tool &&
  (one.tool !== null || (one.program === other.program && one.script === other.script));

/** The tool, or its path and what runs it. */
export function Who({ subject: { program, script, tool } }: { subject: Subject }) {
  const { lang } = useText();
  if (tool !== null) return <b>{tool}</b>;
  if (script === null) return <code>{program}</code>;
  const [before, after] = said[lang].approve.run_by.split("{script}");
  return (
    <>
      {before}
      <code>{script}</code>
      {after?.replace("{program}", fileName(program))}
    </>
  );
}

type Props = {
  subject: Subject;
  refused: string | null;
  /** Whether it was said to be normal, and is not the same file any more. */
  changed?: boolean;
  /** Whether others are next to it: the button then has its name. */
  named?: boolean;
  /** Asks for the password, and changes the list. */
  act: () => Promise<void>;
  /** Once it is done. */
  done: () => void;
  /** What does the same in a terminal. */
  command?: string;
};

/** Says that something is normal (ADR 0049). The desktop asks for the password in a window of its own: it never comes to this page. */
export function ItIsNormal({ subject, refused, changed, named, act, done, command }: Props) {
  const text = useText();
  const [open, setOpen] = useState(false);
  if (refused !== null) return <p className="quiet refused">{text.refusals[refused] ?? refused}</p>;
  const { program, script, tool } = subject;
  const isNormal = named ? text.isNormalFor(fileName(script ?? program)) : text.isNormal;
  return (
    <div className="normal">
      {changed && <p className="changed">{text.changedSince}</p>}
      {open ? (
        <Ask subject={subject} act={act} done={done} cancel={() => setOpen(false)} command={command} />
      ) : (
        <button type="button" className="second" onClick={() => setOpen(true)}>
          {tool === null ? isNormal : text.allow(tool)}
        </button>
      )}
    </div>
  );
}

type AskProps = Pick<Props, "subject" | "act" | "done"> & {
  cancel: () => void;
  command?: string | undefined;
};

/** What is about to be approved, before the password is asked. */
export function Ask({ subject, act, done, cancel, command }: AskProps) {
  const text = useText();
  const { waiting, trouble, run } = useAct();
  const { tool } = subject;
  const title = tool === null ? text.doNotTell : text.allow(tool);
  // A tool is what thieves ask for: the button that stands out is the one that says no.
  const [yes, first, second] =
    tool === null ? [text.itIsMine, "first", "second"] : [text.yesAllow, "second", "first"];
  return (
    <section className="normal-ask" aria-label={title}>
      <h3>{title}</h3>
      {tool === null ? <OfProgram subject={subject} /> : <OfTool tool={tool} />}
      <p className="quiet">{text.asksPassword}</p>
      <div className="actions">
        <button type="button" className={first} disabled={waiting} onClick={() => run(act, done)}>
          {waiting ? text.waitsForPassword : yes}
        </button>
        {!waiting && (
          <button type="button" className={second} onClick={cancel}>
            {text.cancel}
          </button>
        )}
      </div>
      <Trouble trouble={trouble} command={command} />
    </section>
  );
}

function OfProgram({ subject }: { subject: Subject }) {
  const text = useText();
  const words = said[text.lang].approve;
  return (
    <>
      <p>
        <Who subject={subject} />
      </p>
      <p>{words.then.replace("{right}", words.rights[subject.right] ?? subject.right)}</p>
      <p className="quiet">{text.onlyIt}</p>
    </>
  );
}

/** Whoever reads it may have a thief on the phone. */
function OfTool({ tool }: { tool: string }) {
  const { lang } = useText();
  const words = said[lang].approve.control.replace("{tool}", tool);
  return words.split("\n\n").map((part) => <p key={part}>{part}</p>);
}

/** Runs what an administrator has to agree to, which can take minutes. */
export function useAct() {
  const [waiting, setWaiting] = useState(false);
  const [trouble, setTrouble] = useState<Failure>();
  const run = (act: () => Promise<void>, done: () => void) => {
    setWaiting(true);
    setTrouble(undefined);
    act()
      .then(done, (error: unknown) => setTrouble(failure(error)))
      .finally(() => setWaiting(false));
  };
  return { waiting, trouble, run };
}

export function Trouble({
  trouble,
  command,
}: {
  trouble: Failure | undefined;
  command?: string | undefined;
}) {
  const text = useText();
  if (!trouble) return null;
  if (trouble.kind === "declined") return <p role="alert">{text.declined}</p>;
  return (
    <div role="alert">
      <p>
        {text.didNotWork} <span className="message">{trouble.message}</span>
      </p>
      {command && (
        <>
          <p>{text.inTerminal}</p>
          <Command>{command}</Command>
        </>
      )}
    </div>
  );
}

type ListProps = {
  approvals: { list: Approval[]; more: number; trouble: string };
  takeBack: (id: string) => Promise<void>;
  /** Once one is taken back. */
  done: () => void;
  now: number;
};

/** What was said to be normal, and how to take it back. */
export function Approvals({ approvals: { list, more, trouble }, takeBack, done, now }: ListProps) {
  const text = useText();
  return (
    <section className="panel" aria-label={text.approvals}>
      <div className="heading">
        <h2>{text.approvals}</h2>
        <p>{text.approvalsNote}</p>
      </div>
      {trouble && <p className="changed">{text.approvalsTrouble(trouble)}</p>}
      {list.length === 0 && !trouble && <p className="empty">{text.noApprovals}</p>}
      {list.length > 0 && (
        <div className="scroll">
          <table className="boxed">
            <thead>
              <tr>
                <th scope="col">{text.program}</th>
                <th scope="col">{text.may}</th>
                <th scope="col">{text.sinceWhen}</th>
                <td />
              </tr>
            </thead>
            <tbody>
              {list.map((approval) => (
                <Row key={approval.id} approval={approval} takeBack={takeBack} done={done} now={now} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {more > 0 && <p className="quiet under">{text.more(more)}</p>}
    </section>
  );
}

type RowProps = { approval: Approval } & Pick<ListProps, "takeBack" | "done" | "now">;

function Row({ approval, takeBack, done, now }: RowProps) {
  const text = useText();
  const { waiting, trouble, run } = useAct();
  const { rights } = said[text.lang].approve;
  return (
    <tr>
      <th scope="row">
        <Who subject={approval} />
      </th>
      <td>{rights[approval.right] ?? approval.right}</td>
      <td>{when(approval.at, now, text)}</td>
      <td>
        <button
          type="button"
          className="second"
          disabled={waiting}
          onClick={() => run(() => takeBack(approval.id), done)}
        >
          {waiting ? text.waitsForPassword : text.takeBack}
        </button>
        <Trouble trouble={trouble} />
      </td>
    </tr>
  );
}
