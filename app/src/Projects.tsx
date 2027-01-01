import { useState } from "react";
import { type Projects as Answer, type Api, type Asks, type Failure, failure, type Project } from "./api";
import { useText } from "./text";

type Props = { api: Pick<Api, "projects"> };

const isOdd = (project: Project) => project.found.some((asks) => asks.odd.length > 0);

/** What the projects of the user and the skills of their assistants would run by themselves (ADR 0057, ADR 0067). It takes a few seconds, so only when asked. */
export function Projects({ api }: Props) {
  const text = useText();
  const [answer, setAnswer] = useState<Answer>();
  const [unknown, setUnknown] = useState<Failure>();
  const [waiting, setWaiting] = useState(false);
  const look = () => {
    setWaiting(true);
    setUnknown(undefined);
    api
      .projects()
      .then(setAnswer, (error: unknown) => setUnknown(failure(error)))
      .finally(() => setWaiting(false));
  };
  return (
    <section className="panel" aria-label={text.projects}>
      <div className="heading">
        <h2>{text.projects}</h2>
        <p>{text.projectsNote}</p>
      </div>
      {answer ? <Found answer={answer} /> : <p className="empty">{text.projectsMeans}</p>}
      <div className="actions under">
        <button type="button" className={answer ? "second" : "first"} disabled={waiting} onClick={look}>
          {waiting ? text.looking : answer ? text.lookAgain : text.checkProjects}
        </button>
      </div>
      <div role="alert">
        {unknown && (
          <p>
            {text.didNotWork} <span className="message">{unknown.message}</span>
          </p>
        )}
      </div>
    </section>
  );
}

function Found({ answer: { projects, looked_at, skills, unread, is_cut } }: { answer: Answer }) {
  const text = useText();
  const odd = projects.filter(isOdd);
  const plain = projects.filter((project) => !isOdd(project));
  return (
    <div className="projects">
      <p role="status">
        <strong>{odd.length > 0 ? text.traps(odd.length) : text.noTrap}</strong>{" "}
        {text.lookedAt(looked_at, skills)}
        {is_cut && ` ${text.tooMany}`}
      </p>
      {odd.length > 0 && <p>{text.readBefore}</p>}
      {odd.map((project) => (
        <One key={project.folder} project={project} />
      ))}
      {plain.length > 0 && (
        <details>
          <summary>{text.runBySelf(plain.length)}</summary>
          <p>{text.knowEach}</p>
          {plain.map((project) => (
            <One key={project.folder} project={project} />
          ))}
        </details>
      )}
      {unread.length > 0 && (
        <details>
          <summary>{text.unread(unread.length)}</summary>
          <ul>
            {unread.map(({ file, why }) => (
              <li key={file}>
                <code>{file}</code> {text.whyUnread[why]}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

function One({ project }: { project: Project }) {
  // What is not odd in a project that is would only hide the rest.
  const shown = isOdd(project) ? project.found.filter((asks) => asks.odd.length > 0) : project.found;
  return (
    <article aria-label={project.folder}>
      <h3>
        <code>{project.folder}</code>
      </h3>
      <ul>
        {shown.map((asks) => (
          <Line key={`${asks.file} ${asks.tool} ${asks.when} ${asks.text}`} asks={asks} />
        ))}
      </ul>
    </article>
  );
}

function Line({ asks: { file, tool, when, text: asked, odd } }: { asks: Asks }) {
  const text = useText();
  return (
    <li>
      <p>
        <code>{file}</code> {text.whenAsked[when](text.tools[tool])}
      </p>
      {asked && (
        <pre>
          <code>{asked}</code>
        </pre>
      )}
      {odd.map((why) => (
        <p key={why} className="why-odd">
          {text.whyOdd[why]}
        </p>
      ))}
    </li>
  );
}
