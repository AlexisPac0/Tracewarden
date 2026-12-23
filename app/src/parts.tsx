import { useEffect, useState } from "react";
import type { Severity } from "./api";
import { useText } from "./text";

/** The trace of the logo. */
export function Logo() {
  return (
    <svg className="logo" aria-hidden="true" width="28" height="28" viewBox="0 0 28 28">
      <path d="M3 15h5l3-8 5 14 3-6h6" />
    </svg>
  );
}

export function Level({ severity }: { severity: Severity }) {
  const text = useText();
  return <span className={`level level-${severity}`}>{text.severity[severity]}</span>;
}

/** Commands, with a button to copy them. */
export function Command({ children }: { children: string }) {
  const text = useText();
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [copied]);
  const copy = () => {
    navigator.clipboard.writeText(children).then(
      () => setCopied(true),
      // It can still be selected by hand.
      () => {},
    );
  };
  return (
    <div className="command">
      <pre>
        <code>{children}</code>
      </pre>
      <button type="button" onClick={copy}>
        {copied ? text.copied : text.copy}
      </button>
    </div>
  );
}
