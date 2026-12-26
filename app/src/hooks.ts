import { useCallback, useEffect, useState } from "react";
import { type Failure, failure } from "./api";

export type Answer<T> = { data?: T; failure?: Failure };

/** Asks now, then every `ms` while the window is seen, and at once when `again` changes. Keeps the last answer until the next. */
export function usePoll<T>(ask: () => Promise<T>, ms: number, again?: unknown): Answer<T> {
  const [answer, setAnswer] = useState<Answer<T>>({});
  // biome-ignore lint/correctness/useExhaustiveDependencies: another `again` is what asks at once.
  useEffect(() => {
    const stop = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const turn = async () => {
      if (document.hidden) {
        // Whoever comes back to the window reads what is true now.
        document.addEventListener("visibilitychange", turn, { once: true, signal: stop.signal });
        return;
      }
      const next = await ask().then(
        (data) => ({ data }),
        (error: unknown) => ({ failure: failure(error) }),
      );
      if (stop.signal.aborted) return;
      setAnswer(next);
      // After the answer, so that a slow one does not pile up.
      timer = setTimeout(turn, ms);
    };
    void turn();
    return () => {
      stop.abort();
      clearTimeout(timer);
    };
  }, [ask, ms, again]);
  return answer;
}

/** Asks once. */
export function useOnce<T>(ask: () => Promise<T>): T | undefined {
  const [data, setData] = useState<T>();
  useEffect(() => {
    ask().then(setData, () => {});
  }, [ask]);
  return data;
}

/** A small value this browser remembers. If it cannot, it lasts as long as the window. */
export function useStored<T>(
  name: string,
  read: (stored: string | null) => T,
  write: (value: T) => string,
): [T, (value: T) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      return read(localStorage.getItem(name));
    } catch {
      return read(null);
    }
  });
  const store = useCallback(
    (next: T) => {
      setValue(next);
      try {
        localStorage.setItem(name, write(next));
      } catch {
        // Nothing to do: it is only a convenience.
      }
    },
    [name, write],
  );
  return [value, store];
}
