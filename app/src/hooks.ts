import { useCallback, useEffect, useState } from "react";
import { type Failure, failure } from "./api";

export type Answer<T> = { data?: T; failure?: Failure };

/** Asks now, then every `ms` while the window is seen. Keeps the last answer until the next. */
export function usePoll<T>(ask: () => Promise<T>, ms: number): Answer<T> {
  const [answer, setAnswer] = useState<Answer<T>>({});
  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const turn = async () => {
      if (!document.hidden) {
        const next = await ask().then(
          (data) => ({ data }),
          (error: unknown) => ({ failure: failure(error) }),
        );
        if (stopped) return;
        setAnswer(next);
      }
      // After the answer, so that a slow one does not pile up.
      timer = setTimeout(turn, ms);
    };
    void turn();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [ask, ms]);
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
