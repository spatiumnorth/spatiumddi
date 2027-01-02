import { useCallback, useLayoutEffect, useRef, useState } from "react";

/** JSON with sorted keys, so that the order of the keys never matters. */
function canonical(value: unknown): string {
  return (
    JSON.stringify(value, (_key, v: unknown) =>
      v && typeof v === "object" && !Array.isArray(v)
        ? Object.fromEntries(
            Object.entries(v).sort(([a], [b]) => a.localeCompare(b)),
          )
        : v,
    ) ?? ""
  );
}

/** Whether two sets of settings are the same; `undefined` counts as absent. */
export function sameSettings(a: unknown, b: unknown): boolean {
  return canonical(a) === canonical(b);
}

/**
 * The answer of a dialog's "Test Connection", shown only while the dialog
 * still holds the settings it was about (#6390). A green answer beside a
 * changed address, credential or CA bundle would be about settings nobody
 * tested.
 *
 * `settings` is what the test uses. Call `startTest` when a test begins (as
 * the mutation's `onMutate`), so that an edit made while it runs also counts.
 * `setResult` takes, for a test that itself changes the settings (a minted
 * key), a function from the tested settings to the ones the answer is for.
 */
export function useTestResult<T>(settings: unknown) {
  const current = canonical(settings);
  const latest = useRef(current);
  useLayoutEffect(() => {
    latest.current = current;
  });
  const tested = useRef(current);
  const [answer, setAnswer] = useState<{ result: T; about: string } | null>(
    null,
  );

  const startTest = useCallback(() => {
    tested.current = latest.current;
    setAnswer(null);
  }, []);

  const setResult = useCallback(
    (
      result: T | null,
      becomes?: (tested: Record<string, unknown>) => unknown,
    ) => {
      if (result === null) {
        setAnswer(null);
        return;
      }
      const about = becomes
        ? canonical(becomes(JSON.parse(tested.current)))
        : tested.current;
      setAnswer({ result, about });
    },
    [],
  );

  const shown = answer?.about === current ? answer.result : null;
  return [shown, setResult, startTest] as const;
}
