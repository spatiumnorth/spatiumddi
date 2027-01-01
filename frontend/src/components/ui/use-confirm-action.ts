import { useRef, useState } from "react";

/**
 * State for a dialog that asks before an action (#7225): `ask(item)` opens it,
 * `run(request)` starts the request once. The dialog stays open while the
 * request runs and after a refusal (`error`), and closes on success, so focus
 * is handed on only once the answer is in (#5208). `run` takes a function that
 * returns the request's promise (`mutateAsync`, not `mutate`).
 */
export function useConfirmAction<T>() {
  const [target, setTarget] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(false);
  // A ref, not the state: a second click or Enter can arrive before the
  // re-render that disables the button.
  const running = useRef(false);

  return {
    target,
    open: target !== null,
    loading,
    error,
    ask(next: T) {
      if (running.current) return;
      setError(null);
      setTarget(() => next);
    },
    /** Cancel, Escape and the X. Ignored while the request runs. */
    close() {
      if (!running.current) setTarget(null);
    },
    async run(request: (target: T) => Promise<unknown>) {
      if (running.current || target === null) return;
      running.current = true;
      setLoading(true);
      setError(null);
      try {
        await request(target);
        setTarget(null);
      } catch (e) {
        setError(e);
      } finally {
        running.current = false;
        setLoading(false);
      }
    },
  };
}
