import { useCallback, useLayoutEffect, useRef, useState } from "react";

const blobIds = new WeakMap<Blob, number>();
let lastBlobId = 0;

/** One string per set of settings. A file counts as itself: two picks are two
 *  files, whatever their name and size. */
function settingsKey(settings: unknown): string {
  return (
    JSON.stringify(settings, (_key, v: unknown) => {
      if (v instanceof Blob) {
        let id = blobIds.get(v);
        if (id === undefined) blobIds.set(v, (id = ++lastBlobId));
        return `blob:${id}`;
      }
      return v && typeof v === "object" && !Array.isArray(v)
        ? Object.fromEntries(
            Object.entries(v).sort(([a], [b]) => a.localeCompare(b)),
          )
        : v;
    }) ?? ""
  );
}

/** A preview together with the settings it was made with. */
export interface Previewed<S, T> {
  value: T;
  settings: S;
}

/** One preview request. Send `settings`, then hand the answer to `accept`. */
export interface PreviewRequest<S, T> {
  settings: S;
  /** False once a setting has changed or a newer request has begun: the
   *  answer, an error too, is then about something no longer on screen. */
  current: () => boolean;
  /** Keeps the answer if it is still current, and says whether it did. */
  accept: (value: T) => boolean;
}

/**
 * The preview of a preview-then-commit form, held only while the form still
 * has the settings it was made with (#6913). Changing a setting drops it, and
 * changing the setting back does not bring it back. An answer that arrives
 * after a change is not kept.
 *
 * `settings` is everything the preview and the commit are made from. Commit
 * with `preview.settings`, never with the form's own fields. `begin` takes the
 * settings only where the caller has just set them and the form has not
 * rendered them yet.
 */
export function usePreviewResult<S, T>(settings: S) {
  const key = settingsKey(settings);
  const latest = useRef({ key, settings });
  useLayoutEffect(() => {
    latest.current = { key, settings };
  });
  const sequence = useRef(0);
  const [held, setHeld] = useState<(Previewed<S, T> & { key: string }) | null>(
    null,
  );
  if (held && held.key !== key) setHeld(null);

  const begin = useCallback((next?: S): PreviewRequest<S, T> => {
    const at =
      next === undefined
        ? latest.current
        : { key: settingsKey(next), settings: next };
    const mine = ++sequence.current;
    setHeld(null);
    const current = () =>
      mine === sequence.current && latest.current.key === at.key;
    return {
      settings: at.settings,
      current,
      accept: (value: T) => {
        if (!current()) return false;
        setHeld({ value, settings: at.settings, key: at.key });
        return true;
      },
    };
  }, []);

  const drop = useCallback(() => {
    sequence.current++;
    setHeld(null);
  }, []);

  const preview: Previewed<S, T> | null = held?.key === key ? held : null;
  return [preview, begin, drop] as const;
}
