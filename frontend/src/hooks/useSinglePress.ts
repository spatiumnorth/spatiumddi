import { useCallback, useRef } from "react";

export const SINGLE_PRESS_MS = 600;

/**
 * One double click takes one row (#6912). A remove button that acts at one
 * press has the next row's button under the pointer (or under the focus,
 * #4864) by the time the second press lands, so a press that follows another
 * one in the same list this closely does nothing. Use one per list.
 *
 * Pass ``refused`` where the last removal failed: nothing moved up, so the
 * next press is a retry of the same row.
 */
export function useSinglePress() {
  const last = useRef(-Infinity);
  return useCallback(
    (event: { detail: number }, run: () => void, refused = false) => {
      const now = Date.now();
      const close = !refused && now - last.current < SINGLE_PRESS_MS;
      if (event.detail > 1 || close) return;
      last.current = now;
      run();
    },
    [],
  );
}
