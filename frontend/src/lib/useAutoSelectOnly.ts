import { useEffect, useRef } from "react";
import { useLocation, useSearchParams } from "react-router-dom";

import { safeSessionStorage } from "@/lib/safeStorage";

/**
 * Select the only top-level entry of a page's tree (#5069).
 *
 * A DNS / DHCP / IPAM page opens with nothing selected, so an install with a
 * single server group (or IP space) made the operator click it every visit.
 * When the list first arrives with exactly one entry, ``onSelect`` runs for it
 * — the page's own click handler, so the result is what a click would give.
 *
 * It never overrides a choice that already exists, and it runs once per page
 * visit so collapsing or deselecting afterwards sticks:
 * - a URL param named in ``urlParams`` (a deep link, or the module's saved
 *   last URL that ``useStickyLocation`` is about to restore);
 * - router state from a global-search hit;
 * - a selection the page already holds (``hasSelection``).
 *
 * ``ready`` is true once the list has been answered. The latch closes on the
 * first ready render whatever it holds, so a list that grows to one entry
 * later does not select.
 */
export function useAutoSelectOnly<T>({
  ready,
  entries,
  hasSelection,
  urlParams,
  stickyKey,
  onSelect,
}: {
  ready: boolean;
  entries: readonly T[];
  hasSelection: boolean;
  urlParams: readonly string[];
  stickyKey: string;
  onSelect: (entry: T) => void;
}): void {
  const done = useRef(false);
  const location = useLocation();
  const [searchParams] = useSearchParams();
  useEffect(() => {
    if (done.current || !ready) return;
    done.current = true;
    if (entries.length !== 1) return;
    if (hasSelection) return;
    if (location.state != null) return;
    if (urlParams.some((p) => searchParams.get(p))) return;
    const saved = safeSessionStorage.getItem(stickyKey);
    if (saved && saved.includes("?")) return;
    onSelect(entries[0]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, entries]);
}
