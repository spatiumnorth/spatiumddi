import type { HostFootprint, HostFootprintItem } from "@/lib/api";

/** The rows a commit sends: ticked explicit rows, plus the rows that ride
 *  along with a ticked address. Exported for the test. */
export function selectedItems(
  items: HostFootprintItem[],
  ticked: Set<string>,
): HostFootprintItem[] {
  return items.filter((i) =>
    i.implicit_with ? ticked.has(i.implicit_with) : ticked.has(i.id),
  );
}

// The dialog keeps the preview the operator has looked at apart from the latest
// one the server sent: a refetch (tab switch, reconnect) must not change what is
// ticked, and a footprint that moved has to be looked at again.

const key = (i: HostFootprintItem) => `${i.kind}:${i.id}`;

const signature = (i: HostFootprintItem) =>
  JSON.stringify([
    i.version,
    i.label,
    i.detail,
    i.relation,
    i.implicit_with,
    i.selectable,
    i.refusal,
    i.warning,
    i.recoverable,
  ]);

/** A row with its own checkbox. */
const tickable = (i: HostFootprintItem) => i.selectable && !i.implicit_with;

/** What is ticked when the dialog first shows a footprint. */
export function defaultTicks(items: HostFootprintItem[]): Set<string> {
  return new Set(
    items.filter((i) => tickable(i) && i.default_selected).map((i) => i.id),
  );
}

/** The operator's ticks, limited to rows that are there and still tickable. */
export function keptTicks(
  items: HostFootprintItem[],
  ticked: Set<string>,
): Set<string> {
  return new Set(
    items.filter((i) => tickable(i) && ticked.has(i.id)).map((i) => i.id),
  );
}

export interface FootprintChanges {
  added: HostFootprintItem[];
  changed: HostFootprintItem[];
  removed: HostFootprintItem[];
  truncated: boolean;
}

/** How `latest` differs from the reviewed footprint; null when it does not. */
export function footprintChanges(
  reviewed: HostFootprint,
  latest: HostFootprint,
): FootprintChanges | null {
  const before = new Map(reviewed.items.map((i) => [key(i), signature(i)]));
  const now = new Set(latest.items.map(key));
  const changes: FootprintChanges = {
    added: latest.items.filter((i) => !before.has(key(i))),
    changed: latest.items.filter(
      (i) => before.has(key(i)) && before.get(key(i)) !== signature(i),
    ),
    removed: reviewed.items.filter((i) => !now.has(key(i))),
    truncated: reviewed.truncated !== latest.truncated,
  };
  return changes.added.length ||
    changes.changed.length ||
    changes.removed.length ||
    changes.truncated
    ? changes
    : null;
}
