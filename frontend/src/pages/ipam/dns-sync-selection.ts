import type {
  DnsSyncMismatch,
  DnsSyncMissing,
  DnsSyncPreview,
  DnsSyncStale,
} from "@/lib/api";

// The Sync DNS dialog keeps the preview the operator has looked at apart from
// the latest one the server sent: a refetch (tab switch, reconnect, Re-check)
// must not change what is ticked, and a report that moved has to be looked at
// again (#6070).

// One missing row per IP, record type AND zone: an address with extra zones
// (#2107) can be missing its A in more than one zone, and a key without the
// zone collapsed those rows into one selection and one React key.
export function missingKey(m: {
  ip_id: string;
  record_type: string;
  zone_id: string;
}): string {
  return `${m.ip_id}:${m.record_type}:${m.zone_id}`;
}

export interface DnsSyncTicks {
  missing: Set<string>;
  mismatched: Set<string>;
  stale: Set<string>;
}

/** What is ticked when the dialog first shows a report. Missing and mismatched
 *  rows start ticked, so publishing what IPAM expects is one click. Stale rows
 *  do not (#2577): each one is a permanent delete. */
export function defaultTicks(p: DnsSyncPreview): DnsSyncTicks {
  return {
    missing: new Set(p.missing.map(missingKey)),
    mismatched: new Set(p.mismatched.map((m) => m.record_id)),
    stale: new Set(),
  };
}

/** The operator's ticks, limited to rows that are in the report. */
export function keptTicks(
  p: DnsSyncPreview | undefined,
  ticked: DnsSyncTicks,
): DnsSyncTicks {
  const kept = (keys: string[], set: Set<string>) =>
    new Set(keys.filter((k) => set.has(k)));
  return {
    missing: kept((p?.missing ?? []).map(missingKey), ticked.missing),
    mismatched: kept(
      (p?.mismatched ?? []).map((m) => m.record_id),
      ticked.mismatched,
    ),
    stale: kept(
      (p?.stale ?? []).map((s) => s.record_id),
      ticked.stale,
    ),
  };
}

export type DnsSyncRow = { key: string } & (
  | { bucket: "missing"; row: DnsSyncMissing }
  | { bucket: "mismatched"; row: DnsSyncMismatch }
  | { bucket: "stale"; row: DnsSyncStale }
);

export interface DnsSyncChanges {
  added: DnsSyncRow[];
  changed: DnsSyncRow[];
  removed: DnsSyncRow[];
}

function rows(p: DnsSyncPreview): Map<string, DnsSyncRow> {
  const all: DnsSyncRow[] = [
    ...p.missing.map((row) => ({
      bucket: "missing" as const,
      key: missingKey(row),
      row,
    })),
    ...p.mismatched.map((row) => ({
      bucket: "mismatched" as const,
      key: row.record_id,
      row,
    })),
    ...p.stale.map((row) => ({
      bucket: "stale" as const,
      key: row.record_id,
      row,
    })),
  ];
  return new Map(all.map((r) => [`${r.bucket}:${r.key}`, r]));
}

/** How `latest` differs from the reviewed report; null when it does not. */
export function previewChanges(
  reviewed: DnsSyncPreview,
  latest: DnsSyncPreview,
): DnsSyncChanges | null {
  const before = rows(reviewed);
  const now = rows(latest);
  const changes: DnsSyncChanges = { added: [], changed: [], removed: [] };
  for (const [id, r] of now) {
    const was = before.get(id);
    if (!was) changes.added.push(r);
    else if (JSON.stringify(was.row) !== JSON.stringify(r.row))
      changes.changed.push(r);
  }
  for (const [id, r] of before) if (!now.has(id)) changes.removed.push(r);
  return changes.added.length ||
    changes.changed.length ||
    changes.removed.length
    ? changes
    : null;
}
