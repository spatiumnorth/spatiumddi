/** Labels for DNS zone pickers (#5148).
 *
 *  Two zones may share a name when they live in different views or groups, so
 *  a picker that prints the name alone shows indistinguishable rows. A name
 *  held by more than one zone in the list gets "(group / view)" appended; a
 *  name held once stays as it is.
 *
 *  The group and view names come from reads a narrowly scoped role may be
 *  refused, and a zone list fed from a subnet's writable zones carries no
 *  view id at all. The label must still tell the copies apart then, so a
 *  name that cannot be read falls back to a short id, and two labels that
 *  would still read the same end with the zone's own short id. */
import type { DNSZone } from "@/lib/api";

const bare = (name: string) => name.replace(/\.$/, "").toLowerCase();
const short = (id: string) => id.slice(0, 8);

function byName(zones: DNSZone[]): Map<string, DNSZone[]> {
  const out = new Map<string, DNSZone[]>();
  for (const z of zones) {
    const k = bare(z.name);
    out.set(k, [...(out.get(k) ?? []), z]);
  }
  return out;
}

/** Zone ids whose name collides with another zone in `zones`. */
export function ambiguousZoneNames(zones: DNSZone[]): Set<string> {
  const ids = new Set<string>();
  for (const list of byName(zones).values()) {
    if (list.length > 1) list.forEach((z) => ids.add(z.id));
  }
  return ids;
}

/** Build a zone -> label function. `groupNames` / `viewNames` map id -> name;
 *  a missing entry (refused, still loading) falls back to a short id. */
export function makeZoneLabeler(
  zones: DNSZone[],
  groupNames: Map<string, string>,
  viewNames: Map<string, string>,
): (z: DNSZone) => string {
  const labels = new Map<string, string>();
  for (const twins of byName(zones).values()) {
    if (twins.length < 2) continue;
    const multiGroup = new Set(twins.map((t) => t.group_id)).size > 1;
    const anyView = twins.some((t) => !!t.view_id);
    const drafted = twins.map((z) => {
      const parts: string[] = [];
      const g = groupNames.get(z.group_id);
      if (g) parts.push(g);
      else if (multiGroup) parts.push(`group ${short(z.group_id)}`);
      if (z.view_id)
        parts.push(viewNames.get(z.view_id) ?? `view ${short(z.view_id)}`);
      else if (anyView) parts.push("no view");
      return { z, key: parts.join(" / "), parts };
    });
    const count = new Map<string, number>();
    for (const d of drafted) count.set(d.key, (count.get(d.key) ?? 0) + 1);
    for (const { z, key, parts } of drafted) {
      const out =
        (count.get(key) ?? 0) > 1 ? [...parts, `zone ${short(z.id)}`] : parts;
      labels.set(z.id, `${z.name} (${out.join(" / ")})`);
    }
  }
  return (z) => labels.get(z.id) ?? z.name;
}
