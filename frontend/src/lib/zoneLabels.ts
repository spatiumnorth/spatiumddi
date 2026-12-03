/** Labels for DNS zone pickers (#5148).
 *
 *  Two zones may share a name when they live in different views or groups, so
 *  a picker that prints the name alone shows indistinguishable rows. A name
 *  held by more than one zone in the list gets "(group / view)" appended; a
 *  name held once stays as it is. */
import type { DNSZone } from "@/lib/api";

const bare = (name: string) => name.replace(/\.$/, "");

/** Zone ids whose name collides with another zone in `zones`. */
export function ambiguousZoneNames(zones: DNSZone[]): Set<string> {
  const byName = new Map<string, DNSZone[]>();
  for (const z of zones) {
    const k = bare(z.name).toLowerCase();
    byName.set(k, [...(byName.get(k) ?? []), z]);
  }
  const ids = new Set<string>();
  for (const list of byName.values()) {
    if (list.length > 1) list.forEach((z) => ids.add(z.id));
  }
  return ids;
}

/** Build a zone -> label function. `groupNames` / `viewNames` map id -> name;
 *  a missing entry (unreadable, still loading) is left out of the suffix. */
export function makeZoneLabeler(
  zones: DNSZone[],
  groupNames: Map<string, string>,
  viewNames: Map<string, string>,
): (z: DNSZone) => string {
  const ambiguous = ambiguousZoneNames(zones);
  return (z) => {
    const name = z.name;
    if (!ambiguous.has(z.id)) return name;
    const parts = [
      groupNames.get(z.group_id),
      z.view_id ? viewNames.get(z.view_id) : undefined,
    ].filter((p): p is string => !!p);
    return parts.length ? `${name} (${parts.join(" / ")})` : name;
  };
}
