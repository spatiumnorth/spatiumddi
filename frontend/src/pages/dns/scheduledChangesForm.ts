import type { DNSRecord, DNSScheduledChangeCreate, DNSZone } from "@/lib/api";

export type ScheduleKind = "create" | "update" | "delete";

export interface ScheduleForm {
  kind: ScheduleKind;
  /** ``datetime-local`` value: the operator's wall clock, no offset. */
  when: string;
  name: string;
  recordType: string;
  value: string;
  ttl: string;
  /** MX preference / SRV priority; SRV also weight + port (as Add Record). */
  priority: string;
  weight: string;
  port: string;
}

/** Which structured fields a record type carries (RFC 2782 / 1035). */
export function structFields(type: string): {
  usesPriority: boolean;
  isSrv: boolean;
} {
  const t = type.trim().toUpperCase();
  return { usesPriority: t === "MX" || t === "SRV", isSrv: t === "SRV" };
}

const STRUCT_KEYS = ["priority", "weight", "port"] as const;

/** The struct fields a change would send: only those the type uses, and (for
 *  an update) only those that differ from the record. */
function structChanges(
  f: ScheduleForm,
  record: DNSRecord | null,
): Partial<Record<(typeof STRUCT_KEYS)[number], number>> {
  const type = f.kind === "create" ? f.recordType : (record?.record_type ?? "");
  const { usesPriority, isSrv } = structFields(type);
  const out: Partial<Record<(typeof STRUCT_KEYS)[number], number>> = {};
  for (const k of STRUCT_KEYS) {
    if (k === "priority" ? !usesPriority : !isSrv) continue;
    const raw = f[k].trim();
    if (raw === "") continue;
    const n = Number(raw);
    if (f.kind === "update" && record && record[k] === n) continue;
    out[k] = n;
  }
  return out;
}

/** ``datetime-local`` text (local time) to a UTC ISO string, or null when it
 *  is empty or not a date. The server wants a UTC offset on the wire. */
export function localToUtcIso(local: string): string | null {
  if (!local) return null;
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/** The first reason the form cannot be sent, or null. Mirrors what the server
 *  would refuse so the operator hears it before the round trip. */
export function validateSchedule(
  f: ScheduleForm,
  now: Date = new Date(),
  record: DNSRecord | null = null,
): string | null {
  const iso = localToUtcIso(f.when);
  if (!iso) return "Pick the date and time to apply the change.";
  if (new Date(iso).getTime() <= now.getTime())
    return "The time must be in the future.";
  if (f.ttl.trim() !== "" && !/^\d+$/.test(f.ttl.trim()))
    return "TTL must be a whole number of seconds.";
  if (f.kind === "create") {
    if (!f.name.trim()) return "Enter the record name (@ for the apex).";
    if (!f.recordType.trim()) return "Enter the record type.";
    if (!f.value.trim()) return "Enter the record value.";
  }
  if (f.kind !== "delete") {
    const type =
      f.kind === "create" ? f.recordType : (record?.record_type ?? "");
    const { usesPriority, isSrv } = structFields(type);
    const used = [
      ...(usesPriority ? (["priority"] as const) : []),
      ...(isSrv ? (["weight", "port"] as const) : []),
    ];
    for (const k of used) {
      const label = `${k[0].toUpperCase()}${k.slice(1)}`;
      if (f[k].trim() !== "" && !/^\d+$/.test(f[k].trim()))
        return `${label} must be a whole number.`;
      // #5762 — the limits Add Record's boxes carry.
      if (f[k].trim() !== "" && Number(f[k].trim()) > 65535)
        return `${label} must be between 0 and 65535.`;
    }
    if (f.kind === "create" && isSrv && used.some((k) => f[k].trim() === ""))
      return "SRV records require priority, weight, and port.";
  }
  if (
    f.kind === "update" &&
    !f.value.trim() &&
    f.ttl.trim() === "" &&
    Object.keys(structChanges(f, record)).length === 0
  )
    return "Change the value or the TTL (or the priority / weight / port).";
  return null;
}

export function buildScheduleBody(
  f: ScheduleForm,
  record: DNSRecord | null,
): DNSScheduledChangeCreate {
  const scheduled_at = localToUtcIso(f.when) as string;
  const ttl = f.ttl.trim() === "" ? undefined : Number(f.ttl);
  if (f.kind === "create")
    return {
      action: "create",
      scheduled_at,
      record: {
        name: f.name.trim(),
        record_type: f.recordType.trim().toUpperCase(),
        value: f.value.trim(),
        ...(ttl !== undefined ? { ttl } : {}),
        ...structChanges(f, record),
      },
    };
  const record_id = (record as DNSRecord).id;
  if (f.kind === "delete") return { action: "delete", scheduled_at, record_id };
  return {
    action: "update",
    scheduled_at,
    record_id,
    changes: {
      ...(f.value.trim() ? { value: f.value.trim() } : {}),
      ...(ttl !== undefined ? { ttl } : {}),
      ...structChanges(f, record),
    },
  };
}

/** Why no record change can be scheduled in ``zone``, or undefined when it can.
 *  The server refuses these (#6558): the records are not kept here, or an
 *  integration's reconciler owns them. */
export function scheduleBlockedReason(
  zone: Pick<
    DNSZone,
    "zone_type" | "tailscale_tenant_id" | "netbird_instance_id"
  >,
): string | undefined {
  const owner = zone.tailscale_tenant_id
    ? "Tailscale"
    : zone.netbird_instance_id
      ? "NetBird"
      : null;
  if (owner)
    return `Records are managed by the ${owner} reconciler, so no change can be scheduled here.`;
  if (zone.zone_type === "forward")
    return "This is a forward zone: it holds no records, queries are sent to its forwarders.";
  if (zone.zone_type === "secondary" || zone.zone_type === "stub")
    return `This is a ${zone.zone_type} zone: its records come from its masters, so no change can be scheduled here.`;
  return undefined;
}
