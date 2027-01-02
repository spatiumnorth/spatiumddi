// Non-fatal collision surfaced by the backend on IP assign / edit. The
// server returns 409 with ``detail = { warnings: [...], requires_confirmation: true }``
// when ``force=false`` and the pending (hostname, zone) or MAC already exists
// on another IP (an address, or a DHCP reservation, #6229). Where the caller
// may not see that other address the ``existing_*`` fields are absent. The
// user sees the list inline and re-submits with ``force=true`` to proceed.
export type CollisionWarning =
  | {
      kind: "fqdn_collision";
      fqdn: string;
      existing_ip?: string;
      existing_subnet?: string;
      existing_ip_id?: string;
    }
  | {
      kind: "mac_collision";
      mac_address: string;
      existing_ip: string;
      existing_hostname: string | null;
      existing_subnet: string;
      existing_ip_id: string;
    }
  | {
      kind: "dynamic_pool";
      address: string;
      pool_start: string | null;
      pool_end: string | null;
    }
  | {
      kind: "ptr_collision";
      zone: string;
      ptr_name: string;
      existing_value: string;
    };

// eslint-disable-next-line react-refresh/only-export-components
export function parseCollisionWarnings(
  err: unknown,
): CollisionWarning[] | null {
  const e = err as {
    response?: { status?: number; data?: { detail?: unknown } };
  };
  if (e?.response?.status !== 409) return null;
  const detail = e.response.data?.detail;
  if (
    !detail ||
    typeof detail !== "object" ||
    !Array.isArray((detail as { warnings?: unknown }).warnings)
  ) {
    return null;
  }
  return (detail as { warnings: CollisionWarning[] }).warnings;
}

export function CollisionWarningBanner({
  warnings,
}: {
  warnings: CollisionWarning[];
}) {
  return (
    <div
      role="alert"
      className="rounded-md border border-amber-500/60 bg-amber-500/10 p-2 text-xs"
    >
      <p className="mb-1 font-medium text-amber-700 dark:text-amber-400">
        Heads up — this assignment conflicts with existing entries:
      </p>
      <ul className="ml-4 list-disc space-y-0.5">
        {warnings.map((w, i) => (
          <li key={i}>
            {w.kind === "fqdn_collision" ? (
              <>
                FQDN <span className="font-mono">{w.fqdn}</span> is already{" "}
                {w.existing_ip ? (
                  <>
                    on <span className="font-mono">{w.existing_ip}</span> in{" "}
                    <span className="font-mono">{w.existing_subnet}</span>
                  </>
                ) : (
                  "in use by another address"
                )}
              </>
            ) : w.kind === "dynamic_pool" ? (
              <>
                <span className="font-mono">{w.address}</span> is inside dynamic
                DHCP pool{" "}
                <span className="font-mono">
                  {w.pool_start}–{w.pool_end}
                </span>
                . The DHCP server may lease it to another client — also add a
                matching static reservation on the scope.
              </>
            ) : w.kind === "mac_collision" ? (
              <>
                MAC <span className="font-mono">{w.mac_address}</span> is
                already on <span className="font-mono">{w.existing_ip}</span>
                {w.existing_hostname ? ` (${w.existing_hostname})` : ""} in{" "}
                <span className="font-mono">{w.existing_subnet}</span>
              </>
            ) : w.kind === "ptr_collision" ? (
              <>
                Reverse name{" "}
                <span className="font-mono">
                  {w.ptr_name === "@" ? w.zone : `${w.ptr_name}.${w.zone}`}
                </span>{" "}
                in zone <span className="font-mono">{w.zone}</span> already
                points to <span className="font-mono">{w.existing_value}</span>
              </>
            ) : (
              // A kind this page does not know yet is named, not drawn as
              // one of the others (#6850).
              <>Another conflict: {(w as { kind: string }).kind}</>
            )}
          </li>
        ))}
      </ul>
      <p className="mt-1 text-muted-foreground">
        Click the button again to save anyway, or cancel to adjust.
      </p>
    </div>
  );
}
