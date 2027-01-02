/**
 * DecommissionHostModal — preview everything tied to a host, untick what to
 * keep, then remove the rest through the normal delete paths (#4493).
 *
 * The preview is read-only (`GET /ipam/host-footprint`). It is read when the
 * dialog opens and again whenever React Query refetches (tab switch,
 * reconnect). A refetch never touches the operator's ticks: when the footprint
 * differs from the one they looked at, the dialog names what changed, closes an
 * open confirm and holds the action until they say they have checked it. New
 * rows arrive unticked. The commit still refuses a row that changed since, and
 * refuses the whole request when the caller may not delete a ticked row, so the
 * dialog shows the reason inside the confirm that stays open (`error`).
 *
 * Rows the address delete takes by itself (its own DNS records and
 * reservation) are listed under it and follow its checkbox.
 */
import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { ConfirmModal } from "@/components/ui/confirm-modal";
import { FormError } from "@/components/ui/form-error";
import { Modal } from "@/components/ui/modal";
import {
  defaultTicks,
  footprintChanges,
  keptTicks,
  selectedItems,
  type FootprintChanges,
} from "./decommission-selection";
import {
  formatApiError,
  ipamApi,
  type DecommissionHostResponse,
  type DecommissionHostResult,
  type HostFootprint,
  type HostFootprintItem,
  type IPAddress,
} from "@/lib/api";

const KIND_LABEL: Record<HostFootprintItem["kind"], string> = {
  ip_address: "IP address",
  dns_record: "DNS record",
  dhcp_static: "DHCP reservation",
  dhcp_mac_block: "MAC block",
};

const STATUS_LABEL: Record<string, string> = {
  deleted: "Removed",
  removed_with_address: "Removed with its address",
  remains: "Still there",
  failed: "Failed",
};

/** What happened to a row: the address and DNS delete routes keep theirs. */
function statusLabel(r: DecommissionHostResult): string {
  if (r.status === "deleted" && r.kind === "ip_address")
    return "Marked as orphan";
  if (r.status === "deleted" && r.kind === "dns_record")
    return "Moved to Trash";
  return STATUS_LABEL[r.status] ?? r.status;
}

/** The rows that moved since the operator last looked, by name. */
function ChangeNotice({
  changes,
  items,
  ticked,
  onChecked,
}: {
  changes: FootprintChanges;
  items: HostFootprintItem[];
  ticked: Set<string>;
  onChecked: () => void;
}) {
  const state = (i: HostFootprintItem) => {
    if (!i.implicit_with)
      return ticked.has(i.id) ? "still ticked" : "not ticked";
    const address = items.find((a) => a.id === i.implicit_with)?.label;
    return `goes with ${address}, ${
      ticked.has(i.implicit_with) ? "which is ticked" : "which is not ticked"
    }`;
  };
  const rows = [
    ...changes.added.map((i) => ["New", i, state(i)] as const),
    ...changes.changed.map((i) => ["Changed", i, state(i)] as const),
    ...changes.removed.map((i) => ["No longer listed", i, ""] as const),
  ];
  return (
    <div
      role="alert"
      className="space-y-2 rounded-md border border-amber-500/50 bg-amber-500/10 p-3 text-sm"
    >
      <p className="font-medium">
        This host changed while the dialog was open. Nothing was ticked for you:
        check the list before you continue.
      </p>
      <ul className="space-y-1">
        {rows.map(([what, i, note]) => (
          <li key={`${i.kind}:${i.id}`} className="break-all">
            {what}: {KIND_LABEL[i.kind]}{" "}
            <span className="font-mono">{i.label}</span>
            {note && <span className="text-muted-foreground"> ({note})</span>}
          </li>
        ))}
        {changes.truncated && <li>The list is now cut short differently.</li>}
      </ul>
      <button
        type="button"
        className="rounded-md border bg-background px-3 py-1.5 text-sm hover:bg-muted"
        onClick={onChecked}
      >
        I have checked the changes
      </button>
    </div>
  );
}

export function DecommissionHostModal({
  address,
  onClose,
}: {
  address: IPAddress;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const anchor = { address_id: address.id };
  const preview = useQuery({
    queryKey: ["host-footprint", address.id],
    queryFn: () => ipamApi.hostFootprint(anchor),
    // Always the rows as they are now: the commit refuses a stale version.
    gcTime: 0,
    staleTime: 0,
    retry: false,
  });
  const data = preview.data;
  const items = useMemo(() => data?.items ?? [], [data]);
  // The footprint the operator has looked at, and what they ticked in it.
  const [reviewed, setReviewed] = useState<HostFootprint | null>(null);
  const [ticked, setTicked] = useState<Set<string>>(new Set());
  const [confirming, setConfirming] = useState(false);
  const [outcome, setOutcome] = useState<DecommissionHostResponse | null>(null);

  // Start with the selected host's own rows ticked, once. Rows found only
  // through a shared MAC / name, or CNAME / SRV / MX records pointing at the
  // host, may belong to someone else: they start unticked, with their warning.
  useEffect(() => {
    if (data && !reviewed) {
      setReviewed(data);
      setTicked(defaultTicks(data.items));
    }
  }, [data, reviewed]);

  const changes = useMemo(
    () => (data && reviewed ? footprintChanges(reviewed, data) : null),
    [data, reviewed],
  );
  const effective = useMemo(() => keptTicks(items, ticked), [items, ticked]);

  const commit = useMutation({
    mutationFn: () =>
      ipamApi.decommissionHost(
        anchor,
        selectedItems(items, effective).map((i) => ({
          kind: i.kind,
          id: i.id,
          version: i.version,
        })),
      ),
    onSuccess: (res) => {
      setConfirming(false);
      setOutcome(res);
      for (const key of [
        "addresses",
        "dns-records",
        "dns-group-records",
        "dns-zones",
        "subnets",
        "blocks",
        "host-footprint",
      ]) {
        void qc.invalidateQueries({ queryKey: [key] });
      }
    },
  });

  const chosen = selectedItems(items, effective);
  const permanent = chosen.filter((i) => !i.recoverable).length;
  const hasAddress = chosen.some((i) => i.kind === "ip_address");
  const hasRecord = chosen.some(
    (i) => i.kind === "dns_record" && !i.implicit_with,
  );
  // Once there is an outcome the footprint has moved because of this dialog.
  const stale = !outcome && changes !== null;

  function closeConfirm() {
    setConfirming(false);
    // After a refusal, read the host again so the change is named.
    if (commit.isError) void preview.refetch();
    commit.reset();
  }

  // A confirm opened on the old list must not commit the new one.
  const { isPending, reset } = commit;
  useEffect(() => {
    if (stale && confirming && !isPending) {
      setConfirming(false);
      reset();
    }
  }, [stale, confirming, isPending, reset]);

  const byAddress = new Map<string, HostFootprintItem[]>();
  for (const i of items) {
    if (i.implicit_with) {
      byAddress.set(i.implicit_with, [
        ...(byAddress.get(i.implicit_with) ?? []),
        i,
      ]);
    }
  }
  const top = items.filter((i) => !i.implicit_with);

  const toggle = (id: string) =>
    setTicked((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  return (
    <Modal title="Decommission host" onClose={onClose} wide>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">
          Everything found for{" "}
          <span className="font-mono font-medium">{address.address}</span>
          {address.fqdn || address.hostname ? (
            <>
              {" "}
              (
              <span className="break-all font-mono font-medium">
                {address.fqdn || address.hostname}
              </span>
              )
            </>
          ) : null}
          . Untick what to keep. A removed address stays in the subnet as an
          orphan, and the DNS records it published are taken out of DNS;
          restoring the address publishes them again. Other DNS records you tick
          go to the Trash. DHCP reservations and MAC blocks are removed
          outright.
        </p>

        {preview.isLoading && (
          <p className="text-sm text-muted-foreground">Looking…</p>
        )}
        {preview.isError && (
          <FormError>
            {formatApiError(preview.error, "Failed to load the host.")}
          </FormError>
        )}
        {preview.data?.truncated && (
          <FormError>
            Too many rows match this host; the list is cut short. Narrow it
            before decommissioning.
          </FormError>
        )}
        {stale && changes && (
          <ChangeNotice
            changes={changes}
            items={items}
            ticked={effective}
            onChecked={() => {
              setReviewed(data ?? null);
              setTicked(effective);
            }}
          />
        )}
        {preview.data && !outcome && top.length === 0 && (
          <p className="text-sm text-muted-foreground">
            {preview.data.note ?? "Nothing found."}
          </p>
        )}

        {outcome ? (
          <div className="space-y-2">
            <p className="text-sm font-medium">
              {outcome.deleted} removed
              {outcome.failed > 0 ? `, ${outcome.failed} failed` : ""}.
            </p>
            <ul className="divide-y rounded-md border text-sm">
              {outcome.results.map((r) => (
                <li
                  key={`${r.kind}:${r.id}`}
                  className="flex items-start justify-between gap-3 px-3 py-2"
                >
                  <span className="break-all font-mono">{r.label}</span>
                  <span
                    className={
                      r.status === "failed" || r.status === "remains"
                        ? "text-destructive"
                        : "text-muted-foreground"
                    }
                  >
                    {statusLabel(r)}
                    {r.detail ? `: ${r.detail}` : ""}
                  </span>
                </li>
              ))}
            </ul>
            {outcome.correlation_id && (
              <p className="text-xs text-muted-foreground">
                Audit correlation id:{" "}
                <span className="font-mono">{outcome.correlation_id}</span>
              </p>
            )}
            <div className="flex justify-end">
              <button
                type="button"
                className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
                onClick={onClose}
              >
                Close
              </button>
            </div>
          </div>
        ) : (
          top.length > 0 && (
            <>
              <ul className="divide-y rounded-md border text-sm">
                {top.map((i) => (
                  <li key={`${i.kind}:${i.id}`} className="px-3 py-2">
                    <label className="flex items-start gap-3">
                      <input
                        type="checkbox"
                        className="mt-1"
                        checked={effective.has(i.id)}
                        disabled={!i.selectable}
                        onChange={() => toggle(i.id)}
                        aria-label={`${KIND_LABEL[i.kind]} ${i.label}`}
                      />
                      <span className="min-w-0 flex-1">
                        <span className="break-all font-mono">{i.label}</span>
                        <span className="ml-2 text-xs text-muted-foreground">
                          {KIND_LABEL[i.kind]} · {i.relation}
                        </span>
                        {i.detail && (
                          <span className="block break-all text-xs text-muted-foreground">
                            {i.detail}
                          </span>
                        )}
                        {i.warning && (
                          <span className="block text-xs text-amber-600 dark:text-amber-400">
                            {i.warning}
                          </span>
                        )}
                        {i.refusal && (
                          <span className="block text-xs text-amber-600 dark:text-amber-400">
                            Cannot be removed here: {i.refusal}
                          </span>
                        )}
                      </span>
                    </label>
                    {(byAddress.get(i.id) ?? []).map((c) => (
                      <p
                        key={`${c.kind}:${c.id}`}
                        className="ml-7 mt-1 break-all text-xs text-muted-foreground"
                      >
                        Removed with it: {KIND_LABEL[c.kind]}{" "}
                        <span className="font-mono">{c.label}</span>
                      </p>
                    ))}
                  </li>
                ))}
              </ul>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
                  onClick={onClose}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
                  disabled={effective.size === 0 || stale}
                  onClick={() => setConfirming(true)}
                >
                  Decommission {effective.size} row
                  {effective.size === 1 ? "" : "s"}…
                </button>
              </div>
            </>
          )
        )}
      </div>

      <ConfirmModal
        open={confirming}
        title="Decommission host"
        tone="destructive"
        autoFocusCancel
        confirmLabel="Decommission"
        loading={commit.isPending}
        message={
          <>
            Remove {chosen.length} row{chosen.length === 1 ? "" : "s"} for{" "}
            <span className="font-mono">{address.address}</span> through the
            normal delete paths.
            {permanent > 0 &&
              ` ${permanent} of them (reservations and MAC blocks) cannot be restored.`}
            {hasAddress &&
              " Each address becomes an orphan; restoring it publishes its own DNS records again."}
            {hasRecord && " Other DNS records go to the Trash."} Each row is
            applied on its own: if one fails the others still go through, and
            the result lists every row.
          </>
        }
        error={
          commit.isError
            ? formatApiError(commit.error, "Failed to decommission the host.")
            : null
        }
        onConfirm={() => commit.mutate()}
        onClose={closeConfirm}
      />
    </Modal>
  );
}
