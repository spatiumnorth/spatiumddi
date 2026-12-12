/**
 * DecommissionHostModal — preview everything tied to a host, untick what to
 * keep, then remove the rest through the normal delete paths (#4493).
 *
 * The preview is read-only (`GET /ipam/host-footprint`) and is re-read every
 * time the dialog opens, so the versions it sends back with the commit are the
 * ones on screen. The commit refuses a row that changed since, and refuses the
 * whole request when the caller may not delete a ticked row, so the dialog
 * shows the reason inside the confirm that stays open (`error`).
 *
 * Rows the address delete takes by itself (its own DNS records and
 * reservation) are listed under it and follow its checkbox.
 */
import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { ConfirmModal } from "@/components/ui/confirm-modal";
import { FormError } from "@/components/ui/form-error";
import { Modal } from "@/components/ui/modal";
import { selectedItems } from "./decommission-selection";
import {
  formatApiError,
  ipamApi,
  type DecommissionHostResponse,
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
  const items = useMemo(() => preview.data?.items ?? [], [preview.data]);
  const [ticked, setTicked] = useState<Set<string>>(new Set());
  const [confirming, setConfirming] = useState(false);
  const [outcome, setOutcome] = useState<DecommissionHostResponse | null>(null);

  // Start with the selected host's own rows ticked. Rows found only through a
  // shared MAC / name, or CNAME / SRV / MX records pointing at the host, may
  // belong to someone else: they start unticked, with their warning.
  useEffect(() => {
    setTicked(
      new Set(
        items
          .filter((i) => i.selectable && !i.implicit_with && i.default_selected)
          .map((i) => i.id),
      ),
    );
  }, [items]);

  const commit = useMutation({
    mutationFn: () =>
      ipamApi.decommissionHost(
        anchor,
        selectedItems(items, ticked).map((i) => ({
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

  const chosen = selectedItems(items, ticked);
  const permanent = chosen.filter((i) => !i.recoverable).length;

  function closeConfirm() {
    setConfirming(false);
    commit.reset();
  }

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
          . Untick what to keep. Addresses and DNS records go to the Trash;
          reservations and MAC blocks are removed outright.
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
        {preview.data && top.length === 0 && (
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
                    {STATUS_LABEL[r.status] ?? r.status}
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
                        checked={ticked.has(i.id)}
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
                  disabled={ticked.size === 0}
                  onClick={() => setConfirming(true)}
                >
                  Decommission {ticked.size} row{ticked.size === 1 ? "" : "s"}…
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
              ` ${permanent} of them (reservations and MAC blocks) cannot be restored from the Trash.`}{" "}
            Each row is applied on its own: if one fails the others still go
            through, and the result lists every row.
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
