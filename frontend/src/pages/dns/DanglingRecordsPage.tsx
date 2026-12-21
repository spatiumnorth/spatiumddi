import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { RefreshCw, Trash2, Unlink } from "lucide-react";

import {
  dnsApi,
  formatApiError,
  type DanglingReason,
  type DanglingRecordParams,
} from "@/lib/api";
import { ListEmpty } from "@/components/ui/list-read-error";
import { HeaderButton } from "@/components/ui/header-button";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";
import { countNoun } from "@/lib/count-noun";
import { cn } from "@/lib/utils";

const PAGE_SIZE = 100;

const REASONS: { id: DanglingReason; label: string; hint: string }[] = [
  {
    id: "no_subnet",
    label: "In no subnet",
    hint: "The address is in no subnet IPAM tracks",
  },
  {
    id: "unallocated",
    label: "Unallocated",
    hint: "In a subnet, but no IPAM row or one marked available",
  },
  {
    id: "decommissioned",
    label: "Decommissioned",
    hint: "The IPAM row is deprecated or its decommission date has arrived",
  },
  {
    id: "dead",
    label: "Not seen",
    hint: "Allocated, but discovery has not seen it within the window",
  },
];

const inputCls =
  "rounded-md border bg-background px-2 py-1.5 text-sm focus:outline-none focus:ring-1 focus:ring-ring";

/**
 * Dangling DNS records (issue #4723): A / AAAA records pointing at an IP IPAM
 * says nobody holds. Select rows, review the exact records in the confirm
 * dialog, and delete them through the zone's bulk-delete route (soft delete to
 * Trash, wire retraction and audit all apply).
 */
export function DanglingRecordsPage() {
  const [reason, setReason] = useState<DanglingReason | "">("");
  const [staleDays, setStaleDays] = useState(90);
  const [includeNeverSeen, setIncludeNeverSeen] = useState(false);
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [confirming, setConfirming] = useState(false);
  const qc = useQueryClient();
  const perms = usePermissions();
  const canDelete = perms.can("delete", "dns_record");
  // The API blanks the IPAM evidence for a caller without these, and a blank
  // field must not be worded as a fact ("never seen", "no IPAM row").
  const canReadIpam =
    perms.can("read", "ip_address") && perms.can("read", "subnet");

  const params = useMemo<DanglingRecordParams>(
    () => ({
      reason: reason || undefined,
      stale_days: staleDays,
      include_never_seen: includeNeverSeen,
      page,
      page_size: PAGE_SIZE,
    }),
    [reason, staleDays, includeNeverSeen, page],
  );
  const report = useQuery({
    queryKey: ["dns-dangling-records", params],
    queryFn: () => dnsApi.getDanglingRecords(params),
  });

  const items = report.data?.items ?? [];
  const chosen = items.filter((r) => selected.has(r.record_id));
  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  // One bulk-delete call per zone: the route is zone-scoped.
  const cleanup = useMutation({
    mutationFn: async (rows: typeof chosen) => {
      const byZone = new Map<string, typeof chosen>();
      for (const r of rows) {
        const k = `${r.group_id}/${r.zone_id}`;
        byZone.set(k, [...(byZone.get(k) ?? []), r]);
      }
      let deleted = 0;
      for (const grp of byZone.values()) {
        const res = await dnsApi.bulkDeleteRecords(
          grp[0].group_id,
          grp[0].zone_id,
          grp.map((r) => r.record_id),
        );
        deleted += res.deleted;
      }
      return deleted;
    },
    onSuccess: () => {
      setSelected(new Set());
      setConfirming(false);
      qc.invalidateQueries({ queryKey: ["dns-dangling-records"] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
    },
  });
  const total = report.data?.total ?? 0;
  const lastPage = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="flex items-center gap-2 text-xl font-semibold">
            <Unlink className="h-5 w-5 shrink-0" /> Dangling records
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            A and AAAA records whose address IPAM says nobody holds. Select rows
            to preview the exact records, then confirm. A deleted record goes to
            Trash and can be restored.
          </p>
        </div>
        <div className="flex gap-2">
          <HeaderButton
            variant="secondary"
            onClick={() => {
              cleanup.reset();
              setConfirming(true);
            }}
            disabled={chosen.length === 0}
            {...permissionGate(
              canDelete,
              "Requires delete permission on DNS records",
            )}
          >
            <Trash2 className="h-4 w-4" />
            Delete selected ({chosen.length})
          </HeaderButton>
          <HeaderButton
            variant="secondary"
            onClick={() => report.refetch()}
            disabled={report.isFetching}
          >
            <RefreshCw
              className={cn("h-4 w-4", report.isFetching && "animate-spin")}
            />
            Refresh
          </HeaderButton>
        </div>
      </div>

      <div className="flex flex-wrap items-end gap-4 rounded-md border bg-muted/20 p-3">
        <label className="flex flex-col gap-1 text-xs font-medium text-muted-foreground">
          Reason
          <select
            className={cn(inputCls, "w-56")}
            value={reason}
            onChange={(e) => {
              setReason(e.target.value as DanglingReason | "");
              setPage(1);
            }}
          >
            <option value="">
              All reasons
              {report.data ? ` (${sumCounts(report.data.counts)})` : ""}
            </option>
            {REASONS.map((r) => (
              <option key={r.id} value={r.id} title={r.hint}>
                {r.label}
                {report.data ? ` (${report.data.counts[r.id]})` : ""}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs font-medium text-muted-foreground">
          Not-seen window (days)
          <input
            type="number"
            min={1}
            max={3650}
            className={cn(inputCls, "w-28")}
            value={staleDays}
            onChange={(e) => {
              setStaleDays(Math.max(1, Number(e.target.value) || 1));
              setPage(1);
            }}
          />
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            className="cursor-pointer"
            checked={includeNeverSeen}
            onChange={(e) => {
              setIncludeNeverSeen(e.target.checked);
              setPage(1);
            }}
          />
          Include never-seen
        </label>
      </div>

      <div className="min-w-0 overflow-x-auto rounded-md border">
        <table className="w-full min-w-[760px] text-sm">
          <thead className="bg-muted/40 text-left text-xs uppercase text-muted-foreground">
            <tr>
              <th className="w-8 px-3 py-2">
                <input
                  type="checkbox"
                  aria-label="Select all on this page"
                  checked={items.length > 0 && chosen.length === items.length}
                  onChange={(e) =>
                    setSelected(
                      e.target.checked
                        ? new Set(items.map((r) => r.record_id))
                        : new Set(),
                    )
                  }
                />
              </th>
              <th className="px-3 py-2">Record</th>
              <th className="px-3 py-2">Type</th>
              <th className="px-3 py-2">Points at</th>
              <th className="px-3 py-2">Zone</th>
              <th className="px-3 py-2">Why</th>
            </tr>
          </thead>
          <tbody>
            {report.isLoading ? (
              <tr>
                <td
                  colSpan={6}
                  className="px-3 py-8 text-center text-muted-foreground"
                >
                  Loading…
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td
                  colSpan={6}
                  className="px-3 py-8 text-center text-muted-foreground"
                >
                  <ListEmpty error={report.error} what="dangling records">
                    No dangling records. Every A and AAAA record points at an
                    address IPAM holds.
                  </ListEmpty>
                </td>
              </tr>
            ) : (
              items.map((r) => (
                <tr key={r.record_id} className="border-t">
                  <td className="px-3 py-2">
                    <input
                      type="checkbox"
                      aria-label={`Select ${r.fqdn} ${r.value}`}
                      checked={selected.has(r.record_id)}
                      onChange={() => toggle(r.record_id)}
                    />
                  </td>
                  <td className="px-3 py-2 font-mono text-xs">{r.fqdn}</td>
                  <td className="px-3 py-2">{r.record_type}</td>
                  <td className="px-3 py-2 font-mono text-xs">{r.value}</td>
                  <td className="px-3 py-2">
                    <Link
                      className="text-primary hover:underline"
                      to={`/dns?group=${r.group_id}&zone=${r.zone_id}`}
                    >
                      {r.zone_name}
                    </Link>
                    {r.view_name ? (
                      <span className="text-muted-foreground">
                        {" "}
                        ({r.view_name})
                      </span>
                    ) : null}
                  </td>
                  <td className="px-3 py-2 text-xs">
                    {REASONS.find((x) => x.id === r.reason)?.label}
                    <span className="block text-muted-foreground">
                      {r.reason === "no_subnet" || canReadIpam
                        ? detail(r)
                        : null}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {total > PAGE_SIZE && (
        <div className="flex items-center justify-between text-sm">
          <span className="text-muted-foreground">
            Page {page} of {lastPage} ({countNoun(total, "record")})
          </span>
          <div className="flex gap-2">
            <HeaderButton
              variant="secondary"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
            >
              Previous
            </HeaderButton>
            <HeaderButton
              variant="secondary"
              disabled={page >= lastPage}
              onClick={() => setPage((p) => p + 1)}
            >
              Next
            </HeaderButton>
          </div>
        </div>
      )}
      <ConfirmModal
        open={confirming}
        title={`Delete ${chosen.length} dangling record${chosen.length === 1 ? "" : "s"}?`}
        tone="destructive"
        confirmLabel="Move to Trash"
        loading={cleanup.isPending}
        error={
          cleanup.isError
            ? formatApiError(cleanup.error, "Delete failed")
            : null
        }
        message={
          <div className="space-y-2">
            <p>
              These records are moved to Trash and retracted from the DNS
              servers. A superadmin can restore them from Administration →
              Trash.
            </p>
            <ul className="max-h-60 overflow-auto rounded border p-2 font-mono text-xs">
              {chosen.map((r) => (
                <li key={r.record_id}>
                  {r.fqdn} {r.record_type} {r.value} ({r.zone_name})
                </li>
              ))}
            </ul>
          </div>
        }
        onConfirm={() => cleanup.mutate(chosen)}
        onClose={() => setConfirming(false)}
      />
    </div>
  );
}

function sumCounts(c: Record<string, number>): number {
  return Object.values(c).reduce((a, b) => a + b, 0);
}

function detail(r: {
  reason: DanglingReason;
  subnet: string | null;
  ip_status: string | null;
  decom_date: string | null;
  days_stale: number | null;
}): string {
  switch (r.reason) {
    case "no_subnet":
      return "No subnet contains this address";
    case "unallocated":
      return r.ip_status
        ? `Marked ${r.ip_status} in ${r.subnet}`
        : `No IPAM row in ${r.subnet ?? "its subnet"}`;
    case "decommissioned":
      return r.decom_date
        ? `Decommission date ${r.decom_date}`
        : `Marked ${r.ip_status}`;
    case "dead":
      return r.days_stale === null
        ? "Never seen on the wire"
        : `Not seen for ${r.days_stale} days`;
  }
}
