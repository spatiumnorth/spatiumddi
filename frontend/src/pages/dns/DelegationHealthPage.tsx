import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { dnsApi, type DelegationStatus } from "@/lib/api";
import { ListReadError } from "@/components/ui/list-read-error";
import { useStickyLocation } from "@/lib/stickyLocation";
import { DelegationChip } from "./delegationStatus";

const PAGE_SIZE = 50;
const STATUSES: DelegationStatus[] = [
  "unhealthy",
  "warning",
  "error",
  "healthy",
  "skipped",
];

/**
 * Every zone's latest delegation health check (#4736), worst first. The
 * per-zone detail, with Check now, is the zone's Delegation tab.
 */
export function DelegationHealthPage() {
  useStickyLocation("spatium.lastUrl.dnsDelegationHealth");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const { data, isLoading, error } = useQuery({
    queryKey: ["dns-delegation-health", status, search, page],
    queryFn: () =>
      dnsApi.listDelegationHealth({
        status: status || undefined,
        search: search || undefined,
        page,
        page_size: PAGE_SIZE,
      }),
  });
  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-3">
        <div>
          <h1 className="text-lg font-semibold">Delegation health</h1>
          <p className="text-xs text-muted-foreground">
            Whether each zone's parent still publishes the NS, glue and DS the
            zone serves. Turn on the scheduled checks in Settings, DNS.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <input
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search zones"
            aria-label="Search zones"
            className="rounded-md border bg-background px-2 py-1 text-sm"
          />
          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setPage(1);
            }}
            aria-label="Status"
            className="rounded-md border bg-background px-2 py-1 text-sm"
          >
            <option value="">All statuses</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="flex-1 overflow-auto p-5">
        {error ? (
          <ListReadError error={error} what="delegation health" />
        ) : isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : !data || data.items.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No zone has been checked yet.
          </p>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-muted-foreground">
                <th className="py-2 pr-3 font-medium">Zone</th>
                <th className="py-2 pr-3 font-medium">Status</th>
                <th className="py-2 pr-3 font-medium">Result</th>
                <th className="py-2 font-medium">Checked</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((r) => (
                <tr key={r.zone_id} className="border-b last:border-0">
                  <td className="py-2 pr-3 font-mono text-xs">
                    <Link
                      className="hover:underline"
                      to={`/dns?group=${r.group_id}&zone=${r.zone_id}&subtab=delegation`}
                    >
                      {r.zone_name.replace(/\.$/, "")}
                    </Link>
                  </td>
                  <td className="py-2 pr-3">
                    <DelegationChip status={r.status} />
                  </td>
                  <td className="py-2 pr-3">{r.summary}</td>
                  <td className="py-2 text-xs text-muted-foreground">
                    {r.checked_at
                      ? new Date(r.checked_at).toLocaleString()
                      : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {pages > 1 && (
        <div className="flex items-center justify-end gap-2 border-t px-5 py-2 text-sm">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => setPage(page - 1)}
            className="rounded-md border px-2 py-1 disabled:opacity-50"
          >
            Previous
          </button>
          <span className="text-xs text-muted-foreground">
            Page {page} of {pages}
          </span>
          <button
            type="button"
            disabled={page >= pages}
            onClick={() => setPage(page + 1)}
            className="rounded-md border px-2 py-1 disabled:opacity-50"
          >
            Next
          </button>
        </div>
      )}
    </div>
  );
}
