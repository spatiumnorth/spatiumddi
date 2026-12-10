import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import {
  dnsApi,
  type DNSServerGroup,
  type DNSZone,
  type ZoneTransferEntry,
  type ZoneTransferResult,
} from "@/lib/api";
import { cn } from "@/lib/utils";

/**
 * Zone transfers (#4495) — who transferred this zone and who asked and was
 * refused, from each BIND9 server's own xfer-out / security log. Kept for 30
 * days. Read-only: the two alert rules (Alerts → Rules) do the paging.
 */

const PAGE = 50;

const RESULT_CHIP: Record<ZoneTransferResult, { cls: string; label: string }> =
  {
    completed: {
      cls: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
      label: "Completed",
    },
    started: {
      cls: "bg-sky-500/15 text-sky-600 dark:text-sky-400",
      label: "Started",
    },
    refused: {
      cls: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
      label: "Refused",
    },
    failed: {
      cls: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
      label: "Failed",
    },
  };

const FILTERS: { value: ZoneTransferResult | ""; label: string }[] = [
  { value: "", label: "All outcomes" },
  { value: "completed", label: "Completed" },
  { value: "refused", label: "Refused" },
  { value: "failed", label: "Failed" },
  { value: "started", label: "Started" },
];

function formatBytes(n: number | null): string {
  if (n === null) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

function Row({ e }: { e: ZoneTransferEntry }) {
  const chip = RESULT_CHIP[e.result] ?? RESULT_CHIP.failed;
  return (
    <tr className="border-t">
      <td className="whitespace-nowrap px-2 py-1 text-muted-foreground">
        {new Date(e.ts).toLocaleString()}
      </td>
      <td className="px-2 py-1 font-mono">{e.client_ip ?? "—"}</td>
      <td className="px-2 py-1">
        <span
          className={cn(
            "rounded px-1.5 py-0.5 text-[10px] font-medium",
            chip.cls,
          )}
        >
          {chip.label}
        </span>
      </td>
      <td className="px-2 py-1">{e.transfer_type ?? "—"}</td>
      <td className="px-2 py-1">{e.server_name ?? "—"}</td>
      <td className="px-2 py-1 font-mono">{e.tsig_key ?? "—"}</td>
      <td className="px-2 py-1">{e.view ?? "—"}</td>
      <td className="px-2 py-1 text-right">{e.serial ?? "—"}</td>
      <td className="px-2 py-1 text-right">{formatBytes(e.bytes_sent)}</td>
    </tr>
  );
}

export function TransfersView({
  group,
  zone,
}: {
  group: DNSServerGroup;
  zone: DNSZone;
}) {
  const [result, setResult] = useState<ZoneTransferResult | "">("");
  const [offset, setOffset] = useState(0);
  const { data, isFetching, error, refetch } = useQuery({
    queryKey: ["dns-zone-transfers", group.id, zone.id, result, offset],
    queryFn: () =>
      dnsApi.getZoneTransfers(group.id, zone.id, {
        result: result || undefined,
        limit: PAGE,
        offset,
      }),
  });
  const items = data?.items ?? [];
  const total = data?.total ?? 0;

  return (
    <div className="flex-1 overflow-auto p-5">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <p className="max-w-2xl text-xs text-muted-foreground">
          Transfer requests the zone's BIND9 servers served or refused, from
          their own logs, for the last 30 days. Turn on the "DNS zone transfer
          refused" and "DNS zone transferred to an unexpected client" alert
          rules to be told about them.
        </p>
        <div className="flex items-center gap-2">
          <select
            aria-label="Filter by outcome"
            value={result}
            onChange={(e) => {
              setResult(e.target.value as ZoneTransferResult | "");
              setOffset(0);
            }}
            className="rounded border bg-background px-2 py-1 text-xs"
          >
            {FILTERS.map((f) => (
              <option key={f.value} value={f.value}>
                {f.label}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => void refetch()}
            className="inline-flex items-center gap-1.5 rounded border px-2 py-1 text-xs hover:bg-muted"
          >
            <RefreshCw
              className={cn("h-3.5 w-3.5", isFetching && "animate-spin")}
            />
            Refresh
          </button>
        </div>
      </div>

      {error ? (
        <p role="alert" className="text-sm text-destructive">
          Could not load the transfers:{" "}
          {error instanceof Error ? error.message : String(error)}
        </p>
      ) : !data ? (
        <p className="text-sm text-muted-foreground">Loading transfers…</p>
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No zone transfers were logged for this zone. A server only reports
          them once its agent is current, and only BIND9 servers do.
        </p>
      ) : (
        <>
          <div className="overflow-x-auto rounded border">
            <table className="w-full min-w-[52rem] text-xs">
              <thead className="bg-muted/50 text-muted-foreground">
                <tr>
                  <th className="px-2 py-1 text-left font-medium">Time</th>
                  <th className="px-2 py-1 text-left font-medium">Client</th>
                  <th className="px-2 py-1 text-left font-medium">Outcome</th>
                  <th className="px-2 py-1 text-left font-medium">Type</th>
                  <th className="px-2 py-1 text-left font-medium">Server</th>
                  <th className="px-2 py-1 text-left font-medium">TSIG key</th>
                  <th className="px-2 py-1 text-left font-medium">View</th>
                  <th className="px-2 py-1 text-right font-medium">Serial</th>
                  <th className="px-2 py-1 text-right font-medium">Size</th>
                </tr>
              </thead>
              <tbody>
                {items.map((e) => (
                  <Row key={e.id} e={e} />
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-2 flex items-center justify-between text-xs text-muted-foreground">
            <span>
              {offset + 1}–{offset + items.length} of {total}
            </span>
            <span className="flex gap-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE))}
                className="rounded border px-2 py-1 enabled:hover:bg-muted disabled:opacity-50"
              >
                Newer
              </button>
              <button
                type="button"
                disabled={offset + PAGE >= total}
                onClick={() => setOffset(offset + PAGE)}
                className="rounded border px-2 py-1 enabled:hover:bg-muted disabled:opacity-50"
              >
                Older
              </button>
            </span>
          </div>
        </>
      )}
    </div>
  );
}
