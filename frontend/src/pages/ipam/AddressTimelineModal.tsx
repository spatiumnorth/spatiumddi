import { useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import {
  ipamApi,
  type IPAddress,
  type TimelineEvent,
  type TimelineSource,
} from "@/lib/api";
import { Modal } from "@/components/ui/modal";
import { ListReadError } from "@/components/ui/list-read-error";
import { cn, zebraBodyCls } from "@/lib/utils";

const SOURCE_LABEL: Record<TimelineSource, string> = {
  ipam: "IPAM",
  dns: "DNS",
  dhcp: "DHCP",
  discovery: "Discovery",
};

const SOURCE_BADGE: Record<TimelineSource, string> = {
  ipam: "bg-blue-500/15 text-blue-600 dark:text-blue-400",
  dns: "bg-violet-500/15 text-violet-600 dark:text-violet-400",
  dhcp: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  discovery: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
};

const PAGE_SIZE = 50;

/** A `datetime-local` value is wall-clock time; the API takes an instant. */
function toIso(local: string): string | undefined {
  if (!local) return undefined;
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

/**
 * One chronological history of an address (#4733): IPAM changes, DNS records
 * and their changes, DHCP leases and discovery sightings, newest first. Only the sources
 * the caller may read are offered as filters.
 */
export function AddressTimelineModal({
  address,
  onClose,
}: {
  address: IPAddress;
  onClose: () => void;
}) {
  const [picked, setPicked] = useState<TimelineSource[]>([]);
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const query = {
    source: picked.length ? picked : undefined,
    since: toIso(since),
    until: toIso(until),
  };
  const {
    data,
    isLoading,
    error,
    fetchNextPage,
    hasNextPage,
    isFetchingNextPage,
  } = useInfiniteQuery({
    queryKey: ["ip-timeline", address.id, picked, since, until],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) =>
      ipamApi.getTimeline(address.id, {
        ...query,
        cursor: pageParam,
        limit: PAGE_SIZE,
      }),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
  const events: TimelineEvent[] = data?.pages.flatMap((p) => p.items) ?? [];
  const available = data?.pages[0]?.sources_available ?? [];

  const toggle = (s: TimelineSource) =>
    setPicked((cur) =>
      cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s],
    );

  return (
    <Modal title={`Timeline — ${address.address}`} onClose={onClose} wide>
      <div className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Everything recorded about this address, newest first: IPAM changes,
          DNS records and their changes, DHCP leases and discovery sightings.
          You see the sources your role may read.
        </p>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {available.map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={picked.includes(s)}
              onClick={() => toggle(s)}
              className={cn(
                "rounded-md border px-2 py-1",
                picked.includes(s)
                  ? "border-primary bg-primary/10"
                  : "text-muted-foreground hover:bg-muted",
              )}
            >
              {SOURCE_LABEL[s]}
            </button>
          ))}
          <label className="ml-2 flex items-center gap-1">
            From
            <input
              type="datetime-local"
              aria-label="From"
              className="rounded-md border bg-background px-1.5 py-1"
              value={since}
              onChange={(e) => setSince(e.target.value)}
            />
          </label>
          <label className="flex items-center gap-1">
            To
            <input
              type="datetime-local"
              aria-label="To"
              className="rounded-md border bg-background px-1.5 py-1"
              value={until}
              onChange={(e) => setUntil(e.target.value)}
            />
          </label>
          <span className="ml-auto flex gap-1">
            {(["csv", "json"] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() =>
                  void ipamApi.exportTimeline(address.id, f, query)
                }
                className="rounded-md border px-2 py-1 text-muted-foreground hover:bg-muted"
              >
                Export {f.toUpperCase()}
              </button>
            ))}
          </span>
        </div>
        {isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : error ? (
          <p role="alert" className="text-sm">
            <ListReadError error={error} what="timeline" />
          </p>
        ) : events.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            Nothing recorded for this address in this range.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[560px] text-sm">
              <thead>
                <tr className="border-b bg-muted/40 text-xs">
                  <th className="px-3 py-1.5 text-left font-medium">Time</th>
                  <th className="px-3 py-1.5 text-left font-medium">Source</th>
                  <th className="px-3 py-1.5 text-left font-medium">Event</th>
                  <th className="px-3 py-1.5 text-left font-medium">By</th>
                </tr>
              </thead>
              <tbody className={zebraBodyCls}>
                {events.map((e) => (
                  <tr key={e.id} className="border-b last:border-0">
                    <td className="whitespace-nowrap px-3 py-1.5 text-xs text-muted-foreground">
                      {new Date(e.timestamp).toLocaleString()}
                    </td>
                    <td className="px-3 py-1.5">
                      <span
                        className={cn(
                          "rounded px-1.5 py-0.5 text-[11px] font-medium",
                          SOURCE_BADGE[e.source],
                        )}
                      >
                        {SOURCE_LABEL[e.source]}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 text-xs">{e.title}</td>
                    <td className="px-3 py-1.5 text-xs text-muted-foreground">
                      {e.actor ?? "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {hasNextPage && (
          <button
            type="button"
            disabled={isFetchingNextPage}
            onClick={() => void fetchNextPage()}
            className="rounded-md border px-3 py-1 text-xs hover:bg-muted"
          >
            {isFetchingNextPage ? "Loading…" : "Load older"}
          </button>
        )}
      </div>
    </Modal>
  );
}
