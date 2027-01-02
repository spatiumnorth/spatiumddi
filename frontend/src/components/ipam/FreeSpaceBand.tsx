import { pluralize } from "@/lib/count-noun";
import { ListReadError } from "@/components/ui/list-read-error";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import {
  ipamApi,
  type FreeCidrRange,
  type IPBlock,
  type Subnet,
} from "@/lib/api";
import { bigFraction, cidrSpan } from "@/lib/cidr";
import { cn } from "@/lib/utils";
import { heldWithin, useSpaceHolds } from "./useSpaceHolds";

interface Segment {
  start: number; // fraction 0..1 relative to block
  width: number; // fraction width
  kind: "block" | "subnet" | "free" | "held";
  label: string;
  size: bigint;
  network?: string;
  utilization?: number; // 0..100 — only set for blocks/subnets
}

/**
 * Horizontal band visualizing used vs free CIDR space inside an IP block.
 *
 * - Violet segments: direct child blocks
 * - Blue segments: direct child subnets
 * - Zinc hashed segments: free (unallocated) ranges
 * - Amber hashed segments: ranges under an active subnet hold (#4492)
 *
 * Clicking a free segment invokes `onSelectFree(range)` which typically opens
 * CreateSubnetModal prefilled with that CIDR.
 */
export function FreeSpaceBand({
  block,
  directSubnets,
  childBlocks,
  onSelectFree,
  createDisabledReason,
}: {
  block: IPBlock;
  directSubnets: Subnet[];
  childBlocks: IPBlock[];
  onSelectFree: (range: FreeCidrRange) => void;
  /** Set when the caller may not create a subnet (#3391): a free segment is
   *  then disabled and this is its tooltip. */
  createDisabledReason?: string;
}) {
  const {
    data: freeRanges = [],
    isLoading,
    error,
  } = useQuery({
    queryKey: [
      "block-free-space",
      block.id,
      directSubnets.length,
      childBlocks.length,
    ],
    queryFn: () => ipamApi.blockFreeSpace(block.id),
  });
  // Held space is in neither list, so it drew as a gap (#5927). A refused
  // read of the holds leaves it blank.
  const { data: holds } = useSpaceHolds(block.space_id);

  const segments = useMemo<Segment[]>(() => {
    // Exact BigInt spans, so an IPv6 block draws like an IPv4 one (#3707).
    const parent = cidrSpan(block.network);
    if (!parent) return [];

    const mapRange = (
      net: string,
      kind: Segment["kind"],
      label: string,
      utilization?: number,
    ): Segment | null => {
      const p = cidrSpan(net);
      if (!p) return null;
      return {
        start: bigFraction(p.base - parent.base, parent.size),
        width: bigFraction(p.size, parent.size),
        kind,
        label,
        size: p.size,
        network: net,
        utilization,
      };
    };

    const out: Segment[] = [];
    for (const b of childBlocks) {
      const s = mapRange(
        b.network,
        "block",
        `${b.network}${b.name ? ` (${b.name})` : ""} — ${Math.round(b.utilization_percent)}% used`,
        b.utilization_percent,
      );
      if (s) out.push(s);
    }
    for (const sn of directSubnets) {
      const s = mapRange(
        sn.network,
        "subnet",
        `${sn.network}${sn.name ? ` (${sn.name})` : ""} — ${Math.round(sn.utilization_percent)}% used`,
        sn.utilization_percent,
      );
      if (s) out.push(s);
    }
    for (const fr of freeRanges) {
      const s = mapRange(
        fr.network,
        "free",
        `Free ${fr.network} (${(cidrSpan(fr.network)?.size ?? BigInt(fr.size)).toLocaleString()} ${pluralize(Number(cidrSpan(fr.network)?.size ?? fr.size), "addr")})`,
      );
      if (s) out.push(s);
    }
    // A capped answer names the rest on its last range (#3848): draw the
    // block's remainder as one free span instead of leaving it blank.
    const last = freeRanges[freeRanges.length - 1];
    const lastSpan = last ? cidrSpan(last.network) : null;
    if (last?.more_after && lastSpan) {
      const start = lastSpan.base + lastSpan.size - parent.base;
      const size = parent.size - start;
      if (size > 0n) {
        out.push({
          start: bigFraction(start, parent.size),
          width: bigFraction(size, parent.size),
          kind: "free",
          label: `Free — rest of the block after ${last.network} (${last.more_after.toLocaleString()} more free ${pluralize(last.more_after, "range")} not listed)`,
          size,
        });
      }
    }
    for (const h of heldWithin(
      holds ?? [],
      block.network,
      childBlocks.map((b) => b.network),
    )) {
      const s = mapRange(
        h.network,
        "held",
        `Held ${h.network}${h.reason ? ` (${h.reason})` : ""}`,
      );
      if (s) out.push(s);
    }
    // Later is drawn on top: a hold over the capped answer's free remainder,
    // a child block over the hold it sits in.
    const layer = { free: 0, held: 1, block: 2, subnet: 2 };
    out.sort((a, b) => layer[a.kind] - layer[b.kind] || a.start - b.start);
    return out;
  }, [block.network, childBlocks, directSubnets, freeRanges, holds]);
  const omitted = freeRanges[freeRanges.length - 1]?.more_after ?? 0;

  const [hovered, setHovered] = useState<Segment | null>(null);

  if (isLoading) {
    return <div className="h-5 w-full animate-pulse rounded-sm bg-muted/40" />;
  }

  // A refused or failed read says so, not an empty map (#3337): the
  // block's own grant may not reach the subnets the free-space walk needs.
  if (error != null) {
    return (
      <p className="text-[11px]">
        <ListReadError error={error} what="this block's allocation map" />
      </p>
    );
  }

  if (segments.length === 0) {
    return (
      <div className="flex h-5 w-full items-center justify-center rounded-sm border border-dashed border-border/60 text-[10px] text-muted-foreground">
        No free space
      </div>
    );
  }

  return (
    <div className="space-y-1">
      <div className="relative h-5 w-full overflow-hidden rounded-sm border border-border bg-muted/30 dark:bg-muted/50">
        {segments.map((seg, i) => (
          <button
            key={`${seg.kind}-${seg.network ?? i}`}
            type="button"
            onMouseEnter={() => setHovered(seg)}
            onMouseLeave={() => setHovered(null)}
            onClick={() => {
              if (seg.kind === "free") {
                const fr = freeRanges.find((r) => r.network === seg.network);
                if (fr) onSelectFree(fr);
              }
            }}
            title={
              seg.kind === "free" && createDisabledReason
                ? createDisabledReason
                : seg.label
            }
            style={{
              left: `${seg.start * 100}%`,
              width: `${Math.max(seg.width * 100, 0.25)}%`,
            }}
            className={cn(
              "absolute top-0 h-full overflow-hidden border-r border-background/60 last:border-r-0",
              // A used slice is a disabled button whose colour says what it
              // is, so it is not dimmed (#6809).
              "disabled:cursor-default disabled:opacity-100",
              // Mid-saturation background = the slice exists; the inner fill
              // (below) shows how much of it is allocated.
              seg.kind === "block" && "bg-violet-600/40 hover:bg-violet-600/55",
              seg.kind === "subnet" && "bg-blue-600/40 hover:bg-blue-600/55",
              seg.kind === "held" &&
                "bg-amber-100 bg-[repeating-linear-gradient(45deg,theme(colors.amber.500/.8)_0_4px,transparent_4px_8px)] dark:bg-amber-950",
              seg.kind === "free" &&
                "cursor-pointer bg-[repeating-linear-gradient(45deg,theme(colors.zinc.400/.5)_0_4px,transparent_4px_8px)] dark:bg-[repeating-linear-gradient(45deg,theme(colors.zinc.500/.6)_0_4px,transparent_4px_8px)] hover:bg-[repeating-linear-gradient(45deg,theme(colors.emerald.500/.6)_0_4px,transparent_4px_8px)] dark:hover:bg-[repeating-linear-gradient(45deg,theme(colors.emerald.400/.5)_0_4px,transparent_4px_8px)]",
            )}
            aria-label={seg.label}
            disabled={
              seg.kind !== "free" || !seg.network || !!createDisabledReason
            }
          >
            {(seg.kind === "block" || seg.kind === "subnet") && (
              <span
                className={cn(
                  "absolute left-0 top-0 h-full",
                  seg.kind === "block" ? "bg-violet-700" : "bg-blue-700",
                )}
                style={{
                  width: `${Math.min(100, Math.max(0, seg.utilization ?? 0))}%`,
                }}
              />
            )}
          </button>
        ))}
      </div>
      <div className="flex items-center gap-3 text-[10px] text-muted-foreground">
        <Legend color="bg-violet-700" label="Child blocks" />
        <Legend color="bg-blue-700" label="Subnets" />
        <Legend
          color="bg-[repeating-linear-gradient(45deg,theme(colors.zinc.400/.6)_0_4px,transparent_4px_8px)] dark:bg-[repeating-linear-gradient(45deg,theme(colors.zinc.500/.7)_0_4px,transparent_4px_8px)]"
          label="Free"
        />
        {segments.some((s) => s.kind === "held") && (
          <Legend color="bg-amber-500" label="Held" />
        )}
        <span className="text-muted-foreground/70">
          (saturated portion = % allocated)
        </span>
        {omitted > 0 && (
          <span className="text-amber-600 dark:text-amber-400">
            Showing {freeRanges.length.toLocaleString()} of{" "}
            {(freeRanges.length + omitted).toLocaleString()} free ranges; the
            rest of the block is drawn as one free span.
          </span>
        )}
        {hovered && (
          <span className="ml-auto font-mono text-foreground">
            {hovered.label}
          </span>
        )}
      </div>
    </div>
  );
}

function Legend({ color, label }: { color: string; label: string }) {
  return (
    <span className="inline-flex items-center gap-1">
      <span
        className={cn(
          "inline-block h-2 w-3 rounded-sm border border-border/60",
          color,
        )}
      />
      {label}
    </span>
  );
}
