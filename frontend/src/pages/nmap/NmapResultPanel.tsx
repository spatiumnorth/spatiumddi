import { copyOrAlert } from "@/lib/clipboard";
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Copy, Loader2, MapPin } from "lucide-react";
import {
  ipamApi,
  nmapApi,
  type NmapHostResult,
  type NmapPortResult,
  type NmapScanRead,
  formatApiError,
} from "@/lib/api";
import { useModalDialog } from "@/components/ui/use-draggable-modal";
import { cn } from "@/lib/utils";
import { automaticSpaceLabel, pinnedScanSpaceName } from "./scanSpace";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";
import { FormError } from "@/components/ui/form-error";

/**
 * Parsed-summary panel for a finished nmap scan.
 *
 * Renders one of two shapes depending on whether the scan was a
 * single-host run or a multi-host CIDR / sweep run:
 *
 *   - Single-host: host_state header + port table + OS guess (the
 *     legacy SummaryPanel that lived inline in NmapScanLiveViewer).
 *   - Multi-host (``summary.hosts != null``): a counter strip (from nmap's
 *     own ``host_counts``) + a collapsible alive-hosts list. Each host renders the same
 *     port/OS detail when expanded.
 */
export function NmapResultPanel({ scan }: { scan: NmapScanRead }) {
  const summary = scan.summary;
  if (!summary) return null;

  if (Array.isArray(summary.hosts)) {
    return <MultiHostResult scan={scan} hosts={summary.hosts} />;
  }
  return <SingleHostResult scan={scan} />;
}

function SingleHostResult({ scan }: { scan: NmapScanRead }) {
  const summary = scan.summary;
  if (!summary) return null;
  const openPorts = summary.ports.filter((p) => p.state === "open");
  return (
    <div className="space-y-2 rounded-md border bg-muted/20 p-3">
      <ResultHeader scan={scan} />
      <PortsTable ports={openPorts} />
    </div>
  );
}

function MultiHostResult({
  scan,
  hosts,
}: {
  scan: NmapScanRead;
  hosts: NmapHostResult[];
}) {
  // Stamping writes IPAM rows: the route asks write on 'ip_address'
  // (nmap/router.py), not the scan permission.
  const stampGate = permissionGate(
    usePermissions().can("write", "ip_address"),
    "Requires write permission on IP addresses",
  );
  const alive = hosts.filter((h) => h.host_state === "up");
  const aliveAddrs = alive
    .map((h) => h.address)
    .filter((a): a is string => !!a);
  const copyAlive = () => {
    if (aliveAddrs.length > 0) {
      void copyOrAlert(aliveAddrs.join("\n"));
    }
  };
  const [confirmStamp, setConfirmStamp] = useState(false);
  // nmap lists no silent address, so only its own counts say how many were
  // probed and how many are down.
  const counts = scan.summary?.host_counts ?? null;
  const up = counts?.up ?? alive.length;
  const notes = countNotes(scan, counts, hosts.length);
  const emptyText = noAliveText(scan, counts);
  // A scan that did not complete and saved nothing does not know that no host
  // is alive, so it shows no figure.
  const showAlive = !!counts || alive.length > 0 || scan.status === "completed";
  return (
    <div className="space-y-2 rounded-md border bg-muted/20 p-3">
      <div className="flex flex-wrap items-center gap-3 text-xs">
        {counts && (
          <span>
            {scan.status === "completed" ? "Hosts probed" : "Addresses covered"}
            : <strong>{counts.total}</strong>
          </span>
        )}
        {showAlive && (
          <span>
            Alive:{" "}
            <strong className="text-emerald-700 dark:text-emerald-400">
              {up}
            </strong>
          </span>
        )}
        {counts && (
          <span>
            Down: <strong>{counts.down}</strong>
          </span>
        )}
        {scan.duration_seconds !== null && (
          <span>Duration: {scan.duration_seconds.toFixed(1)}s</span>
        )}
        <div className="ml-auto flex flex-wrap gap-1">
          {alive.length > 0 && (
            <button
              type="button"
              onClick={copyAlive}
              className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] hover:bg-accent"
              title="Copy alive IPs (newline-separated) to clipboard"
            >
              <Copy className="h-3 w-3" />
              Copy alive IPs
            </button>
          )}
          {alive.length > 0 && (
            <button
              type="button"
              onClick={() => setConfirmStamp(true)}
              className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/5 px-2 py-0.5 text-[11px] text-emerald-700 hover:bg-emerald-500/10 disabled:cursor-not-allowed disabled:opacity-50 dark:text-emerald-400"
              title="Create / refresh IPAM rows for the alive hosts"
              {...stampGate}
            >
              <MapPin className="h-3 w-3" />
              Stamp alive hosts → IPAM
            </button>
          )}
        </div>
      </div>

      {notes.map((note) => (
        <p key={note} className="text-xs text-amber-700 dark:text-amber-400">
          {note}
        </p>
      ))}

      {alive.length === 0 ? (
        emptyText && (
          <p className="text-xs text-muted-foreground">{emptyText}</p>
        )
      ) : (
        <div className="overflow-hidden rounded-md border bg-background">
          <ul>
            {alive.map((h) => (
              <HostRow key={h.address ?? Math.random()} host={h} />
            ))}
          </ul>
        </div>
      )}

      {confirmStamp && (
        <StampDiscoveredModal
          scanId={scan.id}
          scanSpaceName={pinnedScanSpaceName(scan)}
          aliveCount={alive.length}
          onClose={() => setConfirmStamp(false)}
        />
      )}
    </div>
  );
}

type HostCounts = NonNullable<
  NonNullable<NmapScanRead["summary"]>["host_counts"]
>;

/** What the counter strip cannot say by itself. */
function countNotes(
  scan: NmapScanRead,
  counts: HostCounts | null,
  listed: number,
): string[] {
  const args = scan.command_line?.split(" ") ?? [];
  const notes: string[] = [];
  if (!counts) {
    notes.push(
      scan.status === "completed"
        ? "This scan was stored without nmap's host counts: only the hosts that answered are known, not how many were probed or were down."
        : "This scan did not complete and left no host counts: how many addresses were probed is not known.",
    );
  } else if (scan.status !== "completed") {
    notes.push(
      "This scan did not complete. The counts cover only what nmap finished, which may not be the whole target.",
    );
  }
  if (counts && counts.total > 0 && counts.up + counts.down === 0) {
    notes.push(
      "nmap listed these addresses without probing them, so none is known to be up or down.",
    );
  }
  // --open drops every host with no open port from nmap's list, not its count.
  if (counts && args.includes("--open") && counts.up > listed) {
    notes.push(
      `Hosts that are up but not listed: ${counts.up - listed}. --open leaves out a host with no open port.`,
    );
  }
  if (args.includes("-Pn")) {
    notes.push(
      "-Pn skips the check for whether a host is up: an address can be counted as alive without having answered.",
    );
  }
  return notes;
}

/** The line shown in place of an empty host list, or null when the notes
 *  already say why it is empty. */
function noAliveText(
  scan: NmapScanRead,
  counts: HostCounts | null,
): string | null {
  if (scan.status !== "completed") {
    return counts ? "No alive hosts among the addresses covered." : null;
  }
  if (!counts) return "No alive hosts in the swept range.";
  if (counts.total === 0) {
    return "nmap scanned no addresses. The scan output says why.";
  }
  if (counts.up > 0 || counts.down === 0) return null;
  return "No alive hosts in the swept range.";
}

function StampDiscoveredModal({
  scanId,
  scanSpaceName,
  aliveCount,
  onClose,
}: {
  scanId: string;
  /** Name of the space of the IPAM row the scan was launched from, or null
   *  when the scan is not pinned to a row. */
  scanSpaceName: string | null;
  aliveCount: number;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  // Overlapping IP spaces are independent (#2577): the operator picks
  // which space the sweep belongs to. "" = let the server decide: the
  // scan's own space when it was launched from an IPAM row, otherwise
  // skip any host whose address exists in more than one space.
  const [spaceId, setSpaceId] = useState("");
  const { data: spaces } = useQuery({
    queryKey: ["spaces"],
    queryFn: ipamApi.listSpaces,
  });
  const stamp = useMutation({
    mutationFn: () => nmapApi.stampDiscovered(scanId, spaceId || undefined),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["addresses"] });
      qc.invalidateQueries({ queryKey: ["subnets"] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
    },
  });
  const result = stamp.data;
  const errMsg =
    stamp.isError && formatApiError(stamp.error, "Failed to stamp hosts");
  const { dialogProps, titleProps } = useModalDialog(onClose);
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 p-4">
      <div
        {...dialogProps}
        className="w-full max-w-md rounded-lg border bg-card p-5 shadow-xl focus:outline-none"
      >
        <h3 {...titleProps} className="text-base font-semibold">
          Stamp alive hosts into IPAM
        </h3>
        {!result && !stamp.isPending && (
          <p className="mt-2 text-sm text-muted-foreground">
            For each of the {aliveCount} alive host{aliveCount === 1 ? "" : "s"}
            : create a new IPAM row with status{" "}
            <code className="rounded bg-muted px-1">discovered</code> if none
            exists, or stamp{" "}
            <code className="rounded bg-muted px-1">last_seen</code> on the
            existing row. Operator- or integration-owned rows keep their current
            status (just the timestamp moves). Hosts that don't fall in a known
            subnet are skipped.
          </p>
        )}
        {!result && !stamp.isPending && (spaces?.length ?? 0) > 1 && (
          <label className="mt-3 block text-sm">
            <span className="text-muted-foreground">IP space</span>
            <select
              value={spaceId}
              onChange={(e) => setSpaceId(e.target.value)}
              className="mt-1 w-full rounded-md border bg-background px-2 py-1.5 text-sm"
            >
              <option value="">{automaticSpaceLabel(scanSpaceName)}</option>
              {spaces?.map((sp) => (
                <option key={sp.id} value={sp.id}>
                  {sp.name}
                </option>
              ))}
            </select>
          </label>
        )}
        {stamp.isPending && (
          <p className="mt-2 inline-flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="h-3.5 w-3.5 animate-spin" /> Stamping…
          </p>
        )}
        {errMsg && (
          <FormError className="mt-2 rounded-md border border-destructive/40 bg-destructive/5 p-2 text-xs text-destructive">
            {String(errMsg)}
          </FormError>
        )}
        {result && (
          <div className="mt-2 space-y-1 rounded-md border bg-muted/30 p-3 text-sm">
            <div data-testid="stamp-space-used">
              {result.space_used
                ? `Stamped into IP space ${result.space_used.name}`
                : "No single IP space — hosts in more than one space were skipped"}
            </div>
            <div>
              Created:{" "}
              <strong className="text-emerald-700 dark:text-emerald-400">
                {result.created}
              </strong>
            </div>
            <div>
              Bumped to discovered: <strong>{result.bumped}</strong>
            </div>
            <div>
              Refreshed (status preserved): <strong>{result.refreshed}</strong>
            </div>
            {result.skipped_no_subnet > 0 && (
              <div className="text-muted-foreground">
                Skipped (not in any subnet):{" "}
                <strong>{result.skipped_no_subnet}</strong>
              </div>
            )}
            {result.skipped_no_reply > 0 && (
              <div className="text-muted-foreground">
                Skipped (listed by -Pn, but never answered):{" "}
                <strong>{result.skipped_no_reply}</strong>
              </div>
            )}
            {result.skipped_ambiguous?.length > 0 && (
              <details className="text-[11px] text-amber-700 dark:text-amber-400">
                <summary className="cursor-pointer">
                  Skipped — address exists in more than one IP space (
                  {result.skipped_ambiguous.length}); pick a space and stamp
                  again
                </summary>
                <ul className="mt-1 list-disc pl-4 font-mono">
                  {result.skipped_ambiguous.slice(0, 50).map((a) => (
                    <li key={a}>{a}</li>
                  ))}
                </ul>
              </details>
            )}
            {result.skipped_addresses.length > 0 && (
              <details className="text-[11px] text-muted-foreground">
                <summary className="cursor-pointer">
                  Skipped non-IP entries ({result.skipped_addresses.length})
                </summary>
                <ul className="mt-1 list-disc pl-4 font-mono">
                  {result.skipped_addresses.slice(0, 50).map((a) => (
                    <li key={a}>{a}</li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        )}
        <div className="mt-4 flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
          >
            {result ? "Close" : "Cancel"}
          </button>
          {!result && (
            <button
              type="button"
              onClick={() => stamp.mutate()}
              disabled={stamp.isPending}
              className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-sm text-emerald-700 hover:bg-emerald-500/20 disabled:opacity-50 dark:text-emerald-400"
            >
              {stamp.isPending ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <MapPin className="h-3.5 w-3.5" />
              )}
              Stamp {aliveCount}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

function HostRow({ host }: { host: NmapHostResult }) {
  const [open, setOpen] = useState(false);
  const openPorts = host.ports.filter((p) => p.state === "open");
  const hasDetail = openPorts.length > 0 || !!host.os?.name;
  return (
    <li className="border-b last:border-0">
      <button
        type="button"
        onClick={() => hasDetail && setOpen((v) => !v)}
        disabled={!hasDetail}
        className={cn(
          "flex w-full items-center gap-2 px-2 py-1.5 text-left text-xs",
          hasDetail && "cursor-pointer hover:bg-muted/30",
          // Off means there is nothing to unfold, not a refusal (#6809).
          !hasDetail && "cursor-default disabled:opacity-100",
        )}
      >
        {hasDetail ? (
          open ? (
            <ChevronDown className="h-3 w-3 text-muted-foreground" />
          ) : (
            <ChevronRight className="h-3 w-3 text-muted-foreground" />
          )
        ) : (
          <span className="h-3 w-3" />
        )}
        <span className="font-mono">{host.address ?? "—"}</span>
        {host.hostname && (
          <span className="text-muted-foreground">{host.hostname}</span>
        )}
        <span className="ml-auto text-[11px] text-muted-foreground">
          {openPorts.length > 0 && `${openPorts.length} open`}
          {host.os?.name && ` · ${host.os.name}`}
        </span>
      </button>
      {open && hasDetail && (
        <div className="border-t bg-muted/20 px-2 py-2">
          {host.os?.name && (
            <p className="mb-1 text-[11px]">
              OS: <strong>{host.os.name}</strong>
              {host.os.accuracy ? ` (${host.os.accuracy}%)` : ""}
            </p>
          )}
          <PortsTable ports={openPorts} compact />
        </div>
      )}
    </li>
  );
}

function ResultHeader({ scan }: { scan: NmapScanRead }) {
  const summary = scan.summary;
  if (!summary) return null;
  return (
    <div className="flex flex-wrap gap-3 text-xs">
      <span>
        Host state: <strong>{summary.host_state}</strong>
      </span>
      {scan.exit_code !== null && (
        <span>
          Exit: <strong>{scan.exit_code}</strong>
        </span>
      )}
      {scan.duration_seconds !== null && (
        <span>Duration: {scan.duration_seconds.toFixed(1)}s</span>
      )}
      {summary.os?.name && (
        <span>
          OS guess: <strong>{summary.os.name}</strong>
          {summary.os.accuracy ? ` (${summary.os.accuracy}%)` : ""}
        </span>
      )}
    </div>
  );
}

function PortsTable({
  ports,
  compact,
}: {
  ports: NmapPortResult[];
  compact?: boolean;
}) {
  if (ports.length === 0) {
    return (
      <p className="text-xs text-muted-foreground">No open ports detected.</p>
    );
  }
  return (
    <div className="overflow-x-auto rounded-md border bg-background">
      <table className={cn("w-full text-xs", !compact && "min-w-[480px]")}>
        <thead>
          <tr className="border-b bg-muted/30">
            <th className="px-2 py-1.5 text-left">Port</th>
            <th className="px-2 py-1.5 text-left">Proto</th>
            <th className="px-2 py-1.5 text-left">State</th>
            <th className="px-2 py-1.5 text-left">Service</th>
            <th className="px-2 py-1.5 text-left">Version</th>
          </tr>
        </thead>
        <tbody>
          {ports.map((p) => (
            <tr key={`${p.proto}-${p.port}`} className="border-b last:border-0">
              <td className="px-2 py-1 font-mono">{p.port}</td>
              <td className="px-2 py-1">{p.proto}</td>
              <td className="px-2 py-1">{p.state}</td>
              <td className="px-2 py-1">
                {p.service ?? <span className="text-muted-foreground">—</span>}
              </td>
              <td className="px-2 py-1 text-muted-foreground">
                {[p.product, p.version, p.extrainfo]
                  .filter(Boolean)
                  .join(" ") || "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
