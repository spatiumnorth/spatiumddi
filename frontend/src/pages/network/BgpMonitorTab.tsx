import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Plus, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";

import {
  asnsApi,
  type BGPHijackDetection,
  type BGPHijackRpkiStatus,
  type BGPTrackedPrefix,
  type BGPTrackedPrefixSource,
} from "@/lib/api";
import { Modal } from "@/components/ui/modal";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { FormError } from "@/components/ui/form-error";
import { HeaderButton } from "@/components/ui/header-button";
import { countNoun } from "@/lib/count-noun";
import { cn } from "@/lib/utils";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";

import { errMsg, humanTime, inputCls } from "./_shared";

const SOURCE_COLOR: Record<BGPTrackedPrefixSource, string> = {
  roa: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
  announced: "bg-sky-500/15 text-sky-700 dark:text-sky-400",
  both: "bg-violet-500/15 text-violet-700 dark:text-violet-400",
  manual: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
};

const RPKI_COLOR: Record<BGPHijackRpkiStatus, string> = {
  invalid: "bg-rose-500/15 text-rose-700 dark:text-rose-400",
  unknown: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
  valid: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
};

function Pill({ text, cls }: { text: string; cls: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-full px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide",
        cls,
      )}
    >
      {text}
    </span>
  );
}

export function BgpMonitorTab({
  asnId,
  asnKind,
}: {
  asnId: string;
  asnKind: string;
}) {
  const qc = useQueryClient();
  // #3104 — every route here sits under the router's 'manage_asns' gate
  // (POST write, DELETE delete); a read-only user is offered none of them.
  const perms = usePermissions();
  const writeGate = permissionGate(
    perms.can("write", "manage_asns"),
    "Requires write permission on ASNs",
  );
  const deleteGate = permissionGate(
    perms.can("delete", "manage_asns"),
    "Requires delete permission on ASNs",
  );
  const [addOpen, setAddOpen] = useState(false);
  const [newPrefix, setNewPrefix] = useState("");
  const [err, setErr] = useState<string | null>(null);
  // #4212 — Stop tracking deletes the watch, and no further alerts fire.
  const [stopTarget, setStopTarget] = useState<BGPTrackedPrefix | null>(null);
  const [ackTarget, setAckTarget] = useState<BGPHijackDetection | null>(null);
  const [allowTarget, setAllowTarget] = useState<BGPHijackDetection | null>(
    null,
  );

  const prefixesQ = useQuery({
    queryKey: ["bgp-tracked-prefixes", asnId],
    queryFn: () => asnsApi.listTrackedPrefixes({ asn_id: asnId }),
    enabled: !!asnId,
  });

  const hijacksQ = useQuery({
    queryKey: ["bgp-hijacks", asnId],
    queryFn: () => asnsApi.listHijacks({ asn_id: asnId, active_only: false }),
    enabled: !!asnId,
  });

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ["bgp-tracked-prefixes", asnId] });
    void qc.invalidateQueries({ queryKey: ["bgp-hijacks", asnId] });
  };

  const refreshM = useMutation({
    mutationFn: () => asnsApi.refreshBgp(asnId),
    onMutate: () => setErr(null),
    onError: (e) => setErr(errMsg(e, "BGP check failed")),
    // #6993 — a check that fails keeps what it had found until then.
    onSettled: invalidate,
  });

  const addM = useMutation({
    mutationFn: () =>
      asnsApi.createTrackedPrefix(asnId, { prefix: newPrefix.trim() }),
    onSuccess: () => {
      setAddOpen(false);
      setNewPrefix("");
      setErr(null);
      invalidate();
    },
  });

  const delM = useMutation({
    mutationFn: (id: string) => asnsApi.deleteTrackedPrefix(id),
    onSuccess: () => {
      setStopTarget(null);
      invalidate();
    },
  });

  const ackM = useMutation({
    mutationFn: (id: string) => asnsApi.acknowledgeHijack(id),
    onSuccess: () => {
      setAckTarget(null);
      invalidate();
    },
  });

  const allowM = useMutation({
    mutationFn: (id: string) => asnsApi.allowlistHijackOrigin(id),
    onSuccess: () => {
      setAllowTarget(null);
      invalidate();
    },
  });

  const prefixes = prefixesQ.data ?? [];
  const hijacks = hijacksQ.data ?? [];
  // What the last "Check BGP now" asked RIPEstat and got no answer to.
  const checked = refreshM.data;
  const unanswered: string[] = [];
  if (checked && !checked.announced_list_answered) {
    unanswered.push(
      "RIPEstat did not say which prefixes this ASN announces, so some may be missing below.",
    );
  }
  if (checked && checked.prefixes_unanswered > 0) {
    unanswered.push(
      `RIPEstat did not answer for ${checked.prefixes_unanswered} of ${countNoun(checked.prefixes_evaluated, "prefix", "prefixes")}. What is shown there is from the last check that was answered.`,
    );
  }
  // A refused Add is said inside Track a prefix while it is open (#5124);
  // once it is closed (Cancel, or Esc while the Add was in flight) the tab
  // says it, so the reason is never dropped.
  const tabErr =
    err ??
    (!addOpen && addM.isError
      ? errMsg(addM.error, "Could not add prefix")
      : null);

  return (
    <div className="space-y-6">
      {tabErr && (
        <div
          role="alert"
          className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-400"
        >
          {tabErr}
        </div>
      )}

      {asnKind === "private" && (
        <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
          Private ASNs have no public routing presence — BGP hijack monitoring
          only applies to public ASNs.
        </div>
      )}

      {/* Detections */}
      <section>
        <div className="mb-2 flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">Recent hijack detections</h3>
          <HeaderButton
            variant="secondary"
            onClick={() => refreshM.mutate()}
            disabled={refreshM.isPending || asnKind === "private"}
            {...writeGate}
          >
            {refreshM.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            Check BGP now
          </HeaderButton>
        </div>
        {/* #6993 / #6994 — a check without an answer is not a check. */}
        {unanswered.length > 0 && (
          <div
            role="status"
            className="mb-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400"
          >
            {unanswered.join(" ")}
          </div>
        )}
        <div className="rounded-lg border">
          {hijacksQ.isLoading ? (
            <div className="p-8 text-center text-sm text-muted-foreground">
              Loading…
            </div>
          ) : hijacks.length === 0 ? (
            <div className="p-8 text-center text-sm text-muted-foreground">
              No hijack detections. While BGP monitoring is on, the poll opens a
              row here when an unexpected origin announces a tracked prefix. It
              is switched on by the bgp_monitoring_enabled platform setting,
              through the settings API; the console has no control for it.
            </div>
          ) : (
            <table className="w-full text-xs">
              <thead className="sticky top-0 z-10 bg-card shadow-[inset_0_-1px_0] shadow-border">
                <tr>
                  <th className="px-3 py-2 text-left font-medium">
                    Observed prefix
                  </th>
                  <th className="px-3 py-2 text-left font-medium">Origin</th>
                  <th className="px-3 py-2 text-left font-medium">Kind</th>
                  <th className="px-3 py-2 text-left font-medium">RPKI</th>
                  <th className="px-3 py-2 text-left font-medium">Severity</th>
                  <th className="px-3 py-2 text-left font-medium">Last seen</th>
                  <th className="px-3 py-2 text-left font-medium">State</th>
                  <th className="px-3 py-2 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {hijacks.map((h) => (
                  <tr
                    key={h.id}
                    className="border-b last:border-0 hover:bg-muted/20"
                  >
                    <td className="whitespace-nowrap px-3 py-2 font-mono">
                      {h.observed_prefix}
                      {h.observed_prefix !== h.tracked_prefix && (
                        <span className="ml-1 text-muted-foreground">
                          (of {h.tracked_prefix})
                        </span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono">
                      AS{h.observed_origin_asn}
                      <span className="ml-1 text-muted-foreground">
                        ≠ AS{h.expected_origin_asn}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      {h.detection_kind === "more_specific"
                        ? "more-specific"
                        : "exact"}
                    </td>
                    <td className="px-3 py-2">
                      <Pill
                        text={h.rpki_status}
                        cls={RPKI_COLOR[h.rpki_status]}
                      />
                    </td>
                    <td className="px-3 py-2 uppercase">{h.severity}</td>
                    <td className="whitespace-nowrap px-3 py-2 text-muted-foreground">
                      {humanTime(h.last_seen_at)}
                    </td>
                    <td className="px-3 py-2">
                      {h.resolved_at ? (
                        <span className="text-muted-foreground">resolved</span>
                      ) : h.acknowledged ? (
                        <span className="text-muted-foreground">acked</span>
                      ) : (
                        <span className="text-rose-600 dark:text-rose-400">
                          active
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {!h.resolved_at && !h.acknowledged && (
                        <div className="flex justify-end gap-1">
                          <button
                            className="rounded p-1 hover:bg-muted"
                            title="Acknowledge"
                            aria-label="Acknowledge"
                            onClick={() => setAckTarget(h)}
                            {...writeGate}
                          >
                            <ShieldCheck className="h-3.5 w-3.5" />
                          </button>
                          <button
                            className="rounded px-1.5 py-1 text-[10px] hover:bg-muted"
                            title="Mark this origin as expected (allowlist)"
                            onClick={() => setAllowTarget(h)}
                            {...writeGate}
                          >
                            Allowlist
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {hijacks.some((h) => !h.resolved_at) && (
          <p className="mt-2 text-xs text-muted-foreground">
            A detection stays open until RIPEstat shows that the announcement is
            gone. The prefix is no longer yours? Stop tracking it.
          </p>
        )}
      </section>

      {/* Tracked prefixes */}
      <section>
        <div className="mb-2 flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">Tracked prefixes</h3>
          <HeaderButton
            variant="primary"
            onClick={() => {
              setErr(null);
              addM.reset();
              setAddOpen(true);
            }}
            {...writeGate}
          >
            <Plus className="h-3.5 w-3.5" /> Track prefix
          </HeaderButton>
        </div>
        <div className="rounded-lg border">
          {prefixesQ.isLoading ? (
            <div className="p-8 text-center text-sm text-muted-foreground">
              Loading…
            </div>
          ) : prefixes.length === 0 ? (
            <div className="p-8 text-center text-sm text-muted-foreground">
              No tracked prefixes. The poll auto-populates these from RPKI ROAs
              and RIPEstat announced-prefixes
              {!writeGate.disabled && "; you can also add one manually"}.
            </div>
          ) : (
            <table className="w-full text-xs">
              <thead className="sticky top-0 z-10 bg-card shadow-[inset_0_-1px_0] shadow-border">
                <tr>
                  <th className="px-3 py-2 text-left font-medium">Prefix</th>
                  <th className="px-3 py-2 text-left font-medium">Source</th>
                  <th className="px-3 py-2 text-left font-medium">
                    Allowed origins
                  </th>
                  <th className="px-3 py-2 text-left font-medium">
                    Last checked
                  </th>
                  <th className="px-3 py-2 text-right font-medium"></th>
                </tr>
              </thead>
              <tbody>
                {prefixes.map((p) => (
                  <tr
                    key={p.id}
                    className="border-b last:border-0 hover:bg-muted/20"
                  >
                    <td className="whitespace-nowrap px-3 py-2 font-mono">
                      {p.prefix}
                    </td>
                    <td className="px-3 py-2">
                      <Pill text={p.source} cls={SOURCE_COLOR[p.source]} />
                    </td>
                    <td className="px-3 py-2 font-mono text-muted-foreground">
                      {p.allowed_origins.length
                        ? p.allowed_origins.map((a) => `AS${a}`).join(", ")
                        : "—"}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-muted-foreground">
                      {humanTime(p.last_checked_at)}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        className="rounded p-1 hover:bg-muted"
                        title="Stop tracking"
                        aria-label="Stop tracking"
                        onClick={() => setStopTarget(p)}
                        {...deleteGate}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {addOpen && (
        <Modal title="Track a prefix" onClose={() => setAddOpen(false)}>
          <div className="space-y-3 p-4">
            <label className="block text-xs font-medium">
              Prefix (CIDR)
              <input
                className={cn(inputCls, "mt-1")}
                placeholder="192.0.2.0/24"
                value={newPrefix}
                onChange={(e) => setNewPrefix(e.target.value)}
              />
            </label>
            <p className="text-xs text-muted-foreground">
              Manually tracked prefixes are never auto-removed by the reconcile
              sweep. The expected origin is this ASN's number.
            </p>
            {addM.isError && (
              <FormError>
                {errMsg(addM.error, "Could not add prefix")}
              </FormError>
            )}
            <div className="flex justify-end gap-2">
              <HeaderButton
                variant="secondary"
                onClick={() => setAddOpen(false)}
              >
                Cancel
              </HeaderButton>
              <HeaderButton
                variant="primary"
                onClick={() => addM.mutate()}
                disabled={addM.isPending || !newPrefix.trim()}
                {...writeGate}
              >
                {addM.isPending ? "Adding…" : "Add"}
              </HeaderButton>
            </div>
          </div>
        </Modal>
      )}

      <ConfirmModal
        open={stopTarget !== null}
        title="Stop tracking prefix?"
        message={
          stopTarget
            ? `Stop tracking ${stopTarget.prefix}? The watch is deleted, its open detections are closed, and no further hijack alerts fire for it.${
                stopTarget.source === "manual"
                  ? ""
                  : " While a ROA or RIPEstat still names it for this ASN, the next check tracks it again."
              }`
            : null
        }
        confirmLabel="Stop tracking"
        tone="destructive"
        autoFocusCancel
        loading={delM.isPending}
        error={delM.error ? errMsg(delM.error, "Delete failed") : null}
        onClose={() => {
          setStopTarget(null);
          delM.reset();
        }}
        onConfirm={() => stopTarget && delM.mutate(stopTarget.id)}
      />
      {ackTarget && (
        <ConfirmModal
          open
          title="Acknowledge detection"
          message={`Suppress the alert for AS${ackTarget.observed_origin_asn} announcing ${ackTarget.observed_prefix}? This mutes the alert without waiting for the announcement to delist.`}
          confirmLabel="Acknowledge"
          error={ackM.error ? errMsg(ackM.error, "Acknowledge failed") : null}
          onClose={() => {
            setAckTarget(null);
            ackM.reset();
          }}
          onConfirm={() => ackM.mutate(ackTarget.id)}
        />
      )}

      {allowTarget && (
        <ConfirmModal
          open
          title="Allowlist expected origin"
          message={`Mark AS${allowTarget.observed_origin_asn} as an EXPECTED additional origin for ${allowTarget.tracked_prefix}? Future announcements from this origin will no longer fire, and this detection is acknowledged.`}
          confirmLabel="Allowlist origin"
          error={allowM.error ? errMsg(allowM.error, "Allowlist failed") : null}
          onClose={() => {
            setAllowTarget(null);
            allowM.reset();
          }}
          onConfirm={() => allowM.mutate(allowTarget.id)}
        />
      )}
    </div>
  );
}
