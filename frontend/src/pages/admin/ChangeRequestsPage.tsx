/**
 * ChangeRequestsPage — the two-person approval queue (#62).
 *
 * Surfaces the ``change_request`` rows queued by the approval gate. A
 * covered risky operation (delete / bulk / factory-reset) that a policy
 * decided needs a second operator lands here in ``pending``; a *different*
 * eligible approver drives it to a terminal state.
 *
 * Three tabs:
 *  - **Queue** — pending requests with Approve / Reject (note) / Cancel.
 *  - **History** — terminal requests (executed / rejected / … ).
 *  - **Policies** — operator-tunable ``approval_policy`` rules (superadmin).
 *
 * Gating is server-side (every endpoint re-enforces the two-person spine);
 * this only drives affordance *visibility*: Approve/Reject need
 * ``approve,change_request`` (Approve is disabled, with the server's reason,
 * when the row's ``can_approve`` is false — e.g. the approver lacks the
 * operation's own permission, #4189); Cancel needs requester-or-superadmin; the
 * Policies tab needs superadmin. The whole page is reached only when the
 * default-off ``governance.approvals`` module is on (the Sidebar nav entry
 * + backend ``require_module`` both gate it).
 */

import { assertBoxesComplete } from "@/lib/incompleteBoxes";
import { tabButtonProps, tabListProps } from "@/components/ui/tabs";
import { useState } from "react";
import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import type { AxiosResponse } from "axios";
import {
  Ban,
  Check,
  CheckCircle2,
  Clock,
  GitPullRequest,
  Pencil,
  Plus,
  ThumbsDown,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  type ApprovalPolicy,
  type ApprovalPolicyWrite,
  type ChangeRequest,
  type ChangeRequestQueued,
  type ChangeRequestState,
  authApi,
  changeRequestsApi,
  formatApiError,
} from "@/lib/api";
import {
  APPROVAL_QUEUED_MESSAGE,
  CHANGE_REQUEST_QUERY_KEY,
  handleApprovalQueued,
} from "@/lib/approvalQueue";
import { featureModulesApi } from "@/lib/api";
import { plainText } from "@/lib/requestWords";
import { usePermissions } from "@/hooks/usePermissions";
import { breakLongWords } from "@/lib/longWords";
import { cn, zebraBodyCls } from "@/lib/utils";
import { Modal } from "@/components/ui/modal";
import { FreshEdit } from "@/components/FreshEdit";
import { changedFields } from "@/hooks/useFreshRow";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { HeaderButton } from "@/components/ui/header-button";
import { ShieldAlert, AlertTriangle } from "lucide-react";
import { BreakGlassModal } from "./BreakGlassModal";
import { ListEmpty, ListReadError } from "@/components/ui/list-read-error";
import { FormError } from "@/components/ui/form-error";

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";

// Terminal lifecycle states render in History; pending lives in the Queue.
const TERMINAL_STATES: ChangeRequestState[] = [
  "executed",
  "rejected",
  "failed",
  "expired",
  "cancelled",
];

type StateMeta = {
  label: string;
  className: string;
  Icon: typeof Check;
};

// Mirrors the FleetTab status palette: emerald=good, rose=bad, amber=in-flight.
function stateBadge(state: ChangeRequestState): StateMeta {
  switch (state) {
    case "pending":
      return {
        label: "pending",
        className:
          "bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30",
        Icon: Clock,
      };
    case "approved":
      return {
        label: "approved",
        className:
          "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
        Icon: Check,
      };
    case "executed":
      return {
        label: "executed",
        className:
          "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
        Icon: CheckCircle2,
      };
    case "rejected":
      return {
        label: "rejected",
        className:
          "bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/30",
        Icon: ThumbsDown,
      };
    case "failed":
      return {
        label: "failed",
        className:
          "bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/30",
        Icon: XCircle,
      };
    case "expired":
      return {
        label: "expired",
        className: "bg-muted text-muted-foreground border-border",
        Icon: Clock,
      };
    case "cancelled":
      return {
        label: "cancelled",
        className: "bg-muted text-muted-foreground border-border",
        Icon: Ban,
      };
  }
}

// An approved request whose change was not carried out is "executed" to the
// server (#7424); it must not read as done.
const NOT_CARRIED_OUT: StateMeta = {
  label: "not carried out",
  className:
    "bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30",
  Icon: AlertTriangle,
};

function StateChip({
  state,
  notMade,
}: {
  state: ChangeRequestState;
  notMade?: string | null;
}) {
  const { label, className, Icon } = notMade
    ? NOT_CARRIED_OUT
    : stateBadge(state);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium",
        className,
      )}
    >
      <Icon className="h-3 w-3" /> {label}
    </span>
  );
}

function UserChip({ label }: { label: string }) {
  return (
    <span className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium text-foreground">
      {label}
    </span>
  );
}

function fmtTime(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString();
}

// ── Decision modal (approve / reject with an optional note) ─────────────────
//
// ConfirmModal carries only checkbox + password — no free-text field — so
// the note-bearing decision uses the shared draggable Modal directly.

// The server's bound on a decision note (`max_length=2000`); the box stops at
// it so an over-long note is never sent and refused as "decision_note: ..." (#3835).
const DECISION_NOTE_MAX = 2000;

// The 409 an Approve gets when the change's scope grew since it was requested
// (#4381). The row cannot be approved again, so the page remembers it and
// stops offering Approve; Reject (the approver's decision) stays.
const SCOPE_CHANGED_PREFIX = "The change's scope changed";
const SCOPE_CHANGED_NOTE =
  "The change's scope changed since it was requested, so it can no longer be approved. Reject it; the requester can cancel it and submit it again.";

function DecisionModal({
  cr,
  mode,
  onClose,
  onScopeChanged,
}: {
  cr: ChangeRequest;
  mode: "approve" | "reject";
  onClose: () => void;
  onScopeChanged?: (id: string) => void;
}) {
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const [confirmed, setConfirmed] = useState(mode === "reject");
  const [error, setError] = useState<string | null>(null);
  // The approval went through but the request cannot be decided again: it
  // failed (#5140) or its change was not made (#7424).
  const [settled, setSettled] = useState(false);

  const mutation = useMutation({
    mutationFn: () =>
      mode === "approve"
        ? changeRequestsApi.approve(cr.id, note || undefined)
        : changeRequestsApi.reject(cr.id, note || undefined),
    onSuccess: (done) => {
      qc.invalidateQueries({ queryKey: ["change-requests"] });
      // An approval that could not run answers 200 with the request in state
      // "failed" (#2911). Say so, with the reason, instead of closing as if it
      // had executed (#5140; the Requests page does the same, #3246).
      if (mode === "approve" && done.state === "failed") {
        const reason = done.error?.trim()
          ? plainText(done.error.trim())
          : "no reason was recorded";
        setError(
          `Approved, but it could not be executed: ${reason}${
            /[.!?]$/.test(reason) ? "" : "."
          } The request is now marked failed.`,
        );
        setSettled(true);
        return;
      }
      if (mode === "approve" && done.not_made) {
        setError(
          `Approved, but the change was not made: ${plainText(done.not_made)}.`,
        );
        setSettled(true);
        return;
      }
      onClose();
    },
    onError: (err) => {
      const message = formatApiError(err, `Failed to ${mode} the request.`);
      if (mode === "approve" && message.startsWith(SCOPE_CHANGED_PREFIX)) {
        onScopeChanged?.(cr.id);
      }
      setError(message);
    },
  });

  // What approving does NOW (#5657): the single GET re-runs the preview, so a
  // row whose target is gone reads as refused, with the reason. Hold Approve
  // until it answers; Reject stays (as the Requests dialog does, #5141).
  const recheck = useQuery({
    queryKey: ["change-request-recheck", cr.id],
    queryFn: () => changeRequestsApi.get(cr.id),
    enabled: mode === "approve" && cr.state === "pending",
    staleTime: 0,
    gcTime: 0,
  });
  const rechecking = mode === "approve" && recheck.isLoading;
  const refusal =
    mode === "approve" &&
    recheck.data &&
    recheck.data.state === "pending" &&
    !recheck.data.can_approve
      ? (recheck.data.approve_blocked_reason ?? "You cannot approve this")
      : null;
  const noop =
    mode === "approve" && recheck.data?.state === "pending"
      ? recheck.data.approve_noop_reason
      : null;

  const title =
    mode === "approve" ? "Approve change request" : "Reject change request";

  return (
    <Modal title={title} onClose={onClose} wide>
      <div className="space-y-4">
        <div className="rounded-md border bg-muted/20 p-3 text-sm">
          <div className="mb-1 flex items-center gap-2">
            <span className="font-mono text-xs">{cr.operation}</span>
            <StateChip state={cr.state} />
          </div>
          <p className="text-xs text-muted-foreground">
            Requested by <UserChip label={cr.requested_by_display} /> on{" "}
            {fmtTime(cr.created_at)}
          </p>
          <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded bg-background p-2 text-[11px]">
            {cr.preview_text}
          </pre>
        </div>

        {mode === "approve" && (
          <p className="text-xs text-amber-600 dark:text-amber-400">
            On approve this operation re-runs its preview (stale-state guard),
            then executes under <strong>your</strong> identity. The audit log
            records both you and the requester.
          </p>
        )}

        <div className="space-y-1">
          <label
            htmlFor="change-requests-decision-note"
            className="text-xs font-medium text-muted-foreground"
          >
            Decision note {mode === "reject" ? "" : "(optional)"}
          </label>
          <textarea
            id="change-requests-decision-note"
            className={cn(inputCls, "min-h-[64px] resize-y")}
            maxLength={DECISION_NOTE_MAX}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder={
              mode === "approve"
                ? "Why this is OK to run…"
                : "Why this is being declined…"
            }
          />
        </div>

        {mode === "approve" && (
          <label className="flex items-start gap-2 text-xs">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
            />
            <span>
              I understand this executes the operation immediately under my
              identity.
            </span>
          </label>
        )}

        {rechecking && (
          <p className="text-xs text-muted-foreground">
            Checking what approving does now…
          </p>
        )}
        {refusal && (
          <p
            role="alert"
            className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1.5 text-xs text-rose-600 dark:text-rose-400"
          >
            This can no longer be approved: {plainText(refusal)} Reject it; the
            requester can cancel it and submit it again.
          </p>
        )}

        {!settled && !refusal && noop && (
          <p
            role="alert"
            className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1.5 text-xs text-amber-600 dark:text-amber-400"
          >
            Approving will change nothing: {plainText(noop)}. It only closes the
            request.
          </p>
        )}

        {error && <FormError>{error}</FormError>}

        <div className="flex justify-end gap-2">
          <HeaderButton variant="secondary" onClick={onClose}>
            {settled ? "Close" : "Cancel"}
          </HeaderButton>
          <HeaderButton
            variant={mode === "approve" ? "primary" : "destructive"}
            icon={mode === "approve" ? Check : ThumbsDown}
            disabled={
              !confirmed ||
              mutation.isPending ||
              settled ||
              rechecking ||
              refusal !== null
            }
            onClick={() => {
              setError(null);
              mutation.mutate();
            }}
          >
            {mutation.isPending
              ? "Working…"
              : mode === "approve"
                ? "Approve & execute"
                : "Reject"}
          </HeaderButton>
        </div>
      </div>
    </Modal>
  );
}

// ── Change-request row ──────────────────────────────────────────────────────

function RequestRow({
  cr,
  canApprove,
  canCancel,
  scopeChanged: scopeChangedHere,
  onDecide,
  onCancel,
}: {
  cr: ChangeRequest;
  canApprove: boolean;
  canCancel: boolean;
  scopeChanged: boolean;
  onDecide: (cr: ChangeRequest, mode: "approve" | "reject") => void;
  onCancel: (cr: ChangeRequest) => void;
}) {
  const isPending = cr.state === "pending";
  // The list is cheap and does not preview (#5142); the single GET reports
  // scope drift, so each approvable pending row asks it once the list is drawn
  // and Approve waits ("Checking…") for the answer. A reload or another
  // approver sees the drift too; the page's own memory covers the press itself.
  const needsDriftCheck = isPending && canApprove && cr.can_approve;
  const drift = useQuery({
    queryKey: ["change-request-drift", cr.id],
    queryFn: () => changeRequestsApi.get(cr.id),
    enabled: needsDriftCheck,
    staleTime: 0,
    gcTime: 0,
  });
  const checking = needsDriftCheck && drift.isPending;
  // The check itself failed (a 5xx, a dropped connection): say so and hold
  // Approve rather than offer it as if the scope still matched (#5642).
  const checkFailed = needsDriftCheck && drift.isError;
  const driftReason = drift.data?.approve_blocked_reason ?? "";
  // Any other refusal the row's own read reports (#5657): the target is gone.
  const otherRefusal =
    drift.data && !drift.data.can_approve && drift.data.state === "pending"
      ? driftReason.startsWith(SCOPE_CHANGED_PREFIX)
        ? ""
        : driftReason || "You cannot approve this"
      : "";
  const scopeChanged =
    scopeChangedHere ||
    (cr.approve_blocked_reason ?? "").startsWith(SCOPE_CHANGED_PREFIX) ||
    driftReason.startsWith(SCOPE_CHANGED_PREFIX);
  return (
    <tr className="border-b align-top">
      <td className="px-3 py-2">
        <StateChip state={cr.state} notMade={cr.not_made} />
      </td>
      <td
        className={cn(
          "px-3 py-2",
          breakLongWords(
            [cr.resource_display, cr.error, cr.not_made, otherRefusal].join(
              " ",
            ),
          ),
        )}
      >
        <div className="font-mono text-xs">{cr.operation}</div>
        <div className="text-[11px] text-muted-foreground">
          {cr.resource_type}
          {cr.resource_display ? ` · ${cr.resource_display}` : ""}
        </div>
        {cr.error && (
          <div className="mt-1 text-[11px] text-destructive">{cr.error}</div>
        )}
        {cr.not_made ? (
          <div className="mt-1 text-[11px] text-amber-600 dark:text-amber-400 break-words">
            Not carried out: {plainText(cr.not_made)}.
          </div>
        ) : (
          cr.state === "executed" &&
          cr.result?.idempotent === true && (
            <div className="mt-1 text-[11px] text-muted-foreground">
              Nothing left to change.
            </div>
          )
        )}
        {isPending && otherRefusal && !scopeChanged && (
          <div className="mt-1 text-[11px] text-destructive">
            {plainText(otherRefusal)} Reject it; the requester can cancel it and
            submit it again.
          </div>
        )}
        {isPending && checkFailed && (
          <div
            role="alert"
            className="mt-1 text-[11px] text-destructive break-words"
          >
            Couldn't check whether the change's scope still matches, so Approve
            is held.{" "}
            <button
              type="button"
              className="underline"
              onClick={() => void drift.refetch()}
            >
              Retry
            </button>
          </div>
        )}
        {isPending && scopeChanged && (
          <div className="mt-1 text-[11px] text-amber-600 dark:text-amber-400 break-words">
            {SCOPE_CHANGED_NOTE}
          </div>
        )}
      </td>
      <td className={cn("px-3 py-2 text-xs", breakLongWords(cr.decision_note))}>
        <UserChip label={cr.requested_by_display} />
        {cr.decided_by_display && (
          <>
            {" → "}
            <UserChip label={cr.decided_by_display} />
          </>
        )}
        {cr.decision_note && (
          <div className="mt-1 italic text-muted-foreground">
            “{cr.decision_note}”
          </div>
        )}
      </td>
      <td className="px-3 py-2 text-[11px] text-muted-foreground whitespace-nowrap">
        {fmtTime(cr.created_at)}
        {isPending && (
          <div className="text-amber-600 dark:text-amber-400">
            expires {fmtTime(cr.expires_at)}
          </div>
        )}
      </td>
      <td className="px-3 py-2 text-right whitespace-nowrap">
        {isPending && (
          <div className="inline-flex gap-1">
            {canApprove && (
              <>
                <HeaderButton
                  variant="primary"
                  icon={Check}
                  disabled={
                    !cr.can_approve ||
                    scopeChanged ||
                    checking ||
                    checkFailed ||
                    otherRefusal !== ""
                  }
                  title={
                    scopeChanged
                      ? SCOPE_CHANGED_NOTE
                      : otherRefusal
                        ? otherRefusal
                        : checking
                          ? "Checking whether the change's scope still matches…"
                          : checkFailed
                            ? "Couldn't check whether the change's scope still matches"
                            : cr.can_approve
                              ? undefined
                              : (cr.approve_blocked_reason ??
                                "You cannot approve this")
                  }
                  onClick={() => onDecide(cr, "approve")}
                >
                  {checking ? "Checking…" : "Approve"}
                </HeaderButton>
                <HeaderButton
                  variant="destructive"
                  icon={ThumbsDown}
                  onClick={() => onDecide(cr, "reject")}
                >
                  Reject
                </HeaderButton>
              </>
            )}
            {canCancel && (
              <HeaderButton
                variant="secondary"
                icon={Ban}
                onClick={() => onCancel(cr)}
              >
                Cancel
              </HeaderButton>
            )}
          </div>
        )}
      </td>
    </tr>
  );
}

function RequestTable({
  rows,
  canApprove,
  isRequester,
  isSuperadmin,
  scopeChanged,
  onDecide,
  onCancel,
  emptyText,
  error,
}: {
  rows: ChangeRequest[];
  canApprove: boolean;
  isRequester: (cr: ChangeRequest) => boolean;
  isSuperadmin: boolean;
  scopeChanged: ReadonlySet<string>;
  onDecide: (cr: ChangeRequest, mode: "approve" | "reject") => void;
  onCancel: (cr: ChangeRequest) => void;
  emptyText: string;
  error?: unknown;
}) {
  if (rows.length === 0) {
    return (
      <div className="rounded-md border bg-muted/20 p-6 text-center text-sm text-muted-foreground">
        <ListEmpty error={error} what="change requests">
          {emptyText}
        </ListEmpty>
      </div>
    );
  }
  return (
    <div className="overflow-x-auto rounded-md border">
      <table className={cn("w-full min-w-[760px] text-sm", zebraBodyCls)}>
        <thead className="border-b bg-muted/40 text-left text-xs text-muted-foreground">
          <tr>
            <th className="px-3 py-2 font-medium">State</th>
            <th className="px-3 py-2 font-medium">Operation</th>
            <th className="px-3 py-2 font-medium">Requester → Approver</th>
            <th className="px-3 py-2 font-medium">Created</th>
            <th className="px-3 py-2" />
          </tr>
        </thead>
        <tbody>
          {rows.map((cr) => (
            <RequestRow
              key={cr.id}
              cr={cr}
              // The server refuses an approver's decision on their own
              // request (#3834); only Cancel is offered on it.
              canApprove={canApprove && !isRequester(cr)}
              canCancel={isRequester(cr) || isSuperadmin}
              scopeChanged={scopeChanged.has(cr.id)}
              onDecide={onDecide}
              onCancel={onCancel}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}

// The server's own bounds for ``ttl_hours``.
const TTL_HOURS_MAX = 8760;
const ttlInBounds = (t: string) => {
  const n = Number(t.trim());
  return Number.isInteger(n) && n >= 1 && n <= TTL_HOURS_MAX;
};

// ── Policy editor ───────────────────────────────────────────────────────────

function PolicyEditor({
  existing,
  onClose,
  onQueued,
}: {
  existing: ApprovalPolicy | null;
  onClose: () => void;
  /** Fired when a weakening edit was queued for approval (#62) instead of
   *  mutating inline. */
  onQueued?: () => void;
}) {
  const qc = useQueryClient();
  const locked = existing?.is_builtin ?? false;
  const [name, setName] = useState(existing?.name ?? "");
  const [resourceType, setResourceType] = useState(
    existing?.resource_type ?? "",
  );
  const [action, setAction] = useState(existing?.action ?? "delete");
  const [minCount, setMinCount] = useState<string>(
    existing?.min_count != null ? String(existing.min_count) : "",
  );
  const [ttlHours, setTtlHours] = useState<string>(
    String(existing?.ttl_hours ?? 168),
  );
  const [enabled, setEnabled] = useState(existing?.enabled ?? false);
  const [appliesToSuperadmin, setAppliesToSuperadmin] = useState(
    existing?.applies_to_superadmin ?? true,
  );
  const [error, setError] = useState<string | null>(null);

  // Offer only what the server gates (#4910). A policy already saved with an
  // action outside the list (or the list not loaded yet) still shows its own.
  const gateable = useQuery({
    queryKey: ["change-requests", "policies", "gateable"],
    queryFn: () => changeRequestsApi.gateablePairs(),
  });
  // A failed read with no earlier answer leaves the list unknown (#5228): say
  // so, and hold Save for a new policy. A failed refetch over an answer
  // already held keeps that answer, so it neither warns nor holds Save.
  const gateableUnread = gateable.data === undefined;
  const actionOptions = [
    ...new Set([
      ...(gateable.data ?? []).map((p) => p.action),
      ...(existing ? [existing.action] : ["delete"]),
    ]),
  ];
  const resourceTypeHint = [
    ...new Set((gateable.data ?? []).map((p) => p.resource_type)),
  ].join(" / ");

  const mutation = useMutation<
    // createPolicy returns the unwrapped row; updatePolicy returns the full
    // axios response so the #62 lock's 202 envelope is observable. Both shapes
    // flow through handleApprovalQueued (unwrapped rows have no `status`, so
    // they read as "executed inline").
    ApprovalPolicy | AxiosResponse<ApprovalPolicy | ChangeRequestQueued>,
    unknown,
    void
  >({
    mutationFn: () => {
      assertBoxesComplete();
      const body: ApprovalPolicyWrite = {
        name: name.trim(),
        resource_type: resourceType.trim(),
        action,
        min_count: minCount.trim() === "" ? null : Number(minCount),
        enabled,
        applies_to_superadmin: appliesToSuperadmin,
        ttl_hours: Number(ttlHours),
      };
      // createPolicy already returns the unwrapped row; updatePolicy returns
      // the full axios response so the #62 self-governance lock's 202
      // approval-queue envelope (weakening a policy while the lock is on) is
      // observable.
      if (!existing) return changeRequestsApi.createPolicy(body);
      // Only what the operator changed against the row read when the dialog
      // opened (#4379); nothing changed sends nothing (an unwrapped row reads
      // as "executed inline" below).
      const changed = changedFields(existing, body);
      if (Object.keys(changed).length === 0) return Promise.resolve(existing);
      return changeRequestsApi.updatePolicy(existing.id, changed);
    },
    onSuccess: (resp) => {
      // #62: a weakening edit (disable / lower applies_to_superadmin) returns
      // 202 + a pending change_request when the lock is on instead of mutating
      // inline. Surface the queued state rather than closing silently.
      if (handleApprovalQueued(resp)) {
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        qc.invalidateQueries({ queryKey: ["change-requests", "policies"] });
        onQueued?.();
        onClose();
        return;
      }
      qc.invalidateQueries({ queryKey: ["change-requests", "policies"] });
      onClose();
    },
    onError: (err) => setError(formatApiError(err, "Failed to save policy.")),
  });

  return (
    <Modal
      title={existing ? "Edit approval policy" : "New approval policy"}
      onClose={onClose}
      wide
    >
      <div className="space-y-3">
        {locked && (
          <p className="text-xs text-muted-foreground">
            Built-in policy — only the threshold, TTL, and toggles are tunable.
          </p>
        )}
        <div className="space-y-1">
          <label
            htmlFor="change-requests-name"
            className="text-xs font-medium text-muted-foreground"
          >
            Name
          </label>
          <input
            id="change-requests-name"
            className={inputCls}
            value={name}
            disabled={locked}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div className="space-y-1">
            <label
              htmlFor="change-requests-resource-type"
              className="text-xs font-medium text-muted-foreground"
            >
              Resource type
            </label>
            <input
              id="change-requests-resource-type"
              className={inputCls}
              value={resourceType}
              disabled={locked}
              placeholder={resourceTypeHint || "subnet / dns_zone"}
              onChange={(e) => setResourceType(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label
              htmlFor="change-requests-action"
              className="text-xs font-medium text-muted-foreground"
            >
              Action
            </label>
            <select
              id="change-requests-action"
              className={inputCls}
              value={action}
              disabled={locked}
              onChange={(e) => setAction(e.target.value)}
            >
              {actionOptions.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
          </div>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div className="space-y-1">
            <label
              htmlFor="change-requests-threshold-min-rows"
              className="text-xs font-medium text-muted-foreground"
            >
              Threshold (min rows)
            </label>
            <input
              id="change-requests-threshold-min-rows"
              className={inputCls}
              type="number"
              min={1}
              value={minCount}
              placeholder="always"
              onChange={(e) => setMinCount(e.target.value)}
            />
            <p className="text-[11px] text-muted-foreground/80">
              Blank = require approval regardless of count. Every operation is
              gated one row at a time, so a threshold of 1 holds every operation
              and a threshold above 1 holds nothing yet; bulk operations do not
              pass a row count.
            </p>
          </div>
          <div className="space-y-1">
            <label
              htmlFor="change-requests-ttl-hours"
              className="text-xs font-medium text-muted-foreground"
            >
              TTL (hours)
            </label>
            <input
              id="change-requests-ttl-hours"
              className={inputCls}
              type="number"
              min={1}
              max={TTL_HOURS_MAX}
              value={ttlHours}
              onChange={(e) => setTtlHours(e.target.value)}
            />
            <p className="text-[11px] text-muted-foreground/80">
              How long a queued request stays open, 1 to {TTL_HOURS_MAX} hours.
            </p>
          </div>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          Enabled
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={appliesToSuperadmin}
            onChange={(e) => setAppliesToSuperadmin(e.target.checked)}
          />
          Applies to superadmin
          <span className="text-[11px] text-muted-foreground">
            (a rule superadmin bypasses isn't a two-person rule)
          </span>
        </label>

        {gateable.isError && gateableUnread && (
          <FormError>
            <ListReadError
              error={gateable.error}
              what="the actions a policy can gate"
              className="text-inherit"
            />
          </FormError>
        )}
        {error && <FormError>{error}</FormError>}

        <div className="flex justify-end gap-2">
          <HeaderButton variant="secondary" onClick={onClose}>
            Cancel
          </HeaderButton>
          <HeaderButton
            variant="primary"
            disabled={mutation.isPending || (!existing && gateableUnread)}
            onClick={() => {
              setError(null);
              // Never swap a TTL the server would refuse for a default (#4911).
              if (!/^\d+$/.test(ttlHours.trim()) || !ttlInBounds(ttlHours)) {
                setError(
                  `TTL must be a whole number of hours from 1 to ${TTL_HOURS_MAX}.`,
                );
                return;
              }
              mutation.mutate();
            }}
          >
            {mutation.isPending ? "Saving…" : "Save"}
          </HeaderButton>
        </div>
      </div>
    </Modal>
  );
}

function PoliciesTab() {
  const qc = useQueryClient();
  const {
    data: policies = [],
    isLoading,
    error: policiesError,
  } = useQuery({
    queryKey: ["change-requests", "policies"],
    queryFn: changeRequestsApi.listPolicies,
  });
  // #62 self-governance lock state — drives the banner + the queued path on
  // policy weakening + the break-glass affordance.
  const { data: lockState } = useQuery({
    queryKey: ["approvals-lock"],
    queryFn: featureModulesApi.getApprovalsLock,
  });
  const lockOn = lockState?.approvals_protect_controls ?? false;

  const [editing, setEditing] = useState<ApprovalPolicy | null>(null);
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<ApprovalPolicy | null>(null);
  const [queuedNotice, setQueuedNotice] = useState<string | null>(null);
  // Break-glass for a specific policy weakening (delete it now).
  const [breakGlass, setBreakGlass] = useState<ApprovalPolicy | null>(null);

  const deleteMutation = useMutation({
    mutationFn: (id: string) => changeRequestsApi.deletePolicy(id),
    onSuccess: (resp) => {
      // #62: deleting a policy while the lock is on returns 202 + a pending
      // change_request instead of deleting inline.
      if (handleApprovalQueued(resp)) {
        setQueuedNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
      }
      qc.invalidateQueries({ queryKey: ["change-requests", "policies"] });
      setDeleting(null);
    },
  });

  return (
    <div className="space-y-3">
      {lockOn && (
        <div className="flex flex-wrap items-start gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
          <ShieldAlert className="mt-0.5 h-5 w-5 flex-shrink-0 text-amber-600 dark:text-amber-400" />
          <div className="min-w-0 flex-1">
            <p className="font-medium text-amber-700 dark:text-amber-300">
              Self-governance lock is ON
            </p>
            <p className="text-xs text-muted-foreground">
              Weakening a policy — <strong>disabling</strong> it,{" "}
              <strong>deleting</strong> it, or turning off{" "}
              <em>Applies to superadmin</em> — now needs a second superadmin to
              approve via the Queue. Strengthening edits stay single-person. Use
              break-glass (per-row) to force a weakening change immediately if
              you're locked out.
            </p>
          </div>
        </div>
      )}
      {queuedNotice && (
        <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm text-amber-700 dark:text-amber-300">
          {queuedNotice} See the Queue tab.
        </div>
      )}
      <div className="flex justify-end">
        <HeaderButton
          variant="primary"
          icon={Plus}
          onClick={() => setCreating(true)}
        >
          New policy
        </HeaderButton>
      </div>
      {isLoading ? (
        <p className="text-xs text-muted-foreground">Loading…</p>
      ) : policies.length === 0 ? (
        <div className="rounded-md border bg-muted/20 p-6 text-center text-sm text-muted-foreground">
          <ListEmpty error={policiesError} what="approval policies">
            No approval policies yet.
          </ListEmpty>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-md border">
          <table className={cn("w-full min-w-[760px] text-sm", zebraBodyCls)}>
            <thead className="border-b bg-muted/40 text-left text-xs text-muted-foreground">
              <tr>
                <th className="px-3 py-2 font-medium">Name</th>
                <th className="px-3 py-2 font-medium">Resource</th>
                <th className="px-3 py-2 font-medium">Action</th>
                <th className="px-3 py-2 font-medium">Threshold</th>
                <th className="px-3 py-2 font-medium">TTL</th>
                <th className="px-3 py-2 font-medium">Enabled</th>
                <th className="px-3 py-2" />
              </tr>
            </thead>
            <tbody>
              {policies.map((p) => (
                <tr key={p.id} className="border-b">
                  <td className="px-3 py-2">
                    {p.name}
                    {p.is_builtin && (
                      <span className="ml-1.5 rounded bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">
                        built-in
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono text-xs">
                    {p.resource_type}
                  </td>
                  <td className="px-3 py-2 font-mono text-xs">{p.action}</td>
                  <td className="px-3 py-2">
                    {p.min_count ?? "always"}
                    {p.min_count != null && p.min_count > 1 && (
                      <span
                        className="ml-1.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-400"
                        title="Operations are gated one row at a time, so a threshold above 1 matches nothing."
                      >
                        matches nothing
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2">{p.ttl_hours}h</td>
                  <td className="px-3 py-2">
                    {p.enabled ? (
                      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                        <Check className="h-3 w-3" /> on
                      </span>
                    ) : (
                      <span className="text-muted-foreground">off</span>
                    )}
                  </td>
                  <td className="px-3 py-2 text-right whitespace-nowrap">
                    <div className="inline-flex gap-1">
                      <HeaderButton
                        variant="secondary"
                        icon={Pencil}
                        onClick={() => setEditing(p)}
                      >
                        Edit
                      </HeaderButton>
                      {!p.is_builtin && (
                        <HeaderButton
                          variant="destructive"
                          icon={Trash2}
                          onClick={() => setDeleting(p)}
                        >
                          Delete
                        </HeaderButton>
                      )}
                      {/* #62: when the lock is on, deleting/disabling routes
                       *  through approval. Break-glass forces it now. */}
                      {lockOn && !p.is_builtin && (
                        <HeaderButton
                          variant="destructive"
                          icon={AlertTriangle}
                          title="Force-delete this policy now (break-glass)"
                          onClick={() => setBreakGlass(p)}
                        >
                          Break glass
                        </HeaderButton>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {creating && (
        <PolicyEditor
          existing={null}
          onClose={() => setCreating(false)}
          onQueued={() => setQueuedNotice(APPROVAL_QUEUED_MESSAGE)}
        />
      )}
      {editing && (
        <FreshEdit
          row={editing}
          queryKeys={[["change-requests", "policies"]]}
          title="Edit approval policy"
          onClose={() => setEditing(null)}
        >
          {(fresh) => (
            <PolicyEditor
              existing={fresh}
              onClose={() => setEditing(null)}
              onQueued={() => setQueuedNotice(APPROVAL_QUEUED_MESSAGE)}
            />
          )}
        </FreshEdit>
      )}

      <ConfirmModal
        open={deleting !== null}
        title="Delete approval policy"
        tone="destructive"
        confirmLabel={lockOn ? "Submit for approval" : "Delete"}
        loading={deleteMutation.isPending}
        error={
          deleteMutation.error
            ? formatApiError(deleteMutation.error, "Delete failed")
            : null
        }
        message={
          <span>
            Delete the policy <strong>{deleting?.name}</strong>? Operations it
            covered will no longer require a second approver.
            {lockOn && (
              <span className="mt-2 block text-amber-600 dark:text-amber-400">
                The self-governance lock is on — this will be queued for a
                second superadmin to approve rather than deleted immediately.
              </span>
            )}
          </span>
        }
        onConfirm={() => deleting && deleteMutation.mutate(deleting.id)}
        onClose={() => {
          setDeleting(null);
          deleteMutation.reset();
        }}
      />

      {breakGlass && (
        <BreakGlassModal
          kind="delete_policy"
          policyId={breakGlass.id}
          policyName={breakGlass.name}
          onClose={() => setBreakGlass(null)}
          onDone={() =>
            qc.invalidateQueries({ queryKey: ["change-requests", "policies"] })
          }
        />
      )}
    </div>
  );
}

// ── Page ─────────────────────────────────────────────────────────────────────

const PAGE_SIZE = 100;

type PagedRequests = ReturnType<typeof usePagedRequests>;

// A paged read of the gate queue for the given states, newest first.
function usePagedRequests(
  states: ChangeRequestState[],
  opts: { enabled?: boolean; refetchInterval?: (rows: number) => number } = {},
) {
  const q = useInfiniteQuery({
    queryKey: ["change-requests", "list", states.join(",")],
    queryFn: ({ pageParam }) =>
      changeRequestsApi.listPage({
        states,
        limit: PAGE_SIZE,
        offset: pageParam,
      }),
    initialPageParam: 0,
    getNextPageParam: (last, all) => {
      const loaded = all.reduce((n, p) => n + p.items.length, 0);
      return last.items.length > 0 && loaded < last.total ? loaded : undefined;
    },
    enabled: opts.enabled,
    refetchInterval: opts.refetchInterval
      ? (query) =>
          opts.refetchInterval!(
            (query.state.data?.pages ?? []).reduce(
              (n, p) => n + p.items.length,
              0,
            ),
          )
      : undefined,
  });
  const rows = (q.data?.pages ?? []).flatMap((p) => p.items);
  const total = q.data?.pages[q.data.pages.length - 1]?.total ?? rows.length;
  return { ...q, rows, total };
}

// "Showing the newest N of M" + Load more, so a cut list is never silent.
function LoadMore({ q, noun }: { q: PagedRequests; noun: string }) {
  if (!q.hasNextPage) return null;
  return (
    <div className="flex items-center justify-between gap-3 text-xs text-muted-foreground">
      <span>
        Showing the newest {q.rows.length} of {q.total} {noun} requests.
      </span>
      <HeaderButton
        variant="secondary"
        disabled={q.isFetchingNextPage}
        onClick={() => void q.fetchNextPage()}
      >
        {q.isFetchingNextPage ? "Loading…" : "Load more"}
      </HeaderButton>
    </div>
  );
}

export function ChangeRequestsPage() {
  const { can, isSuperadmin, unanswered } = usePermissions();
  const canApprove = can("approve", "change_request");
  // The server lists only the caller's own rows for anyone else (#7062).
  const ownOnly = !canApprove && !unanswered;
  const myUserId = useMyUserId();

  const [tab, setTab] = useState<"queue" | "history" | "policies">("queue");
  const [decision, setDecision] = useState<{
    cr: ChangeRequest;
    mode: "approve" | "reject";
  } | null>(null);
  const [cancelTarget, setCancelTarget] = useState<ChangeRequest | null>(null);
  // Requests whose Approve the server refused for a grown scope (#4381).
  const [scopeChanged, setScopeChanged] = useState<ReadonlySet<string>>(
    new Set(),
  );

  const qc = useQueryClient();

  // Both tabs page the list with ``offset`` and read the total from
  // X-Total-Count (#4383), as the Requests page does (#3937): a fixed window
  // dropped the older requests with no word that they existed.
  const queueQuery = usePagedRequests(["pending"], {
    // Adaptive poll (FleetTab pattern): tighter while anything is pending.
    refetchInterval: (rows) => (rows > 0 ? 5000 : 20000),
  });

  const historyQuery = usePagedRequests(TERMINAL_STATES, {
    enabled: tab === "history",
  });

  const cancelMutation = useMutation({
    mutationFn: (id: string) => changeRequestsApi.cancel(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["change-requests"] });
      setCancelTarget(null);
    },
  });

  const isRequester = (cr: ChangeRequest) =>
    cr.requested_by_user_id != null && cr.requested_by_user_id === myUserId;

  return (
    <div className="h-full overflow-auto p-6">
      <div className="mx-auto max-w-6xl space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h1 className="flex items-center gap-2 text-xl font-semibold">
              <GitPullRequest className="h-5 w-5" /> Change Requests
            </h1>
            <p className="max-w-2xl text-xs text-muted-foreground">
              Risky operations (deletes and block sync) that a policy queued for
              a second eligible operator. A requester can't approve their own
              request — a different operator holding{" "}
              <span className="font-mono">approve,change_request</span> plus the
              operation's own permission approves, and it executes under the
              approver's identity after a stale-state re-check. A permanent
              delete (subnet, block, space, DNS zone, DHCP scope), a DHCP server
              group delete or a Trash purge needs an approver who is a
              superadmin, as does a change to the approval workflow itself; the
              row's Approve says so when it is disabled.
            </p>
          </div>
        </div>

        <div
          className="flex gap-1 border-b"
          {...tabListProps("Change request sections")}
        >
          {(["queue", "history", isSuperadmin ? "policies" : null] as const)
            .filter((t): t is "queue" | "history" | "policies" => t !== null)
            .map((t) => (
              <button
                key={t}
                type="button"
                {...tabButtonProps(tab === t)}
                onClick={() => setTab(t)}
                className={cn(
                  "border-b-2 px-3 py-1.5 text-sm capitalize",
                  tab === t
                    ? "border-primary font-medium text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                {t}
                {t === "queue" && queueQuery.total > 0 && (
                  <span className="ml-1.5 rounded-full bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-600 dark:text-amber-400">
                    {queueQuery.total}
                  </span>
                )}
              </button>
            ))}
        </div>

        {tab === "queue" &&
          (queueQuery.isLoading ? (
            <p className="text-xs text-muted-foreground">Loading…</p>
          ) : (
            <RequestTable
              rows={queueQuery.rows}
              canApprove={canApprove}
              isRequester={isRequester}
              isSuperadmin={isSuperadmin}
              scopeChanged={scopeChanged}
              onDecide={(cr, mode) => setDecision({ cr, mode })}
              onCancel={setCancelTarget}
              emptyText={
                ownOnly
                  ? "None of your own requests is waiting. Only an approver sees the requests of others."
                  : "Nothing waiting for approval."
              }
              error={queueQuery.error}
            />
          ))}
        {tab === "queue" && <LoadMore q={queueQuery} noun="pending" />}

        {tab === "history" &&
          (historyQuery.isLoading ? (
            <p className="text-xs text-muted-foreground">Loading…</p>
          ) : (
            <RequestTable
              rows={historyQuery.rows}
              canApprove={false}
              isRequester={isRequester}
              isSuperadmin={isSuperadmin}
              scopeChanged={scopeChanged}
              onDecide={(cr, mode) => setDecision({ cr, mode })}
              onCancel={setCancelTarget}
              emptyText={
                ownOnly
                  ? "None of your own requests has been decided. Only an approver sees the requests of others."
                  : "No decided requests yet."
              }
              error={historyQuery.error}
            />
          ))}
        {tab === "history" && <LoadMore q={historyQuery} noun="decided" />}

        {tab === "policies" && isSuperadmin && <PoliciesTab />}
      </div>

      {decision && (
        <DecisionModal
          cr={decision.cr}
          mode={decision.mode}
          onClose={() => setDecision(null)}
          onScopeChanged={(id) =>
            setScopeChanged((prev) => new Set(prev).add(id))
          }
        />
      )}

      <ConfirmModal
        open={cancelTarget !== null}
        title="Cancel change request"
        confirmLabel="Withdraw request"
        loading={cancelMutation.isPending}
        message={
          <span>
            Withdraw this pending request for{" "}
            <span className="font-mono">{cancelTarget?.operation}</span>? The
            operation will not run.
          </span>
        }
        error={
          cancelMutation.error
            ? formatApiError(cancelMutation.error, "Cancel failed")
            : null
        }
        onConfirm={() => cancelTarget && cancelMutation.mutate(cancelTarget.id)}
        onClose={() => {
          setCancelTarget(null);
          cancelMutation.reset();
        }}
      />
    </div>
  );
}

// The "is this my request?" check (Cancel affordance) needs the caller's
// own user id — ``GET /auth/me`` returns it.
function useMyUserId(): string | null {
  const query = useQuery({
    queryKey: ["auth-me"],
    queryFn: authApi.me,
    staleTime: 5 * 60 * 1000,
  });
  return query.data?.id ?? null;
}

export default ChangeRequestsPage;
