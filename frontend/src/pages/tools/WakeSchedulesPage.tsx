import { handOffFocusOnRemove } from "@/components/ui/focus-return";
import {
  assertBoxesComplete,
  incompleteBoxMessage,
} from "@/lib/incompleteBoxes";
import { tabButtonProps, tabListProps } from "@/components/ui/tabs";
import { copyOrAlert } from "@/lib/clipboard";
import { countNoun, pluralize } from "@/lib/count-noun";
import { useMemo, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ListEmpty, ListReadError } from "@/components/ui/list-read-error";
import {
  ArrowDownCircle,
  ArrowUpCircle,
  ChevronDown,
  ChevronRight,
  Clipboard,
  ClipboardCheck,
  Loader2,
  MinusCircle,
  Pencil,
  Play,
  Plus,
  Power,
  RefreshCw,
  Trash2,
} from "lucide-react";

import { FormError } from "@/components/ui/form-error";
import { Modal, ModalTabs } from "@/components/ui/modal";
import { FreshEdit } from "@/components/FreshEdit";
import { changedFields } from "@/hooks/useFreshRow";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { HeaderButton } from "@/components/ui/header-button";
import { TagFilterChips } from "@/components/TagFilterChips";
import {
  applianceApprovalApi,
  formatApiError,
  formatDialogError,
  ipamApi,
  wakeSchedulesApi,
  type ApplianceRow,
  type Subnet,
  type WolCalendar,
  type WolCalendarCreate,
  type WolCalendarKind,
  type WolCalendarMode,
  type WolRun,
  type WolSchedule,
  type WolScheduleCreate,
  type WolSelectorMode,
  type WolTargetPreview,
  type WolTargetSelector,
  type WolVantage,
  type WolVerifyEvidence,
  type WolVerifyMethod,
} from "@/lib/api";
import { cn } from "@/lib/utils";
import { useCredentialReask } from "@/hooks/useCredentialReask";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";
import { isValidTimeZone, timeZoneSuggestions } from "@/lib/timezones";
import { pollUnlessRefused } from "@/lib/refusal";

// ─────────────────────────────────────────────────────────────────────
// Scheduled Wake-on-LAN (#586 Phase 1) — Tools page.
//
// Builds on the shipped one-shot WoL (#533): reuse the same server /
// Fleet-appliance vantage concept, extended with a recurring cron
// schedule, tag-targeted fleet fan-out, and a BUILT-IN holiday gate
// (blackout dates + term range). No external iCal / CalDAV here — that
// is Phase 2, deliberately absent.
//
// Wire prefix is ``/wake-scheduler`` (see ``wakeSchedulesApi``); the
// Python package is ``wol_schedules``.
// ─────────────────────────────────────────────────────────────────────

const inputCls =
  "block w-full rounded-md border border-input bg-background px-3 py-1.5 text-sm focus:border-ring focus:outline-none focus:ring-1 focus:ring-ring";
const labelCls = "mb-1 block text-xs font-medium text-muted-foreground";

// An appliance is offerable as a vantage only when approved AND fresh
// (mirrors #533 / the backend ``agent_cmd.appliance_ready`` gate).
const APPLIANCE_ONLINE_STALE_MS = 90_000;
function applianceOnline(a: ApplianceRow): boolean {
  if (a.state !== "approved") return false;
  if (!a.last_seen_at) return false;
  const seen = Date.parse(a.last_seen_at);
  if (Number.isNaN(seen)) return false;
  return Date.now() - seen <= APPLIANCE_ONLINE_STALE_MS;
}

// WoL-flavoured cron presets. Unlike the backup pattern (UTC-only)
// these are interpreted in the schedule's own IANA timezone, so a
// "weekday 07:00" wake follows local DST.
const WOL_CRON_PRESETS: { label: string; value: string }[] = [
  { label: "Weekdays 07:00", value: "0 7 * * 1-5" },
  { label: "Weekdays 06:30", value: "30 6 * * 1-5" },
  { label: "Every day 07:00", value: "0 7 * * *" },
  { label: "Weekly Monday 06:00", value: "0 6 * * 1" },
  { label: "Every hour", value: "0 * * * *" },
];

const SELECTOR_MODES: {
  value: WolSelectorMode;
  label: string;
  help: string;
}[] = [
  {
    value: "address_tags",
    label: "By IP-address tags",
    help: "Wake every tracked IP whose tags match (the FOG-style per-workstation tagging). Primary mode.",
  },
  {
    value: "subnet_tags",
    label: "By subnet tags",
    help: "Wake every allocated IP inside subnets whose tags match.",
  },
  {
    value: "subnet",
    label: "By explicit subnets",
    help: "Wake every allocated IP inside the chosen subnets.",
  },
  {
    value: "hosts",
    label: "Explicit hosts",
    help: "An explicit IP-address list (built from the IPAM tables — pick hosts there, coming to this modal in a follow-up).",
  },
];

// ── date / status helpers ─────────────────────────────────────────────
function localDateTime(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function relTime(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  const diff = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diff < 0) return d.toLocaleString();
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  if (diff < 604800) return `${Math.floor(diff / 86400)}d ago`;
  return d.toLocaleDateString();
}

// A flattened all-day event span. ``ends_on`` is inclusive; a single-day
// event has ``starts_on === ends_on``.
function formatEventSpan(startsOn: string, endsOn: string): string {
  const fmt = (iso: string) => {
    const d = new Date(`${iso}T00:00:00`);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleDateString(undefined, {
      month: "short",
      day: "numeric",
    });
  };
  return startsOn === endsOn
    ? fmt(startsOn)
    : `${fmt(startsOn)} – ${fmt(endsOn)}`;
}

const STATUS_TONE: Record<string, string> = {
  ok: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  partial: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  skipped: "bg-zinc-500/15 text-zinc-600 dark:text-zinc-400",
  failed: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
  in_progress: "bg-blue-500/15 text-blue-600 dark:text-blue-400",
};
function StatusChip({ status }: { status: string | null }) {
  if (!status) return <span className="text-muted-foreground">never</span>;
  return (
    <span
      className={cn(
        "inline-block rounded px-1.5 py-0.5 text-[11px] font-medium",
        STATUS_TONE[status] ?? "bg-muted text-muted-foreground",
      )}
    >
      {status.replace(/_/g, " ")}
    </span>
  );
}

// ── Post-wake verify chip (Phase 3) ───────────────────────────────────
// Reuses the Seen visual language (emerald = up, rose = down, grey =
// not-checked) but with an up/down arrow so liveness reads at a glance and
// does not rely on colour alone (WCAG 1.4.1). ``verified`` is a tri-state:
//   true  → probed UP   (came up after the wake)
//   false → probed DOWN  (a re-wake candidate / never answered)
//   null  → not checked  (verify off, or a skipped/address-less target)
// The per-target evidence trail (#596). ``verify_method`` says which source
// settled the verdict; this says what every source it consulted actually
// reported — the answer to "down according to what?". Absent on rows recorded
// before the trail shipped, and on rows no source could run against.
function VerifyEvidenceTrail({
  evidence,
}: {
  evidence?: WolVerifyEvidence[] | null;
}) {
  if (!evidence || evidence.length === 0) return null;
  return (
    <ul className="mt-0.5 space-y-0.5">
      {evidence.map((e, i) => (
        <li
          key={`${e.source}-${i}`}
          className="text-[10px] leading-tight text-muted-foreground"
        >
          <span className="font-mono">{e.source}</span>{" "}
          <span
            className={
              e.up
                ? "text-emerald-600 dark:text-emerald-400"
                : "text-muted-foreground"
            }
          >
            {e.up ? "up" : "down"}
          </span>
          <span className="text-muted-foreground/70"> — {e.detail}</span>
        </li>
      ))}
    </ul>
  );
}

function VerifyChip({
  verified,
  verifiedAt,
  verifyMethod,
}: {
  verified: boolean | null;
  verifiedAt?: string | null;
  verifyMethod?: string | null;
}) {
  const via = verifyMethod ? ` via ${verifyMethod}` : "";
  const when = verifiedAt ? ` ${relTime(verifiedAt)}` : "";
  if (verified === null || verified === undefined) {
    return (
      <span
        className="inline-flex items-center gap-1 text-[11px] text-muted-foreground"
        title="Liveness not checked"
      >
        <MinusCircle className="h-3.5 w-3.5" />
        not checked
      </span>
    );
  }
  if (verified) {
    return (
      <span
        className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-600 dark:text-emerald-400"
        title={`Came up${when}${via}`}
      >
        <ArrowUpCircle className="h-3.5 w-3.5" />
        up
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 text-[11px] font-medium text-rose-600 dark:text-rose-400"
      title={`Did not answer the liveness probe${when}${via}`}
    >
      <ArrowDownCircle className="h-3.5 w-3.5" />
      down
    </span>
  );
}

// Compact verify rollup for a run row ("3↑ / 1↓" style). Only shown once a
// verify pass has run (verify_state !== "none").
function VerifyRollup({ run }: { run: WolRun }) {
  if (run.verify_state === "none") {
    return <span className="text-muted-foreground">—</span>;
  }
  const pending =
    run.verify_state === "pending" || run.verify_state === "verifying";
  return (
    <span
      className="inline-flex items-center gap-1.5 text-[11px]"
      title={
        pending
          ? "Post-wake verify in progress…"
          : `${run.verified_count} up · ${run.unverified_count} did not confirm live`
      }
    >
      {pending && <Loader2 className="h-3 w-3 animate-spin text-blue-500" />}
      <span className="inline-flex items-center gap-0.5 text-emerald-600 dark:text-emerald-400">
        <ArrowUpCircle className="h-3 w-3" />
        {run.verified_count}
      </span>
      <span className="inline-flex items-center gap-0.5 text-rose-600 dark:text-rose-400">
        <ArrowDownCircle className="h-3 w-3" />
        {run.unverified_count}
      </span>
    </span>
  );
}

// ── IPv4 CIDR math — for the router-setup-help snippets ────────────────
// Directed broadcast only exists for IPv4; IPv6 has no broadcast so the
// help block skips v6 subnets entirely.
function ipv4Parts(
  cidr: string,
): { network: string; wildcard: string; broadcast: string } | null {
  const m = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/.exec(
    cidr.trim(),
  );
  if (!m) return null;
  const octets = m[1].split(".").map((o) => Number(o));
  if (octets.some((o) => o < 0 || o > 255)) return null;
  const prefix = Number(m[2]);
  if (prefix < 0 || prefix > 32) return null;
  const ipInt =
    ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>>
    0;
  const maskInt = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const netInt = (ipInt & maskInt) >>> 0;
  const bcastInt = (netInt | (~maskInt >>> 0)) >>> 0;
  const wildInt = (~maskInt >>> 0) >>> 0;
  const toDotted = (n: number) =>
    [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  return {
    network: toDotted(netInt),
    wildcard: toDotted(wildInt),
    broadcast: toDotted(bcastInt),
  };
}

// ─────────────────────────────────────────────────────────────────────
// Page
// ─────────────────────────────────────────────────────────────────────
type PageTab = "schedules" | "calendars" | "history";

export function WakeSchedulesPage() {
  const [tab, setTab] = useState<PageTab>("schedules");

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="border-b bg-card px-6 py-4">
        <div className="flex items-center gap-2">
          <Power className="h-5 w-5 text-muted-foreground" />
          <h1 className="text-lg font-semibold">Scheduled Wake-on-LAN</h1>
        </div>
        <p className="mt-1 max-w-3xl text-xs text-muted-foreground">
          Wake a tag-targeted fleet on a recurring, calendar-aware schedule —
          skip holidays and stay inside the school / term calendar. Magic
          packets originate from the control-plane server or a Fleet appliance
          on the target segment (reusing the one-shot Wake-on-LAN vantage).
          Wake-on-LAN only <em>wakes</em> hosts; scheduled shutdown is out of
          scope (there is no on-host agent to power a PC down).
        </p>
      </div>

      <div className="flex-1 overflow-auto p-6">
        <div
          className="mb-4 flex items-center gap-1 border-b"
          {...tabListProps("Wake sections")}
        >
          <TabButton
            active={tab === "schedules"}
            onClick={() => setTab("schedules")}
          >
            Schedules
          </TabButton>
          <TabButton
            active={tab === "calendars"}
            onClick={() => setTab("calendars")}
          >
            Calendars
          </TabButton>
          <TabButton
            active={tab === "history"}
            onClick={() => setTab("history")}
          >
            History
          </TabButton>
        </div>

        {tab === "schedules" && <SchedulesTab />}
        {tab === "calendars" && <CalendarsTab />}
        {tab === "history" && <HistoryTab />}
      </div>
    </div>
  );
}

function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      {...tabButtonProps(active)}
      onClick={onClick}
      className={cn(
        "-mb-px border-b-2 px-4 py-2 text-sm transition-colors",
        active
          ? "border-primary font-medium text-foreground"
          : "border-transparent text-muted-foreground hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

// Waking a host takes write on subnets on top of the right to use the
// scheduler (#3461, #6868): type-wide, as the address's own Wake button asks.
const RUN_NOW_NEEDS_SUBNET_WRITE =
  "Run now wakes with your rights: requires write on subnets";

function runNowGate(perms: ReturnType<typeof usePermissions>) {
  const mayEdit =
    perms.can("write", "wol_schedule") ||
    perms.can("write", "use_network_tools");
  return permissionGate(
    mayEdit && perms.can("write", "subnet"),
    mayEdit
      ? RUN_NOW_NEEDS_SUBNET_WRITE
      : "Requires write permission on wol_schedule (or use_network_tools)",
  );
}

/** A run-level or per-host skip reason as words. */
function skipReasonText(reason: string): string {
  return reason === "no_permission"
    ? "no write on subnets"
    : reason.replace(/_/g, " ");
}

/** The next slot is one the schedule's holiday gate will skip (#7344). */
function SkippedNote({
  schedule,
  verdict,
}: {
  schedule: WolSchedule;
  verdict: string | null | undefined;
}) {
  if (!schedule.enabled || !schedule.next_run_at || !verdict) return null;
  return (
    <span className="block text-[11px] text-amber-600 dark:text-amber-400">
      will be skipped: {skipReasonText(verdict)}
    </span>
  );
}

/** A saved schedule's matches when its owner may not wake them (#6868). */
function OwnerLacksWake({
  count,
  timed,
}: {
  count: number;
  /** It has a cron, so it runs with the owner's rights. A manual-only one
   *  wakes with those of whoever presses Run now. */
  timed: boolean;
}) {
  return (
    <span className="text-amber-600 dark:text-amber-400">
      {count} {pluralize(count, "host")} ·{" "}
      {timed && "none will wake on schedule: "}the owner lacks write on subnets
    </span>
  );
}

/** What a press on a tab answered, drawn in the bar above its list. */
type Banner = { text: string; refused: boolean };

// ─────────────────────────────────────────────────────────────────────
// Schedules tab
// ─────────────────────────────────────────────────────────────────────
function SchedulesTab() {
  // #1341 — a read-only user is offered no write it would be refused:
  // the router asks write on the type named below or 'use_network_tools'.
  const perms = usePermissions();
  const writeGate = permissionGate(
    perms.can("write", "wol_schedule") ||
      perms.can("write", "use_network_tools"),
    "Requires write permission on wol_schedule (or use_network_tools)",
  );
  const qc = useQueryClient();
  const schedulesQ = useQuery({
    queryKey: ["wol-schedules"],
    queryFn: () => wakeSchedulesApi.list(),
  });
  const [editing, setEditing] = useState<
    { mode: "create" } | { mode: "edit"; schedule: WolSchedule } | null
  >(null);
  const [confirm, setConfirm] = useState<{
    title: string;
    message: ReactNode;
    confirmLabel: string;
    tone: "default" | "destructive";
    run: () => void;
  } | null>(null);
  const [banner, setBanner] = useState<Banner | null>(null);

  const toggle = useMutation({
    mutationFn: (s: WolSchedule) =>
      wakeSchedulesApi.update(s.id, { enabled: !s.enabled }),
    // Cleared on each press, so the same answer twice is drawn, and said, twice.
    onMutate: () => {
      setBanner(null);
      setDetailRefusal(null);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["wol-schedules"] }),
    onError: (e, s) => {
      const text = formatApiError(e, "Failed to toggle schedule");
      // The bar is behind the schedule's own dialog while that is open.
      if (detailSchedule?.id === s.id) setDetailRefusal(text);
      else setBanner({ text, refused: true });
    },
  });

  const runNow = useMutation({
    mutationFn: (id: string) => wakeSchedulesApi.runNow(id),
    onMutate: () => setBanner(null),
    onSuccess: (run) => {
      setBanner(
        run.skip_reason === "no_permission"
          ? {
              text: "Nothing was sent: waking a host takes write on subnets, which you do not have.",
              refused: true,
            }
          : {
              text: `Wake dispatched — ${run.sent_count} sent, ${run.skipped_count} skipped, ${run.failed_count} failed.`,
              refused: false,
            },
      );
      qc.invalidateQueries({ queryKey: ["wol-schedules"] });
      qc.invalidateQueries({ queryKey: ["wol-runs"] });
      qc.invalidateQueries({ queryKey: ["wol-schedule-preview"] });
      setConfirm(null);
    },
  });

  const del = useMutation({
    mutationFn: (id: string) => wakeSchedulesApi.remove(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["wol-schedules"] });
      setConfirm(null);
    },
  });

  const [detailId, setDetailId] = useState<string | null>(null);
  const [detailRefusal, setDetailRefusal] = useState<string | null>(null);

  const askRunNow = (s: WolSchedule) =>
    setConfirm({
      title: "Run this schedule now?",
      message: (
        <>
          Sends magic packets to every matching host immediately, bypassing the
          built-in holiday gate. This is a fire-and-forget wake, not a shutdown.
        </>
      ),
      confirmLabel: "Wake now",
      tone: "default",
      run: () => runNow.mutate(s.id),
    });
  const askDelete = (s: WolSchedule) =>
    setConfirm({
      title: `Delete "${s.name}"?`,
      message: (
        <>
          Removes the schedule and stops all future wakes. Run history is
          retained. This cannot be undone.
        </>
      ),
      confirmLabel: "Delete",
      tone: "destructive",
      run: () => del.mutate(s.id),
    });

  const rows = schedulesQ.data ?? [];
  const detailSchedule = rows.find((s) => s.id === detailId) ?? null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-2xl text-xs text-muted-foreground">
          Each schedule fans a magic packet out to every matching host on its
          cron tick, unless the day falls on a blackout date or outside the term
          range. Stagger large fleets — waking hundreds of PCs in the same
          second is a power inrush and a DHCP / PXE thundering herd.
        </p>
        <div className="flex shrink-0 items-center gap-2">
          <HeaderButton
            icon={RefreshCw}
            iconClassName={schedulesQ.isFetching ? "animate-spin" : undefined}
            onClick={() => {
              schedulesQ.refetch();
              qc.invalidateQueries({ queryKey: ["wol-schedule-preview"] });
            }}
          >
            Refresh
          </HeaderButton>
          <HeaderButton
            variant="primary"
            icon={Plus}
            onClick={() => setEditing({ mode: "create" })}
            {...writeGate}
          >
            New schedule
          </HeaderButton>
        </div>
      </div>

      {banner && (
        <div
          // Keyed so a change of kind draws a new region, not a new role.
          key={String(banner.refused)}
          role={banner.refused ? "alert" : "status"}
          className="flex items-start justify-between gap-3 rounded-md border bg-muted/40 px-3 py-2 text-sm"
        >
          <span className="min-w-0 flex-1 break-words">{banner.text}</span>
          <button
            type="button"
            className="shrink-0 text-muted-foreground hover:text-foreground"
            onClick={(e) => {
              handOffFocusOnRemove(e.currentTarget);
              setBanner(null);
            }}
          >
            ✕
          </button>
        </div>
      )}

      <div className="overflow-x-auto rounded-lg border">
        <table className="min-w-[880px] w-full text-sm">
          <thead className="border-b bg-muted/40 text-left text-xs text-muted-foreground">
            <tr>
              <th className="px-3 py-2 font-medium">Name</th>
              <th className="px-3 py-2 font-medium">Targets</th>
              <th className="px-3 py-2 font-medium">Next run (local)</th>
              <th className="px-3 py-2 font-medium">Last run</th>
              <th className="px-3 py-2 font-medium">Enabled</th>
              <th className="px-3 py-2 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody>
            {schedulesQ.isLoading && (
              <tr>
                <td
                  colSpan={6}
                  className="px-3 py-8 text-center text-muted-foreground"
                >
                  <Loader2 className="mx-auto h-5 w-5 animate-spin" />
                </td>
              </tr>
            )}
            {!schedulesQ.isLoading && rows.length === 0 && (
              <tr>
                <td
                  colSpan={6}
                  className="px-3 py-8 text-center text-muted-foreground"
                >
                  <ListEmpty
                    error={schedulesQ.error}
                    what="wake schedules"
                    gate={writeGate}
                    hint="Create one to wake a tagged fleet on a recurring, holiday-aware schedule."
                  >
                    No wake schedules yet.
                  </ListEmpty>
                </td>
              </tr>
            )}
            {rows.map((s) => (
              <ScheduleRow
                key={s.id}
                schedule={s}
                busyToggle={toggle.isPending && toggle.variables?.id === s.id}
                onOpen={() => {
                  setDetailRefusal(null);
                  setDetailId(s.id);
                }}
                onToggle={() => toggle.mutate(s)}
                onEdit={() => setEditing({ mode: "edit", schedule: s })}
                onRunNow={() => askRunNow(s)}
                onDelete={() => askDelete(s)}
              />
            ))}
          </tbody>
        </table>
      </div>

      {editing &&
        (() => {
          const onSaved = () => {
            setEditing(null);
            qc.invalidateQueries({ queryKey: ["wol-schedules"] });
            qc.invalidateQueries({ queryKey: ["wol-schedule-preview"] });
          };
          return editing.mode === "edit" ? (
            <FreshEdit
              row={editing.schedule}
              queryKeys={[["wol-schedules"]]}
              title="Edit wake schedule"
              onClose={() => setEditing(null)}
            >
              {(fresh) => (
                <WolScheduleModal
                  existing={fresh}
                  onClose={() => setEditing(null)}
                  onSaved={onSaved}
                />
              )}
            </FreshEdit>
          ) : (
            <WolScheduleModal
              existing={null}
              onClose={() => setEditing(null)}
              onSaved={onSaved}
            />
          );
        })()}

      {detailSchedule && (
        <ScheduleDetailModal
          schedule={detailSchedule}
          busyToggle={
            toggle.isPending && toggle.variables?.id === detailSchedule.id
          }
          refusal={detailRefusal}
          onClose={() => setDetailId(null)}
          onToggle={() => toggle.mutate(detailSchedule)}
          onEdit={() => {
            setDetailId(null);
            setEditing({ mode: "edit", schedule: detailSchedule });
          }}
          onRunNow={() => {
            setDetailId(null);
            askRunNow(detailSchedule);
          }}
          onDelete={() => {
            setDetailId(null);
            askDelete(detailSchedule);
          }}
        />
      )}

      <ConfirmModal
        open={!!confirm}
        title={confirm?.title ?? ""}
        message={confirm?.message ?? ""}
        confirmLabel={confirm?.confirmLabel}
        tone={confirm?.tone}
        loading={runNow.isPending || del.isPending}
        error={
          runNow.error
            ? formatApiError(runNow.error, "Run-now failed")
            : del.error
              ? formatApiError(del.error, "Delete failed")
              : null
        }
        onConfirm={() => confirm?.run()}
        onClose={() => {
          setConfirm(null);
          runNow.reset();
          del.reset();
        }}
      />
    </div>
  );
}

function ScheduleRow({
  schedule,
  busyToggle,
  onOpen,
  onToggle,
  onEdit,
  onRunNow,
  onDelete,
}: {
  schedule: WolSchedule;
  busyToggle: boolean;
  onOpen: () => void;
  onToggle: () => void;
  onEdit: () => void;
  onRunNow: () => void;
  onDelete: () => void;
}) {
  // #1341 — a read-only user is offered no write it would be refused:
  // the router asks write (delete) on the type named below or 'use_network_tools'.
  const perms = usePermissions();
  const writeGate = permissionGate(
    perms.can("write", "wol_schedule") ||
      perms.can("write", "use_network_tools"),
    "Requires write permission on wol_schedule (or use_network_tools)",
  );
  const deleteGate = permissionGate(
    perms.can("delete", "wol_schedule") ||
      perms.can("delete", "use_network_tools"),
    "Requires delete permission on wol_schedule (or use_network_tools)",
  );
  const runGate = runNowGate(perms);
  // Live per-schedule target preview → "N hosts · M no-MAC".
  const previewQ = useQuery({
    // The verdict is about one slot, so a new next run is asked again.
    queryKey: ["wol-schedule-preview", schedule.id, schedule.next_run_at],
    queryFn: () => wakeSchedulesApi.previewScheduleTargets(schedule.id),
    staleTime: 60_000,
  });
  const p = previewQ.data;

  return (
    <tr
      onClick={onOpen}
      className="cursor-pointer border-b align-top last:border-0 hover:bg-muted/30"
    >
      <td className="px-3 py-2">
        <div className="font-medium">{schedule.name}</div>
        {schedule.description && (
          <div className="text-xs text-muted-foreground">
            {schedule.description}
          </div>
        )}
        <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
          {schedule.schedule_cron ? schedule.schedule_cron : "manual only"} ·{" "}
          {schedule.timezone}
        </div>
      </td>
      <td className="px-3 py-2">
        {previewQ.isLoading ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin text-muted-foreground" />
        ) : p?.missing_permission && schedule.created_by_user_id ? (
          <span className="text-sm">
            <OwnerLacksWake
              count={p.no_permission_count ?? 0}
              timed={!!schedule.schedule_cron}
            />
          </span>
        ) : p ? (
          <span className="text-sm">
            <span className="font-medium">{p.wake_count}</span>{" "}
            {pluralize(p.wake_count, "host")}
            {p.mac_less_count > 0 && (
              <span className="text-amber-600 dark:text-amber-400">
                {" "}
                · {p.mac_less_count} no-MAC
              </span>
            )}
          </span>
        ) : (
          <span className="text-muted-foreground">—</span>
        )}
      </td>
      <td className="px-3 py-2 text-sm">
        {schedule.enabled ? localDateTime(schedule.next_run_at) : "—"}
        <SkippedNote schedule={schedule} verdict={p?.gate_verdict} />
      </td>
      <td className="px-3 py-2">
        <div className="flex flex-col gap-0.5">
          <StatusChip status={schedule.last_run_status} />
          <span className="text-xs text-muted-foreground">
            {relTime(schedule.last_run_at)}
          </span>
          {schedule.last_run_skip_reason && (
            <span className="text-[11px] text-muted-foreground">
              skip: {skipReasonText(schedule.last_run_skip_reason)}
            </span>
          )}
        </div>
      </td>
      <td className="px-3 py-2">
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onToggle();
          }}
          disabled={busyToggle}
          aria-label={schedule.enabled ? "Disable" : "Enable"}
          className={cn(
            "relative inline-flex h-5 w-9 items-center rounded-full transition-colors disabled:opacity-50",
            schedule.enabled ? "bg-primary" : "bg-muted-foreground/30",
          )}
          {...writeGate}
        >
          <span
            className={cn(
              "inline-block h-4 w-4 transform rounded-full bg-white transition-transform",
              schedule.enabled ? "translate-x-4" : "translate-x-0.5",
            )}
          />
        </button>
      </td>
      <td className="px-3 py-2">
        <div className="flex shrink-0 items-center justify-end gap-1">
          <IconBtn
            label="Run now"
            title="Sends magic packets to every matching host now, ignoring the holiday gate. Asks you to confirm."
            onClick={onRunNow}
            {...runGate}
          >
            <Play className="h-4 w-4" />
          </IconBtn>
          <IconBtn label="Edit" onClick={onEdit} {...writeGate}>
            <Pencil className="h-4 w-4" />
          </IconBtn>
          <IconBtn
            label="Delete"
            tone="destructive"
            onClick={onDelete}
            {...deleteGate}
          >
            <Trash2 className="h-4 w-4" />
          </IconBtn>
        </div>
      </td>
    </tr>
  );
}

function IconBtn({
  label,
  title,
  tone = "default",
  onClick,
  disabled,
  children,
}: {
  /** The action, as the button's accessible name. Kept apart from
   *  ``title``, which a permission gate replaces with its reason (#3395). */
  label: string;
  /** Tooltip; defaults to ``label``. */
  title?: string;
  tone?: "default" | "destructive";
  onClick: () => void;
  /** #1341 — set (with the reason as ``title``) when the caller may not. */
  disabled?: boolean;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={title ?? label}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        onClick();
      }}
      className={cn(
        "rounded p-1.5 hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50",
        tone === "destructive"
          ? "text-muted-foreground hover:text-destructive"
          : "text-muted-foreground hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

// ─────────────────────────────────────────────────────────────────────
// Schedule detail modal — opens on row click; mirrors the row's actions
// inside the modal (Run now / Edit / Enable-Disable / Delete) and shows the
// full schedule at a glance. Read-only; "Edit" hands off to WolScheduleModal.
// ─────────────────────────────────────────────────────────────────────
function DField({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-4 py-1 text-sm">
      <span className="shrink-0 text-muted-foreground">{label}</span>
      <span className="min-w-0 break-words text-right">{children}</span>
    </div>
  );
}

function DSection({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="rounded-md border p-3">
      <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
        {title}
      </div>
      <div className="divide-y">{children}</div>
    </div>
  );
}

function ScheduleDetailModal({
  schedule,
  busyToggle,
  refusal,
  onClose,
  onEdit,
  onRunNow,
  onToggle,
  onDelete,
}: {
  schedule: WolSchedule;
  busyToggle: boolean;
  /** Why the switch pressed in this dialog was refused. */
  refusal: string | null;
  onClose: () => void;
  onEdit: () => void;
  onRunNow: () => void;
  onToggle: () => void;
  onDelete: () => void;
}) {
  // #1341 — a read-only user is offered no write it would be refused:
  // the router asks write (delete) on the type named below or 'use_network_tools'.
  const perms = usePermissions();
  const writeGate = permissionGate(
    perms.can("write", "wol_schedule") ||
      perms.can("write", "use_network_tools"),
    "Requires write permission on wol_schedule (or use_network_tools)",
  );
  const deleteGate = permissionGate(
    perms.can("delete", "wol_schedule") ||
      perms.can("delete", "use_network_tools"),
    "Requires delete permission on wol_schedule (or use_network_tools)",
  );
  const runGate = runNowGate(perms);
  // Same query key the row uses, so it's already warm — no extra fetch.
  const previewQ = useQuery({
    // The verdict is about one slot, so a new next run is asked again.
    queryKey: ["wol-schedule-preview", schedule.id, schedule.next_run_at],
    queryFn: () => wakeSchedulesApi.previewScheduleTargets(schedule.id),
    staleTime: 60_000,
  });
  const p = previewQ.data;
  const sel = schedule.target_selector;
  const selText =
    sel.mode === "address_tags" || sel.mode === "subnet_tags"
      ? `${sel.mode.replace(/_/g, " ")}: ${sel.tags.length ? sel.tags.join(", ") : "—"}`
      : sel.mode === "subnet"
        ? `subnet: ${sel.subnet_ids.length} selected`
        : `hosts: ${sel.address_ids.length} selected`;
  const vantageText =
    schedule.vantage.kind === "server"
      ? "Server (control plane)"
      : `Appliance ${schedule.vantage.id ?? ""}`.trim();
  const calText =
    schedule.calendar_mode === "none"
      ? "None"
      : `${schedule.calendar_mode.replace(/_/g, " ")}${
          schedule.calendar_match ? ` · match /${schedule.calendar_match}/` : ""
        }`;
  const term =
    schedule.active_from || schedule.active_until
      ? `${schedule.active_from ?? "…"} – ${schedule.active_until ?? "…"}`
      : "—";
  const blackout = schedule.blackout_dates?.length
    ? schedule.blackout_dates.join(", ")
    : "—";

  const actionBtn =
    "inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50";

  return (
    <Modal title={schedule.name} onClose={onClose} wide>
      <div className="space-y-4">
        {schedule.description && (
          <p className="text-sm text-muted-foreground">
            {schedule.description}
          </p>
        )}

        {/* Actions — mirror the row buttons, now with labels. */}
        <div className="flex flex-wrap items-center gap-2 border-b pb-3">
          <button
            type="button"
            className={actionBtn}
            onClick={onRunNow}
            {...runGate}
          >
            <Play className="h-3.5 w-3.5" /> Run now
          </button>
          <button
            type="button"
            className={actionBtn}
            onClick={onEdit}
            {...writeGate}
          >
            <Pencil className="h-3.5 w-3.5" /> Edit
          </button>
          <button
            type="button"
            className={actionBtn}
            onClick={onToggle}
            disabled={busyToggle}
            {...writeGate}
          >
            <Power className="h-3.5 w-3.5" />{" "}
            {schedule.enabled ? "Disable" : "Enable"}
          </button>
          <button
            type="button"
            className={cn(
              actionBtn,
              "border-destructive/40 text-destructive hover:bg-destructive/10",
            )}
            onClick={onDelete}
            {...deleteGate}
          >
            <Trash2 className="h-3.5 w-3.5" /> Delete
          </button>
        </div>
        <FormError>{refusal}</FormError>

        <div className="grid gap-3 sm:grid-cols-2">
          <DSection title="Status & timing">
            <DField label="Enabled">
              <span
                className={cn(
                  "rounded px-1.5 py-0.5 text-xs",
                  schedule.enabled
                    ? "bg-primary/10 text-primary"
                    : "bg-muted text-muted-foreground",
                )}
              >
                {schedule.enabled ? "Enabled" : "Disabled"}
              </span>
            </DField>
            <DField label="Next run">
              {schedule.enabled ? localDateTime(schedule.next_run_at) : "—"}
              <SkippedNote schedule={schedule} verdict={p?.gate_verdict} />
            </DField>
            <DField label="Last run">
              <span className="inline-flex flex-col items-end gap-0.5">
                <StatusChip status={schedule.last_run_status} />
                <span className="text-xs text-muted-foreground">
                  {relTime(schedule.last_run_at)}
                </span>
                {schedule.last_run_skip_reason && (
                  <span className="text-[11px] text-muted-foreground">
                    skip: {skipReasonText(schedule.last_run_skip_reason)}
                  </span>
                )}
              </span>
            </DField>
          </DSection>

          <DSection title="Schedule">
            <DField label="Cron">
              <span className="font-mono text-[13px]">
                {schedule.schedule_cron
                  ? schedule.schedule_cron
                  : "manual only"}
              </span>
            </DField>
            <DField label="Timezone">{schedule.timezone}</DField>
          </DSection>

          <DSection title="Targets">
            <DField label="Live match">
              {previewQ.isLoading ? (
                <Loader2 className="inline h-3.5 w-3.5 animate-spin" />
              ) : p?.missing_permission && schedule.created_by_user_id ? (
                <OwnerLacksWake
                  count={p.no_permission_count ?? 0}
                  timed={!!schedule.schedule_cron}
                />
              ) : p ? (
                <>
                  <span className="font-medium">{p.wake_count}</span>{" "}
                  {pluralize(p.wake_count, "host")}
                  {p.mac_less_count > 0 && (
                    <span className="text-amber-600 dark:text-amber-400">
                      {" "}
                      · {p.mac_less_count} no-MAC
                    </span>
                  )}
                </>
              ) : (
                "—"
              )}
            </DField>
            <DField label="Selector">{selText}</DField>
          </DSection>

          <DSection title="Holiday gate">
            <DField label="Blackout dates">{blackout}</DField>
            <DField label="Term range">{term}</DField>
            <DField label="Calendar">{calText}</DField>
          </DSection>

          <DSection title="Send options">
            <DField label="Vantage">{vantageText}</DField>
            <DField label="Repeat">
              {schedule.repeat_count}× every {schedule.repeat_interval_ms} ms
            </DField>
            <DField label="Stagger">
              {schedule.stagger_ms === 0 ? "auto" : `${schedule.stagger_ms} ms`}
            </DField>
            <DField label="Port">{schedule.port}</DField>
          </DSection>

          <DSection title="Post-wake verify">
            {schedule.verify_enabled ? (
              <>
                <DField label="Enabled">Yes</DField>
                <DField label="Wait">{schedule.verify_wait_seconds}s</DField>
                <DField label="Retries">{schedule.verify_retries}</DField>
                <DField label="Method">{schedule.verify_method}</DField>
                <DField label="Alert on failure">
                  {schedule.verify_alert_enabled ? "yes" : "muted"}
                </DField>
              </>
            ) : (
              <DField label="Enabled">No</DField>
            )}
          </DSection>
        </div>
      </div>
    </Modal>
  );
}

// ─────────────────────────────────────────────────────────────────────
// History tab
// ─────────────────────────────────────────────────────────────────────
function HistoryTab() {
  const runsQ = useQuery({
    queryKey: ["wol-runs"],
    queryFn: () => wakeSchedulesApi.listRuns({ limit: 100 }),
    // Poll while any visible run's post-wake verify is still in flight so the
    // History rollup self-converges without a manual Refresh.
    refetchInterval: (q) =>
      (q.state.data ?? []).some(
        (r) => r.verify_state === "pending" || r.verify_state === "verifying",
      )
        ? 5000
        : false,
  });
  const [openRunId, setOpenRunId] = useState<string | null>(null);
  const rows = runsQ.data ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-2xl text-xs text-muted-foreground">
          Every fire — scheduled or manual — is logged here, including wakes
          skipped because the day was a blackout date or fell outside the term
          range. Expand a row for the per-host outcome.
        </p>
        <HeaderButton
          icon={RefreshCw}
          iconClassName={runsQ.isFetching ? "animate-spin" : undefined}
          onClick={() => runsQ.refetch()}
        >
          Refresh
        </HeaderButton>
      </div>

      <div className="overflow-x-auto rounded-lg border">
        <table className="min-w-[820px] w-full text-sm">
          <thead className="border-b bg-muted/40 text-left text-xs text-muted-foreground">
            <tr>
              <th className="w-8 px-3 py-2" />
              <th className="px-3 py-2 font-medium">Started</th>
              <th className="px-3 py-2 font-medium">Trigger</th>
              <th className="px-3 py-2 font-medium">Status</th>
              <th className="px-3 py-2 font-medium">Targets</th>
              <th className="px-3 py-2 font-medium">Sent</th>
              <th className="px-3 py-2 font-medium">Skipped</th>
              <th className="px-3 py-2 font-medium">Failed</th>
              <th className="px-3 py-2 font-medium">Verify</th>
            </tr>
          </thead>
          <tbody>
            {runsQ.isLoading && (
              <tr>
                <td
                  colSpan={9}
                  className="px-3 py-8 text-center text-muted-foreground"
                >
                  <Loader2 className="mx-auto h-5 w-5 animate-spin" />
                </td>
              </tr>
            )}
            {!runsQ.isLoading && rows.length === 0 && (
              <tr>
                <td
                  colSpan={9}
                  className="px-3 py-8 text-center text-muted-foreground"
                >
                  No runs recorded yet.
                </td>
              </tr>
            )}
            {rows.map((run) => (
              <RunRow
                key={run.id}
                run={run}
                open={openRunId === run.id}
                onToggle={() =>
                  setOpenRunId(openRunId === run.id ? null : run.id)
                }
              />
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function RunRow({
  run,
  open,
  onToggle,
}: {
  run: WolRun;
  open: boolean;
  onToggle: () => void;
}) {
  const detailQ = useQuery({
    queryKey: ["wol-run", run.id],
    queryFn: () => wakeSchedulesApi.getRun(run.id),
    enabled: open,
    // Poll while this run's verify is non-terminal so the expanded per-host
    // outcome converges in-place.
    refetchInterval: (q) => {
      const state = q.state.data?.verify_state;
      return state === "pending" || state === "verifying" ? 5000 : false;
    },
  });

  return (
    <>
      <tr
        className="cursor-pointer border-b last:border-0 hover:bg-muted/30"
        onClick={onToggle}
      >
        <td className="px-3 py-2 text-muted-foreground">
          {open ? (
            <ChevronDown className="h-4 w-4" />
          ) : (
            <ChevronRight className="h-4 w-4" />
          )}
        </td>
        <td className="px-3 py-2">{localDateTime(run.started_at)}</td>
        <td className="px-3 py-2">
          <span className="rounded bg-muted px-1.5 py-0.5 text-[11px]">
            {run.trigger}
          </span>
        </td>
        <td className="px-3 py-2">
          <StatusChip status={run.status} />
          {run.skip_reason && (
            <span className="ml-1 text-[11px] text-muted-foreground">
              ({skipReasonText(run.skip_reason)})
            </span>
          )}
        </td>
        <td className="px-3 py-2">{run.target_count}</td>
        <td className="px-3 py-2 text-emerald-600 dark:text-emerald-400">
          {run.sent_count}
        </td>
        <td className="px-3 py-2">{run.skipped_count}</td>
        <td className="px-3 py-2 text-rose-600 dark:text-rose-400">
          {run.failed_count}
        </td>
        <td className="px-3 py-2">
          <VerifyRollup run={run} />
        </td>
      </tr>
      {open && (
        <tr className="border-b bg-muted/20">
          <td colSpan={9} className="px-3 py-3">
            {run.error && (
              <div className="mb-2 rounded border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-xs text-rose-600 dark:text-rose-400">
                {run.error}
              </div>
            )}
            {detailQ.isLoading ? (
              <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
            ) : detailQ.data && detailQ.data.targets.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="min-w-[620px] w-full text-xs">
                  <thead className="text-left text-muted-foreground">
                    <tr>
                      <th className="px-2 py-1 font-medium">IP</th>
                      <th className="px-2 py-1 font-medium">MAC</th>
                      <th className="px-2 py-1 font-medium">Broadcast</th>
                      <th className="px-2 py-1 font-medium">MAC source</th>
                      <th className="px-2 py-1 font-medium">Result</th>
                      <th className="px-2 py-1 font-medium">Verify</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detailQ.data.targets.map((t) => (
                      <tr key={t.id} className="border-t border-border/50">
                        <td className="px-2 py-1 font-mono break-all">
                          {t.address ?? "—"}
                        </td>
                        <td className="px-2 py-1 font-mono break-all">
                          {t.mac ?? "—"}
                        </td>
                        <td className="px-2 py-1 font-mono break-all">
                          {t.broadcast ?? "—"}
                        </td>
                        <td className="px-2 py-1">{t.mac_source ?? "—"}</td>
                        <td className="px-2 py-1">
                          {t.sent ? (
                            <span className="text-emerald-600 dark:text-emerald-400">
                              sent
                              {t.wake_attempts > 1 && (
                                <span
                                  className="ml-1 text-muted-foreground"
                                  title={`Re-woken — ${t.wake_attempts} wake attempts`}
                                >
                                  ×{t.wake_attempts}
                                </span>
                              )}
                            </span>
                          ) : (
                            <span className="text-rose-600 dark:text-rose-400">
                              {t.skip_reason === "no_permission"
                                ? skipReasonText(t.skip_reason)
                                : (t.skip_reason ?? t.error ?? "not sent")}
                            </span>
                          )}
                        </td>
                        <td className="px-2 py-1">
                          {t.sent ? (
                            <>
                              <VerifyChip
                                verified={t.verified}
                                verifiedAt={t.verified_at}
                                verifyMethod={t.verify_method}
                              />
                              <VerifyEvidenceTrail
                                evidence={t.verify_evidence}
                              />
                            </>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                No per-host detail recorded for this run.
              </p>
            )}
          </td>
        </tr>
      )}
    </>
  );
}

// ─────────────────────────────────────────────────────────────────────
// Calendars tab (#586 Phase 2) — subscribed iCal / CalDAV feeds
// ─────────────────────────────────────────────────────────────────────
const CAL_KIND_TONE: Record<WolCalendarKind, string> = {
  ical_url: "bg-sky-500/15 text-sky-600 dark:text-sky-400",
  caldav: "bg-violet-500/15 text-violet-600 dark:text-violet-400",
};
function CalendarKindChip({ kind }: { kind: WolCalendarKind }) {
  return (
    <span
      className={cn(
        "inline-block rounded px-1.5 py-0.5 text-[11px] font-medium",
        CAL_KIND_TONE[kind],
      )}
    >
      {kind === "caldav" ? "CalDAV" : "iCal URL"}
    </span>
  );
}

function CalendarsTab() {
  // #1341 — a read-only user is offered no write it would be refused:
  // the router asks write on the type named below or 'use_network_tools'.
  const perms = usePermissions();
  const writeGate = permissionGate(
    perms.can("write", "wol_calendar") ||
      perms.can("write", "use_network_tools"),
    "Requires write permission on wol_calendar (or use_network_tools)",
  );
  const qc = useQueryClient();
  const calendarsQ = useQuery({
    queryKey: ["wol-calendars"],
    queryFn: () => wakeSchedulesApi.listCalendars(),
  });
  const [editing, setEditing] = useState<
    { mode: "create" } | { mode: "edit"; calendar: WolCalendar } | null
  >(null);
  const [confirm, setConfirm] = useState<{
    calendar: WolCalendar;
  } | null>(null);
  const [banner, setBanner] = useState<Banner | null>(null);

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["wol-calendars"] });
    qc.invalidateQueries({ queryKey: ["wol-calendar-events"] });
    qc.invalidateQueries({ queryKey: ["wol-schedule-preview"] });
  };

  const syncNow = useMutation({
    mutationFn: (id: string) => wakeSchedulesApi.syncCalendarNow(id),
    onMutate: () => setBanner(null),
    onSuccess: (res) => {
      setBanner(
        res.status === "success"
          ? {
              text: `Sync complete — ${countNoun(res.total, "event")} (${res.added} added, ${res.removed} removed).`,
              refused: false,
            }
          : {
              text: `Sync finished with status "${res.status}"${res.error ? `: ${res.error}` : ""}.`,
              refused: true,
            },
      );
      invalidate();
    },
    onError: (e) =>
      setBanner({ text: formatApiError(e, "Sync failed"), refused: true }),
  });

  const del = useMutation({
    mutationFn: (id: string) => wakeSchedulesApi.removeCalendar(id),
    onSuccess: () => {
      invalidate();
      qc.invalidateQueries({ queryKey: ["wol-schedules"] });
      setConfirm(null);
    },
  });

  const rows = calendarsQ.data ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-2xl text-xs text-muted-foreground">
          A holiday / term calendar is an iCal <code>.ics</code> URL (Google
          Calendar public link, most published school calendars) or an
          authenticated CalDAV collection (Nextcloud / Radicale / school
          servers). Its all-day events flatten into date spans a schedule’s gate
          consults — skip on a holiday feed, or fire only on a school-day feed.
          The CalDAV password is write-only and stored encrypted.
        </p>
        <div className="flex shrink-0 items-center gap-2">
          <HeaderButton
            icon={RefreshCw}
            iconClassName={calendarsQ.isFetching ? "animate-spin" : undefined}
            onClick={() => calendarsQ.refetch()}
          >
            Refresh
          </HeaderButton>
          <HeaderButton
            variant="primary"
            icon={Plus}
            onClick={() => setEditing({ mode: "create" })}
            {...writeGate}
          >
            New calendar
          </HeaderButton>
        </div>
      </div>

      {banner && (
        <div
          // Keyed so a change of kind draws a new region, not a new role.
          key={String(banner.refused)}
          role={banner.refused ? "alert" : "status"}
          className="flex items-start justify-between gap-3 rounded-md border bg-muted/40 px-3 py-2 text-sm"
        >
          <span className="min-w-0 flex-1 break-words">{banner.text}</span>
          <button
            type="button"
            className="shrink-0 text-muted-foreground hover:text-foreground"
            onClick={(e) => {
              handOffFocusOnRemove(e.currentTarget);
              setBanner(null);
            }}
          >
            ✕
          </button>
        </div>
      )}

      <div className="overflow-x-auto rounded-lg border">
        <table className="min-w-[880px] w-full text-sm">
          <thead className="border-b bg-muted/40 text-left text-xs text-muted-foreground">
            <tr>
              <th className="px-3 py-2 font-medium">Name</th>
              <th className="px-3 py-2 font-medium">Kind</th>
              <th className="px-3 py-2 font-medium">Events</th>
              <th className="px-3 py-2 font-medium">Last synced</th>
              <th className="px-3 py-2 font-medium">Enabled</th>
              <th className="px-3 py-2 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody>
            {calendarsQ.isLoading && (
              <tr>
                <td
                  colSpan={6}
                  className="px-3 py-8 text-center text-muted-foreground"
                >
                  <Loader2 className="mx-auto h-5 w-5 animate-spin" />
                </td>
              </tr>
            )}
            {!calendarsQ.isLoading && rows.length === 0 && (
              <tr>
                <td
                  colSpan={6}
                  className="px-3 py-8 text-center text-muted-foreground"
                >
                  <ListEmpty
                    error={calendarsQ.error}
                    what="calendars"
                    gate={writeGate}
                    hint="Add one so a schedule can skip holidays (or fire only on school days) from a live feed."
                  >
                    No calendars subscribed yet.
                  </ListEmpty>
                </td>
              </tr>
            )}
            {rows.map((c) => (
              <CalendarRow
                key={c.id}
                calendar={c}
                syncing={syncNow.isPending && syncNow.variables === c.id}
                onSync={() => syncNow.mutate(c.id)}
                onEdit={() => setEditing({ mode: "edit", calendar: c })}
                onDelete={() => setConfirm({ calendar: c })}
              />
            ))}
          </tbody>
        </table>
      </div>

      {editing &&
        (() => {
          const onSaved = () => {
            setEditing(null);
            invalidate();
          };
          return editing.mode === "edit" ? (
            <FreshEdit
              row={editing.calendar}
              queryKeys={[["wol-calendars"]]}
              title="Edit calendar subscription"
              onClose={() => setEditing(null)}
            >
              {(fresh) => (
                <CalendarModal
                  existing={fresh}
                  onClose={() => setEditing(null)}
                  onSaved={onSaved}
                />
              )}
            </FreshEdit>
          ) : (
            <CalendarModal
              existing={null}
              onClose={() => setEditing(null)}
              onSaved={onSaved}
            />
          );
        })()}

      <ConfirmModal
        open={!!confirm}
        title={confirm ? `Delete "${confirm.calendar.name}"?` : ""}
        message={
          <>
            Removes the calendar and its cached events. Schedules referencing it
            keep their gate mode but revert to no-effect (their{" "}
            <code>calendar_id</code> is cleared). This cannot be undone.
          </>
        }
        confirmLabel="Delete"
        tone="destructive"
        loading={del.isPending}
        error={del.error ? formatApiError(del.error, "Delete failed") : null}
        onConfirm={() => confirm && del.mutate(confirm.calendar.id)}
        onClose={() => {
          setConfirm(null);
          del.reset();
        }}
      />
    </div>
  );
}

function CalendarRow({
  calendar,
  syncing,
  onSync,
  onEdit,
  onDelete,
}: {
  calendar: WolCalendar;
  syncing: boolean;
  onSync: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  // #1341 — a read-only user is offered no write it would be refused:
  // the router asks write (delete) on the type named below or 'use_network_tools'.
  const perms = usePermissions();
  const writeGate = permissionGate(
    perms.can("write", "wol_calendar") ||
      perms.can("write", "use_network_tools"),
    "Requires write permission on wol_calendar (or use_network_tools)",
  );
  const deleteGate = permissionGate(
    perms.can("delete", "wol_calendar") ||
      perms.can("delete", "use_network_tools"),
    "Requires delete permission on wol_calendar (or use_network_tools)",
  );
  return (
    <tr className="border-b last:border-0 align-top">
      <td className="px-3 py-2">
        <div className="font-medium">{calendar.name}</div>
        <div className="mt-0.5 max-w-[360px] truncate font-mono text-[11px] text-muted-foreground">
          {calendar.url}
        </div>
        {calendar.username && (
          <div className="text-[11px] text-muted-foreground">
            user: {calendar.username}
            {calendar.password_set ? " · password set" : ""}
          </div>
        )}
      </td>
      <td className="px-3 py-2">
        <CalendarKindChip kind={calendar.kind as WolCalendarKind} />
      </td>
      <td className="px-3 py-2">{calendar.event_count}</td>
      <td className="px-3 py-2">
        <div className="flex flex-col gap-0.5">
          <StatusChip status={calendar.last_sync_status} />
          <span className="text-xs text-muted-foreground">
            {relTime(calendar.last_synced_at)}
          </span>
          {calendar.last_sync_error && (
            <span
              className="max-w-[240px] truncate text-[11px] text-rose-600 dark:text-rose-400"
              title={calendar.last_sync_error}
            >
              {calendar.last_sync_error}
            </span>
          )}
        </div>
      </td>
      <td className="px-3 py-2">
        {calendar.enabled ? (
          <span className="inline-block rounded bg-emerald-500/15 px-1.5 py-0.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
            enabled
          </span>
        ) : (
          <span className="inline-block rounded bg-zinc-500/15 px-1.5 py-0.5 text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
            disabled
          </span>
        )}
      </td>
      <td className="px-3 py-2">
        <div className="flex shrink-0 items-center justify-end gap-1">
          <IconBtn label="Sync now" onClick={onSync} {...writeGate}>
            {syncing ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <RefreshCw className="h-4 w-4" />
            )}
          </IconBtn>
          <IconBtn label="Edit" onClick={onEdit} {...writeGate}>
            <Pencil className="h-4 w-4" />
          </IconBtn>
          <IconBtn
            label="Delete"
            tone="destructive"
            onClick={onDelete}
            {...deleteGate}
          >
            <Trash2 className="h-4 w-4" />
          </IconBtn>
        </div>
      </td>
    </tr>
  );
}

// ── Calendar create / edit modal ───────────────────────────────────────
function CalendarModal({
  existing,
  onClose,
  onSaved,
}: {
  existing: WolCalendar | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(existing?.name ?? "");
  const [kind, setKind] = useState<WolCalendarKind>(
    (existing?.kind as WolCalendarKind) ?? "ical_url",
  );
  const [url, setUrl] = useState(existing?.url ?? "");
  const [username, setUsername] = useState(existing?.username ?? "");
  // Write-only. On edit we start blank and only send a value when the operator
  // types one (or explicitly clears an existing secret).
  const [password, setPassword] = useState("");
  const [clearPassword, setClearPassword] = useState(false);
  // #4135 — a moved URL needs the stored password typed again, or cleared.
  const reask = useCredentialReask(
    { url: url.trim() },
    existing && { url: existing.url },
    () => {
      setPassword("");
      setClearPassword(false);
    },
  );
  const mustEnterPassword =
    kind === "caldav" &&
    reask.asks(existing?.password_set) &&
    !clearPassword &&
    !password;
  const [enabled, setEnabled] = useState(existing?.enabled ?? true);
  const [refreshInterval, setRefreshInterval] = useState(
    existing?.refresh_interval_minutes ?? 360,
  );
  const [error, setError] = useState<string | null>(null);

  const urlValid = /^(https?|webcals?):\/\//i.test(url.trim());
  const intervalValid =
    Number.isInteger(refreshInterval) &&
    refreshInterval >= 5 &&
    refreshInterval <= 10_080;

  const save = useMutation({
    mutationFn: () => {
      assertBoxesComplete();
      if (existing) {
        // PATCH — password: "" clears; a typed value re-encrypts; omitting the
        // key leaves the stored secret unchanged.
        const body: Parameters<typeof wakeSchedulesApi.updateCalendar>[1] = {
          name: name.trim(),
          kind,
          url: url.trim(),
          username: username.trim() || null,
          enabled,
          refresh_interval_minutes: refreshInterval,
        };
        // Only what the operator changed against the row read when the dialog
        // opened (#4379); a typed or cleared password is never in the row, so
        // it is always sent, and a blank one is kept.
        const changed = changedFields(existing, body);
        if (clearPassword) changed.password = "";
        else if (password) changed.password = password;
        if (Object.keys(changed).length === 0) return Promise.resolve(existing);
        return wakeSchedulesApi.updateCalendar(existing.id, changed);
      }
      const body: WolCalendarCreate = {
        name: name.trim(),
        kind,
        url: url.trim(),
        username: username.trim() || null,
        password: password || null,
        enabled,
        refresh_interval_minutes: refreshInterval,
      };
      return wakeSchedulesApi.createCalendar(body);
    },
    onSuccess: onSaved,
    onError: (e) => setError(formatApiError(e, "Failed to save calendar")),
  });

  const canSave =
    name.trim().length > 0 &&
    urlValid &&
    intervalValid &&
    !mustEnterPassword &&
    !save.isPending;

  return (
    <Modal
      title={existing ? `Edit "${existing.name}"` : "New calendar subscription"}
      onClose={onClose}
    >
      <div className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label htmlFor="wake-schedules-name" className={labelCls}>
              Name
            </label>
            <input
              id="wake-schedules-name"
              className={inputCls}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="School holidays 2026/27"
              autoFocus
            />
          </div>
          <div>
            <label htmlFor="wake-schedules-kind" className={labelCls}>
              Kind
            </label>
            <select
              id="wake-schedules-kind"
              className={inputCls}
              value={kind}
              onChange={(e) => setKind(e.target.value as WolCalendarKind)}
            >
              <option value="ical_url">iCal .ics URL (public feed)</option>
              <option value="caldav">CalDAV (authenticated)</option>
            </select>
          </div>
        </div>

        <div>
          <label htmlFor="wake-schedules-field" className={labelCls}>
            {kind === "caldav" ? "CalDAV URL" : "iCal .ics URL"}
          </label>
          <input
            id="wake-schedules-field"
            className={cn(
              inputCls,
              "font-mono",
              url.trim() &&
                !urlValid &&
                "border-destructive focus:ring-destructive",
            )}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder={
              kind === "caldav"
                ? "https://cloud.example.org/remote.php/dav/calendars/user/holidays/"
                : "https://calendar.google.com/calendar/ical/…/public/basic.ics"
            }
          />
          {url.trim() && !urlValid && (
            <p className="mt-1 text-[11px] text-destructive">
              Must be an http(s):// or webcal(s):// URL.
            </p>
          )}
        </div>

        {kind === "caldav" && (
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="wake-schedules-username" className={labelCls}>
                Username
              </label>
              <input
                id="wake-schedules-username"
                className={inputCls}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="calendar-user"
                autoComplete="off"
              />
            </div>
            <div>
              <label htmlFor="wake-schedules-password" className={labelCls}>
                Password
                {existing?.password_set && (
                  <span className="ml-1 font-normal text-emerald-600 dark:text-emerald-400">
                    · set
                  </span>
                )}
              </label>
              <input
                id="wake-schedules-password"
                type="password"
                className={inputCls}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (e.target.value) setClearPassword(false);
                }}
                placeholder={
                  reask.asks(existing?.password_set)
                    ? reask.placeholder
                    : existing?.password_set
                      ? "Leave blank to keep the stored password"
                      : "App password / token"
                }
                required={mustEnterPassword}
                autoComplete="new-password"
              />
              {reask.asks(existing?.password_set) && (
                <p className="mt-1 text-[11px] text-muted-foreground">
                  {reask.hint} Or clear it below.
                </p>
              )}
              {existing?.password_set && (
                <label className="mt-1 flex items-center gap-1.5 text-[11px] text-muted-foreground">
                  <input
                    type="checkbox"
                    checked={clearPassword}
                    onChange={(e) => {
                      setClearPassword(e.target.checked);
                      if (e.target.checked) setPassword("");
                    }}
                  />
                  Clear the stored password
                </label>
              )}
            </div>
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label
              htmlFor="wake-schedules-refresh-interval-minutes"
              className={labelCls}
            >
              Refresh interval (minutes)
            </label>
            <input
              id="wake-schedules-refresh-interval-minutes"
              type="number"
              min={5}
              max={10080}
              className={cn(
                inputCls,
                !intervalValid && "border-destructive focus:ring-destructive",
              )}
              value={refreshInterval}
              onChange={(e) => setRefreshInterval(Number(e.target.value))}
            />
            {intervalValid ? (
              <p className="mt-1 text-[11px] text-muted-foreground">
                How often the background reconciler re-pulls the feed (5 min – 7
                days). Use “Sync now” after saving for an immediate pull.
              </p>
            ) : (
              <p className="mt-1 text-[11px] text-destructive">
                Must be 5–10080 minutes.
              </p>
            )}
          </div>
          <div className="flex items-end">
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
              />
              Enabled (auto-refreshed on its interval)
            </label>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-600 dark:text-rose-400"
          >
            {error}
          </div>
        )}

        <div className="flex items-center justify-end gap-2 border-t pt-3">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={!canSave}
            onClick={() => {
              setError(null);
              save.mutate();
            }}
            className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {save.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {existing ? "Save changes" : "Create calendar"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ─────────────────────────────────────────────────────────────────────
// Create / edit modal
// ─────────────────────────────────────────────────────────────────────
type ModalTab = "target" | "schedule" | "holiday" | "send" | "verify";

const browserTz = (() => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
})();

function useIanaTimezones(): string[] {
  return useMemo(() => timeZoneSuggestions(), []);
}

/**
 * The form's view of a schedule: exactly what WolScheduleModal seeds its state
 * with, so a null the form shows as a default ([] / "0 7 * * 1-5" / ...) is not
 * read as an operator edit. It seeds the state AND is the baseline the Save
 * diffs against (#4379), so the two cannot drift.
 */
function seedRow(existing: WolSchedule | null) {
  return {
    name: existing?.name ?? "",
    description: existing?.description ?? "",
    enabled: existing?.enabled ?? true,
    mode: existing?.target_selector.mode ?? ("address_tags" as WolSelectorMode),
    tags: existing?.target_selector.tags ?? [],
    subnetIds: existing?.target_selector.subnet_ids ?? [],
    addressIds: existing?.target_selector.address_ids ?? [],
    cron: existing?.schedule_cron ?? "0 7 * * 1-5",
    timezone: existing?.timezone ?? browserTz,
    blackoutDates: existing?.blackout_dates ?? [],
    activeFrom: existing?.active_from ?? "",
    activeUntil: existing?.active_until ?? "",
    calendarId: existing?.calendar_id ?? null,
    calendarMode: existing?.calendar_mode ?? ("none" as WolCalendarMode),
    calendarMatch: existing?.calendar_match ?? "",
    vantage: existing?.vantage ?? ({ kind: "server", id: null } as WolVantage),
    repeatCount: existing?.repeat_count ?? 2,
    repeatIntervalMs: existing?.repeat_interval_ms ?? 150,
    staggerMs: existing?.stagger_ms ?? 40,
    port: existing?.port ?? 9,
    verifyEnabled: existing?.verify_enabled ?? false,
    verifyWaitSeconds: existing?.verify_wait_seconds ?? 60,
    verifyRetries: existing?.verify_retries ?? 1,
    verifyMethod: existing?.verify_method ?? ("auto" as WolVerifyMethod),
    verifyAlertEnabled: existing?.verify_alert_enabled ?? true,
  };
}

type ScheduleForm = ReturnType<typeof seedRow>;

/** The API body for a form state (create body, and the diff's two sides). */
function scheduleBody(f: ScheduleForm): WolScheduleCreate {
  return {
    name: f.name.trim(),
    description: f.description.trim() || null,
    enabled: f.enabled,
    target_selector: {
      mode: f.mode,
      tags: f.tags,
      subnet_ids: f.subnetIds,
      address_ids: f.addressIds,
    },
    schedule_cron: f.cron.trim() || null,
    timezone: f.timezone.trim(),
    blackout_dates: f.blackoutDates,
    active_from: f.activeFrom || null,
    active_until: f.activeUntil || null,
    calendar_id: f.calendarMode === "none" ? null : f.calendarId,
    calendar_mode: f.calendarMode,
    calendar_match: f.calendarMatch.trim() || null,
    vantage: f.vantage,
    repeat_count: f.repeatCount,
    repeat_interval_ms: f.repeatIntervalMs,
    stagger_ms: f.staggerMs,
    port: f.port,
    verify_enabled: f.verifyEnabled,
    verify_wait_seconds: f.verifyWaitSeconds,
    verify_retries: f.verifyRetries,
    verify_method: f.verifyMethod,
    verify_alert_enabled: f.verifyAlertEnabled,
  };
}

export function WolScheduleModal({
  existing,
  onClose,
  onSaved,
}: {
  existing: WolSchedule | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [tab, setTab] = useState<ModalTab>("target");

  // ── form state ──────────────────────────────────────────────────────
  const seed = seedRow(existing);
  const [name, setName] = useState(seed.name);
  const [description, setDescription] = useState(seed.description);
  const [enabled, setEnabled] = useState(seed.enabled);

  const [mode, setMode] = useState<WolSelectorMode>(seed.mode);
  const [tags, setTags] = useState<string[]>(seed.tags);
  const [subnetIds, setSubnetIds] = useState<string[]>(seed.subnetIds);

  const [cron, setCron] = useState(seed.cron);
  const [timezone, setTimezone] = useState(seed.timezone);

  const [blackoutDates, setBlackoutDates] = useState<string[]>(
    seed.blackoutDates,
  );
  const [activeFrom, setActiveFrom] = useState(seed.activeFrom);
  const [activeUntil, setActiveUntil] = useState(seed.activeUntil);

  // Phase 2 — external-calendar gate (layered on top of blackout/term).
  const [calendarId, setCalendarId] = useState<string | null>(seed.calendarId);
  const [calendarMode, setCalendarMode] = useState<WolCalendarMode>(
    seed.calendarMode,
  );
  const [calendarMatch, setCalendarMatch] = useState(seed.calendarMatch);

  const [vantage, setVantage] = useState<WolVantage>(seed.vantage);
  const [repeatCount, setRepeatCount] = useState(seed.repeatCount);
  const [repeatIntervalMs, setRepeatIntervalMs] = useState(
    seed.repeatIntervalMs,
  );
  const [staggerMs, setStaggerMs] = useState(seed.staggerMs);
  const [port, setPort] = useState(seed.port);
  // Router-help only — the vantage's source IP. Never persisted.
  const [senderIp, setSenderIp] = useState("");

  // Phase 3 — post-wake liveness verify + retry.
  const [verifyEnabled, setVerifyEnabled] = useState(seed.verifyEnabled);
  const [verifyWaitSeconds, setVerifyWaitSeconds] = useState(
    seed.verifyWaitSeconds,
  );
  const [verifyRetries, setVerifyRetries] = useState(seed.verifyRetries);
  // Liveness source (#596). New schedules default to `auto`; an existing
  // schedule keeps whatever it stored (pre-#596 rows are all `ping`).
  const [verifyMethod, setVerifyMethod] = useState<WolVerifyMethod>(
    seed.verifyMethod,
  );
  // Per-schedule mute for the wake-failure alert (#596). Defaults on: the alert
  // rule itself is seeded off, so this only matters once an operator enables it.
  const [verifyAlertEnabled, setVerifyAlertEnabled] = useState(
    seed.verifyAlertEnabled,
  );

  const [error, setError] = useState<string | null>(null);
  const ianaList = useIanaTimezones();
  const tzValid = isValidTimeZone(timezone);

  const selector: WolTargetSelector = useMemo(
    () => ({
      mode,
      tags,
      subnet_ids: subnetIds,
      address_ids: seed.addressIds,
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [mode, tags, subnetIds, existing],
  );

  // Live preview of the unsaved selector.
  const hasSelection =
    (mode === "address_tags" || mode === "subnet_tags") && tags.length > 0
      ? true
      : mode === "subnet" && subnetIds.length > 0
        ? true
        : false;
  const previewQ = useQuery({
    queryKey: ["wol-preview", JSON.stringify(selector)],
    queryFn: () =>
      wakeSchedulesApi.previewTargets({ target_selector: selector }),
    enabled: hasSelection,
    staleTime: 15_000,
  });

  // For an edit: whether the schedule's owner, whose rights its scheduled
  // runs use, may wake at all (#6868). The live preview above is the editor's.
  const savedPreviewQ = useQuery({
    queryKey: ["wol-schedule-preview", existing?.id],
    queryFn: () => wakeSchedulesApi.previewScheduleTargets(existing!.id),
    enabled: !!existing,
    staleTime: 60_000,
  });

  const save = useMutation({
    mutationFn: () => {
      assertBoxesComplete();
      const body = scheduleBody({
        name,
        description,
        enabled,
        mode,
        tags,
        subnetIds,
        addressIds: seed.addressIds,
        cron,
        timezone,
        blackoutDates,
        activeFrom,
        activeUntil,
        calendarId,
        calendarMode,
        calendarMatch,
        vantage,
        repeatCount,
        repeatIntervalMs,
        staggerMs,
        port,
        verifyEnabled,
        verifyWaitSeconds,
        verifyRetries,
        verifyMethod,
        verifyAlertEnabled,
      });
      if (!existing) return wakeSchedulesApi.create(body);
      // Only what the operator changed against the row read when the dialog
      // opened (#4379), so a field another client set since is kept. The
      // baseline is the row as the form seeded it, so a null shown as a
      // default is not an edit.
      const changed = changedFields(scheduleBody(seed), body);
      if (Object.keys(changed).length === 0) return Promise.resolve(existing);
      return wakeSchedulesApi.update(existing.id, changed);
    },
    onSuccess: onSaved,
    onError: (e) => setError(formatDialogError(e, "Failed to save schedule")),
  });

  // Send-option ranges mirror the backend schema (schemas.py) so an
  // out-of-range value fails inline instead of as a generic 422 banner.
  const sendErrors = {
    repeatCount:
      Number.isInteger(repeatCount) && repeatCount >= 1 && repeatCount <= 10
        ? null
        : "Must be 1–10.",
    repeatIntervalMs:
      Number.isInteger(repeatIntervalMs) &&
      repeatIntervalMs >= 0 &&
      repeatIntervalMs <= 10_000
        ? null
        : "Must be 0–10000.",
    staggerMs:
      Number.isInteger(staggerMs) && staggerMs >= 0 && staggerMs <= 60_000
        ? null
        : "Must be 0–60000.",
    port:
      Number.isInteger(port) && port >= 1 && port <= 65535
        ? null
        : "Must be 1–65535.",
  };
  const sendValid = Object.values(sendErrors).every((e) => e === null);

  // Post-wake verify ranges mirror the backend schema (verify_wait_seconds
  // 5–3600, verify_retries 0–10). Only enforced when verify is enabled.
  const verifyErrors = {
    verifyWaitSeconds:
      Number.isInteger(verifyWaitSeconds) &&
      verifyWaitSeconds >= 5 &&
      verifyWaitSeconds <= 3600
        ? null
        : "Must be 5–3600.",
    verifyRetries:
      Number.isInteger(verifyRetries) &&
      verifyRetries >= 0 &&
      verifyRetries <= 10
        ? null
        : "Must be 0–10.",
  };
  const verifyValid =
    !verifyEnabled || Object.values(verifyErrors).every((e) => e === null);

  // Calendar gate: a non-'none' mode needs a calendar picked (mirrors the
  // server-side model_validator), and any match regex must compile.
  const calendarMatchError = useMemo(() => {
    const v = calendarMatch.trim();
    if (!v) return null;
    try {
      new RegExp(v);
      return null;
    } catch {
      return "Not a valid regular expression.";
    }
  }, [calendarMatch]);
  const calendarValid =
    (calendarMode === "none" || !!calendarId) && calendarMatchError === null;

  // The API refuses a tag mode with no tags (an empty list would match
  // every host), so the button must not offer that save (#4417). "hosts"
  // has no picker here and the schema accepts it as-is.
  const targetValid = mode === "hosts" || hasSelection;

  const canSave =
    name.trim().length > 0 &&
    targetValid &&
    tzValid &&
    sendValid &&
    verifyValid &&
    calendarValid &&
    !save.isPending;

  return (
    <Modal
      title={existing ? `Edit "${existing.name}"` : "New wake schedule"}
      onClose={onClose}
      wide
    >
      <div className="space-y-4">
        {/* Pinned identity fields above the tabs */}
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label htmlFor="wake-schedules-name-2" className={labelCls}>
              Name
            </label>
            <input
              id="wake-schedules-name-2"
              className={inputCls}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Classroom PCs — morning boot"
              autoFocus
            />
          </div>
          <div>
            <label htmlFor="wake-schedules-description" className={labelCls}>
              Description
            </label>
            <input
              id="wake-schedules-description"
              className={inputCls}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Optional"
            />
          </div>
        </div>

        <ModalTabs<ModalTab>
          tabs={[
            { key: "target", label: "Target" },
            { key: "schedule", label: "Schedule" },
            { key: "holiday", label: "Holiday gate" },
            { key: "send", label: "Send options" },
            { key: "verify", label: "Verify" },
          ]}
          active={tab}
          // A half-typed date would be gone with its tab (#6918).
          onChange={(next) => {
            const unfinished = incompleteBoxMessage();
            if (unfinished) setError(unfinished);
            else setTab(next);
          }}
        />

        {tab === "target" && (
          <TargetStep
            mode={mode}
            setMode={setMode}
            tags={tags}
            setTags={setTags}
            subnetIds={subnetIds}
            setSubnetIds={setSubnetIds}
            preview={previewQ.data}
            previewing={previewQ.isFetching}
            hasSelection={hasSelection}
            editing={!!existing}
            savedPreview={savedPreviewQ.data}
          />
        )}

        {tab === "schedule" && (
          <ScheduleStep
            cron={cron}
            setCron={setCron}
            timezone={timezone}
            setTimezone={setTimezone}
            tzValid={tzValid}
            ianaList={ianaList}
          />
        )}

        {tab === "holiday" && (
          <HolidayStep
            blackoutDates={blackoutDates}
            setBlackoutDates={setBlackoutDates}
            activeFrom={activeFrom}
            setActiveFrom={setActiveFrom}
            activeUntil={activeUntil}
            setActiveUntil={setActiveUntil}
            calendarId={calendarId}
            setCalendarId={setCalendarId}
            calendarMode={calendarMode}
            setCalendarMode={setCalendarMode}
            calendarMatch={calendarMatch}
            setCalendarMatch={setCalendarMatch}
            calendarMatchError={calendarMatchError}
          />
        )}

        {tab === "send" && (
          <SendStep
            vantage={vantage}
            setVantage={setVantage}
            repeatCount={repeatCount}
            setRepeatCount={setRepeatCount}
            repeatIntervalMs={repeatIntervalMs}
            setRepeatIntervalMs={setRepeatIntervalMs}
            staggerMs={staggerMs}
            setStaggerMs={setStaggerMs}
            port={port}
            setPort={setPort}
            senderIp={senderIp}
            setSenderIp={setSenderIp}
            preview={previewQ.data}
            subnetIds={subnetIds}
            mode={mode}
            errors={sendErrors}
          />
        )}

        {tab === "verify" && (
          <VerifyStep
            verifyEnabled={verifyEnabled}
            setVerifyEnabled={setVerifyEnabled}
            verifyWaitSeconds={verifyWaitSeconds}
            setVerifyWaitSeconds={setVerifyWaitSeconds}
            verifyRetries={verifyRetries}
            setVerifyRetries={setVerifyRetries}
            verifyMethod={verifyMethod}
            setVerifyMethod={setVerifyMethod}
            verifyAlertEnabled={verifyAlertEnabled}
            setVerifyAlertEnabled={setVerifyAlertEnabled}
            vantage={vantage}
            errors={verifyErrors}
          />
        )}

        {error && (
          <div
            role="alert"
            className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-600 dark:text-rose-400"
          >
            {error}
          </div>
        )}

        <div className="flex items-center justify-between gap-2 border-t pt-3">
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
            Enabled (swept by the beat task)
          </label>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={!canSave}
              onClick={() => {
                setError(null);
                save.mutate();
              }}
              className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
            >
              {save.isPending && (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              )}
              {existing ? "Save changes" : "Create schedule"}
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
}

// ── Target step ───────────────────────────────────────────────────────
function TargetStep({
  mode,
  setMode,
  tags,
  setTags,
  subnetIds,
  setSubnetIds,
  preview,
  previewing,
  hasSelection,
  editing,
  savedPreview,
}: {
  mode: WolSelectorMode;
  setMode: (m: WolSelectorMode) => void;
  tags: string[];
  setTags: (t: string[]) => void;
  subnetIds: string[];
  setSubnetIds: (s: string[]) => void;
  preview: WolTargetPreview | undefined;
  previewing: boolean;
  hasSelection: boolean;
  editing: boolean;
  savedPreview: WolTargetPreview | undefined;
}) {
  const subnetsQ = useQuery({
    queryKey: ["ipam-subnets-all"],
    queryFn: () => ipamApi.listSubnets(),
    enabled: mode === "subnet",
  });
  const modeInfo = SELECTOR_MODES.find((m) => m.value === mode)!;

  return (
    <div className="space-y-3">
      <div>
        <label htmlFor="wake-schedules-match-hosts" className={labelCls}>
          Match hosts
        </label>
        <select
          id="wake-schedules-match-hosts"
          className={inputCls}
          value={mode}
          onChange={(e) => setMode(e.target.value as WolSelectorMode)}
        >
          {SELECTOR_MODES.map((m) => (
            <option key={m.value} value={m.value}>
              {m.label}
            </option>
          ))}
        </select>
        <p className="mt-1 text-[11px] text-muted-foreground">
          {modeInfo.help}
        </p>
      </div>

      {(mode === "address_tags" || mode === "subnet_tags") && (
        <div>
          <span className={labelCls}>
            Tags (ANDed — <code>key</code> or <code>key:value</code>)
          </span>
          <TagFilterChips value={tags} onChange={setTags} />
        </div>
      )}

      {mode === "subnet" && (
        <div>
          <span id="wake-schedules-subnets" className={labelCls}>
            Subnets
          </span>
          {subnetsQ.isLoading ? (
            <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
          ) : (
            <div
              role="group"
              aria-labelledby="wake-schedules-subnets"
              className="max-h-48 space-y-1 overflow-auto rounded-md border p-2"
            >
              {(subnetsQ.data ?? [])
                .filter((s: Subnet) => (s.kind ?? "unicast") === "unicast")
                .map((s: Subnet) => (
                  <label key={s.id} className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={subnetIds.includes(s.id)}
                      onChange={(e) =>
                        setSubnetIds(
                          e.target.checked
                            ? [...subnetIds, s.id]
                            : subnetIds.filter((x) => x !== s.id),
                        )
                      }
                    />
                    <span className="font-mono">{s.network}</span>
                    {s.name && (
                      <span className="text-muted-foreground">{s.name}</span>
                    )}
                  </label>
                ))}
            </div>
          )}
        </div>
      )}

      {mode === "hosts" && (
        <p className="rounded-md border border-dashed px-3 py-2 text-xs text-muted-foreground">
          Explicit host lists are built from the IPAM tables. Tag your target
          IPs and use “By IP-address tags” for now — direct host picking lands
          in a follow-up.
        </p>
      )}

      {!hasSelection && mode !== "hosts" && (
        <p className="text-xs text-destructive">
          {mode === "subnet"
            ? "Pick at least one subnet."
            : "Pick at least one tag."}
        </p>
      )}

      {/* Live match count */}
      <div className="rounded-md border bg-muted/30 px-3 py-2 text-sm">
        {!hasSelection ? (
          <span className="text-muted-foreground">
            Pick tags or subnets to see the live match count.
          </span>
        ) : previewing ? (
          <span className="inline-flex items-center gap-2 text-muted-foreground">
            <Loader2 className="h-3.5 w-3.5 animate-spin" /> Resolving fleet…
          </span>
        ) : preview?.missing_permission ? (
          <span className="text-amber-600 dark:text-amber-400">
            {(preview.no_permission_count ?? 0) > 0
              ? `${countNoun(preview.no_permission_count ?? 0, "host")} ${
                  preview.no_permission_count === 1 ? "matches" : "match"
                }, but you need write on subnets to wake ${
                  preview.no_permission_count === 1 ? "it" : "them"
                }.`
              : "0 hosts will wake: you need write on subnets to wake any."}{" "}
            {!editing
              ? "You can still create the schedule; its scheduled runs wake nothing until you have that permission."
              : savedPreview &&
                (savedPreview.missing_permission
                  ? "Its scheduled runs use the owner's rights; the owner lacks it, so they wake nothing."
                  : "Its scheduled runs use the owner's rights, and are not affected.")}
          </span>
        ) : preview ? (
          <span>
            <span className="font-medium">{preview.wake_count}</span>{" "}
            {pluralize(preview.wake_count, "host")} will wake
            {preview.mac_less_count > 0 && (
              <span className="text-amber-600 dark:text-amber-400">
                {" "}
                · {preview.mac_less_count} matched but have no known MAC
                (skipped)
              </span>
            )}
            {preview.matched_count === 0 && (
              <span className="text-muted-foreground"> · no matches yet</span>
            )}
          </span>
        ) : (
          <span className="text-muted-foreground">—</span>
        )}
      </div>
    </div>
  );
}

// ── Schedule step ─────────────────────────────────────────────────────
const CUSTOM_CRON = "__custom__";
function ScheduleStep({
  cron,
  setCron,
  timezone,
  setTimezone,
  tzValid,
  ianaList,
}: {
  cron: string;
  setCron: (c: string) => void;
  timezone: string;
  setTimezone: (t: string) => void;
  tzValid: boolean;
  ianaList: string[];
}) {
  const presetMatch = WOL_CRON_PRESETS.find((p) => p.value === cron.trim());
  const selectValue =
    cron.trim() === "" ? "" : presetMatch ? cron.trim() : CUSTOM_CRON;

  return (
    <div className="space-y-3">
      <div>
        <label htmlFor="wake-schedules-recurrence" className={labelCls}>
          Recurrence
        </label>
        <select
          id="wake-schedules-recurrence"
          className={inputCls}
          value={selectValue}
          onChange={(e) => {
            const v = e.target.value;
            if (v === "") setCron("");
            else if (v === CUSTOM_CRON) setCron(cron.trim() || "0 7 * * 1-5");
            else setCron(v);
          }}
        >
          <option value="">Manual only (no automatic wake)</option>
          {WOL_CRON_PRESETS.map((p) => (
            <option key={p.value} value={p.value}>
              {p.label} ({p.value})
            </option>
          ))}
          <option value={CUSTOM_CRON}>Custom cron…</option>
        </select>
      </div>

      <div>
        <label
          htmlFor="wake-schedules-cron-expression-5-field"
          className={labelCls}
        >
          Cron expression (5-field)
        </label>
        <input
          id="wake-schedules-cron-expression-5-field"
          className={cn(inputCls, "font-mono")}
          value={cron}
          onChange={(e) => setCron(e.target.value)}
          placeholder="0 7 * * 1-5"
        />
        <p className="mt-1 text-[11px] text-muted-foreground">
          Interpreted in the timezone below (unlike the UTC-only backup cron),
          so a “07:00 weekdays” wake follows local DST. Empty = manual only.
        </p>
      </div>

      <div>
        <label htmlFor="wake-schedules-timezone-iana" className={labelCls}>
          Timezone (IANA)
        </label>
        <input
          id="wake-schedules-timezone-iana"
          list="wol-iana-timezones"
          className={cn(
            inputCls,
            "font-mono",
            !tzValid && "border-destructive focus:ring-destructive",
          )}
          value={timezone}
          onChange={(e) => setTimezone(e.target.value)}
          placeholder="America/New_York"
        />
        <datalist id="wol-iana-timezones">
          {ianaList.map((n) => (
            <option key={n} value={n} />
          ))}
        </datalist>
        {!tzValid && (
          <p className="mt-1 text-[11px] text-destructive">
            Not a recognised IANA timezone name.
          </p>
        )}
      </div>
    </div>
  );
}

// ── Holiday gate step (built-in blackout/term + external calendar) ─────
function HolidayStep({
  blackoutDates,
  setBlackoutDates,
  activeFrom,
  setActiveFrom,
  activeUntil,
  setActiveUntil,
  calendarId,
  setCalendarId,
  calendarMode,
  setCalendarMode,
  calendarMatch,
  setCalendarMatch,
  calendarMatchError,
}: {
  blackoutDates: string[];
  setBlackoutDates: (d: string[]) => void;
  activeFrom: string;
  setActiveFrom: (d: string) => void;
  activeUntil: string;
  setActiveUntil: (d: string) => void;
  calendarId: string | null;
  setCalendarId: (id: string | null) => void;
  calendarMode: WolCalendarMode;
  setCalendarMode: (m: WolCalendarMode) => void;
  calendarMatch: string;
  setCalendarMatch: (s: string) => void;
  calendarMatchError: string | null;
}) {
  const [draft, setDraft] = useState("");

  const addBlackout = () => {
    const v = draft.trim();
    if (!v || blackoutDates.includes(v)) return;
    setBlackoutDates([...blackoutDates, v].sort());
    setDraft("");
  };

  return (
    <div className="space-y-4">
      <p className="rounded-md border bg-muted/30 px-3 py-2 text-[11px] text-muted-foreground">
        The wake gate has two layers, both evaluated in the schedule’s timezone
        at fire time and both logged with a skip reason (never a silent no-op):
        a <strong>built-in calendar</strong> — specific blackout dates
        (holidays) plus an optional term range — and an{" "}
        <strong>external subscribed calendar</strong> (iCal / CalDAV) that can
        skip on a matching event (holiday feed) or fire only on a matching event
        (term / school-day feed). The external calendar is an{" "}
        <em>additional</em> gate — the blackout/term checks still apply.
      </p>

      <CalendarGateSection
        calendarId={calendarId}
        setCalendarId={setCalendarId}
        calendarMode={calendarMode}
        setCalendarMode={setCalendarMode}
        calendarMatch={calendarMatch}
        setCalendarMatch={setCalendarMatch}
        calendarMatchError={calendarMatchError}
      />

      <div className="border-t pt-3">
        <div className="mb-1 text-xs font-semibold text-muted-foreground">
          Built-in calendar
        </div>
      </div>

      <div>
        <label
          htmlFor="wake-schedules-blackout-dates-holidays"
          className={labelCls}
        >
          Blackout dates (holidays)
        </label>
        <div className="flex items-center gap-2">
          <input
            id="wake-schedules-blackout-dates-holidays"
            type="date"
            className={inputCls}
            value={draft}
            data-unadded={
              draft
                ? `The blackout date ${draft} is not added yet. Press Add beside it, or clear the box.`
                : undefined
            }
            onChange={(e) => setDraft(e.target.value)}
          />
          <button
            type="button"
            onClick={addBlackout}
            disabled={!draft}
            className="shrink-0 rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
          >
            Add
          </button>
        </div>
        {blackoutDates.length > 0 && (
          <div className="mt-2 flex flex-wrap gap-1.5">
            {blackoutDates.map((d) => (
              <span
                key={d}
                className="inline-flex items-center gap-1 rounded-full bg-muted px-2 py-0.5 text-xs font-mono"
              >
                {d}
                <button
                  type="button"
                  onClick={() =>
                    setBlackoutDates(blackoutDates.filter((x) => x !== d))
                  }
                  className="text-muted-foreground hover:text-destructive"
                >
                  ✕
                </button>
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="wake-schedules-term-active-from" className={labelCls}>
            Term active from
          </label>
          <input
            id="wake-schedules-term-active-from"
            type="date"
            className={inputCls}
            value={activeFrom}
            onChange={(e) => setActiveFrom(e.target.value)}
          />
        </div>
        <div>
          <label
            htmlFor="wake-schedules-term-active-until"
            className={labelCls}
          >
            Term active until
          </label>
          <input
            id="wake-schedules-term-active-until"
            type="date"
            className={inputCls}
            value={activeUntil}
            onChange={(e) => setActiveUntil(e.target.value)}
          />
        </div>
      </div>
      <p className="text-[11px] text-muted-foreground">
        Leave the term range empty to run year-round (blackout dates still
        apply). Both bounds are inclusive and evaluated in the schedule’s
        timezone.
      </p>
    </div>
  );
}

// ── Calendar gate section (Phase 2 — external iCal / CalDAV) ───────────
const CALENDAR_MODES: {
  value: WolCalendarMode;
  label: string;
  help: string;
}[] = [
  {
    value: "none",
    label: "No external calendar",
    help: "Only the built-in blackout dates + term range gate the wake.",
  },
  {
    value: "skip_on_event",
    label: "Skip on a matching event (holiday calendar)",
    help: "If the fire date lands on a matching all-day event, the wake is skipped. Point this at a holiday / closure feed.",
  },
  {
    value: "only_on_event",
    label: "Only on a matching event (term / school-day calendar)",
    help: "The wake only fires when the date intersects a matching event. Point this at a term / school-day feed.",
  },
];

function CalendarGateSection({
  calendarId,
  setCalendarId,
  calendarMode,
  setCalendarMode,
  calendarMatch,
  setCalendarMatch,
  calendarMatchError,
}: {
  calendarId: string | null;
  setCalendarId: (id: string | null) => void;
  calendarMode: WolCalendarMode;
  setCalendarMode: (m: WolCalendarMode) => void;
  calendarMatch: string;
  setCalendarMatch: (s: string) => void;
  calendarMatchError: string | null;
}) {
  const calendarsQ = useQuery({
    queryKey: ["wol-calendars"],
    queryFn: () => wakeSchedulesApi.listCalendars(),
  });
  const calendars = calendarsQ.data ?? [];
  const modeInfo = CALENDAR_MODES.find((m) => m.value === calendarMode)!;
  const picked = calendars.find((c) => c.id === calendarId) ?? null;

  // Preview the picked calendar's upcoming events so the operator can confirm
  // "this feed actually marks our holidays / term days".
  const eventsQ = useQuery({
    queryKey: ["wol-calendar-events", calendarId],
    queryFn: () =>
      wakeSchedulesApi.getCalendarEvents(calendarId!, { days: 60, limit: 20 }),
    enabled: calendarMode !== "none" && !!calendarId,
    staleTime: 60_000,
  });

  return (
    <div className="space-y-3">
      <div className="text-xs font-semibold text-muted-foreground">
        External calendar
      </div>

      <div>
        <label htmlFor="wake-schedules-calendar-gate" className={labelCls}>
          Calendar gate
        </label>
        <select
          id="wake-schedules-calendar-gate"
          className={inputCls}
          value={calendarMode}
          onChange={(e) => setCalendarMode(e.target.value as WolCalendarMode)}
        >
          {CALENDAR_MODES.map((m) => (
            <option key={m.value} value={m.value}>
              {m.label}
            </option>
          ))}
        </select>
        <p className="mt-1 text-[11px] text-muted-foreground">
          {modeInfo.help}
        </p>
      </div>

      {calendarMode !== "none" && (
        <>
          <div>
            <label htmlFor="wake-schedules-calendar" className={labelCls}>
              Calendar subscription
            </label>
            {calendarsQ.isLoading ? (
              <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
            ) : calendarsQ.isError ? (
              <p className="rounded-md border border-dashed px-3 py-2 text-[11px]">
                <ListReadError error={calendarsQ.error} what="calendars" />
              </p>
            ) : calendars.length === 0 ? (
              <p className="rounded-md border border-dashed px-3 py-2 text-[11px] text-muted-foreground">
                No calendars subscribed yet. Add one on the{" "}
                <strong>Calendars</strong> tab, then pick it here.
              </p>
            ) : (
              <select
                id="wake-schedules-calendar"
                className={cn(
                  inputCls,
                  !calendarId && "border-destructive focus:ring-destructive",
                )}
                value={calendarId ?? ""}
                onChange={(e) => setCalendarId(e.target.value || null)}
              >
                <option value="">Select a calendar…</option>
                {calendars.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.kind === "caldav" ? "CalDAV" : "iCal"}
                    {c.enabled ? "" : " · disabled"})
                  </option>
                ))}
              </select>
            )}
            {calendars.length > 0 && !calendarId && (
              <p className="mt-1 text-[11px] text-destructive">
                Pick a calendar (required for this gate mode).
              </p>
            )}
            {picked && !picked.enabled && (
              <p className="mt-1 text-[11px] text-amber-600 dark:text-amber-400">
                This calendar is disabled — it will not auto-refresh, so the
                gate uses whatever events were last synced.
              </p>
            )}
          </div>

          <div>
            <label
              htmlFor="wake-schedules-match-filter-optional-regex-on"
              className={labelCls}
            >
              Match filter (optional regex on summary / category)
            </label>
            <input
              id="wake-schedules-match-filter-optional-regex-on"
              className={cn(
                inputCls,
                "font-mono",
                calendarMatchError &&
                  "border-destructive focus:ring-destructive",
              )}
              value={calendarMatch}
              onChange={(e) => setCalendarMatch(e.target.value)}
              placeholder="e.g. holiday|closed  (leave empty to count every event)"
            />
            {calendarMatchError ? (
              <p role="alert" className="mt-1 text-[11px] text-destructive">
                {calendarMatchError}
              </p>
            ) : (
              <p className="mt-1 text-[11px] text-muted-foreground">
                When set, only events whose summary or one of their categories
                matches this regex (case-insensitive) count toward the gate.
              </p>
            )}
          </div>

          {picked && (
            <div className="rounded-md border bg-muted/30 px-3 py-2">
              <div className="mb-1 flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-muted-foreground">
                  Upcoming events (next 60 days)
                </span>
                <StatusChip status={picked.last_sync_status} />
              </div>
              {eventsQ.isLoading ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-muted-foreground" />
              ) : (eventsQ.data ?? []).length === 0 ? (
                <p className="text-[11px] text-muted-foreground">
                  No cached events in the next 60 days. Sync the calendar on the
                  Calendars tab if you expect some.
                </p>
              ) : (
                <ul className="space-y-0.5">
                  {(eventsQ.data ?? []).map((ev) => (
                    <li
                      key={ev.id}
                      className="flex items-baseline justify-between gap-2 text-[11px]"
                    >
                      <span className="truncate">
                        {ev.summary || "(untitled)"}
                        {ev.categories.length > 0 && (
                          <span className="text-muted-foreground">
                            {" "}
                            · {ev.categories.join(", ")}
                          </span>
                        )}
                      </span>
                      <span className="shrink-0 font-mono text-muted-foreground">
                        {formatEventSpan(ev.starts_on, ev.ends_on)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}

// ── Post-wake verify step (Phase 3) ───────────────────────────────────
/** Per-method operator copy for the liveness-source picker (#596). */
const VERIFY_METHOD_HELP: Record<WolVerifyMethod, string> = {
  auto: "Tries ping, then TCP connect, then a post-wake network sighting — stopping at the first one that confirms. Costs a single ping against a host that answers ICMP.",
  ping: "ICMP echo from the control plane. Simple, but a host behind a default Windows firewall answers nothing and reads as down.",
  tcp: "Opens a TCP connection to a few common ports. A refused connection still proves the host is up, so this works where ICMP is blocked.",
  seen: "Sends no traffic. Confirms the host only if something on the platform observed it after the wake fired — an SNMP ARP/FDB poll, a DHCP lease, an nmap or discovery sweep, or the DHCP agent's passive L2 sniffer. Because it never emits packets, it can verify hosts on segments the control plane cannot reach.",
};

function VerifyStep({
  verifyEnabled,
  setVerifyEnabled,
  verifyWaitSeconds,
  setVerifyWaitSeconds,
  verifyRetries,
  setVerifyRetries,
  verifyMethod,
  setVerifyMethod,
  verifyAlertEnabled,
  setVerifyAlertEnabled,
  vantage,
  errors,
}: {
  verifyEnabled: boolean;
  setVerifyEnabled: (b: boolean) => void;
  verifyWaitSeconds: number;
  setVerifyWaitSeconds: (n: number) => void;
  verifyRetries: number;
  setVerifyRetries: (n: number) => void;
  verifyMethod: WolVerifyMethod;
  setVerifyMethod: (m: WolVerifyMethod) => void;
  verifyAlertEnabled: boolean;
  setVerifyAlertEnabled: (b: boolean) => void;
  vantage: WolVantage;
  errors: {
    verifyWaitSeconds: string | null;
    verifyRetries: string | null;
  };
}) {
  // Total probe passes = 1 + verifyRetries (the first probe, then one per
  // retry). Worst-case wall clock ≈ (1 + retries) × wait.
  const totalPasses = 1 + verifyRetries;
  return (
    <div className="space-y-4">
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={verifyEnabled}
          onChange={(e) => setVerifyEnabled(e.target.checked)}
        />
        Verify hosts came up after the wake
      </label>
      <p className="text-[11px] text-muted-foreground">
        After the wake dispatches, a background pass checks each host that was
        sent a magic packet. Hosts that don&apos;t confirm are re-woken up to
        the retry bound. Hosts confirmed by an active probe stamp the IPAM
        &ldquo;last seen&rdquo; timestamp, so the verify doubles as a liveness
        refresh.
      </p>

      <div
        className={cn(
          "grid gap-3 sm:grid-cols-2",
          !verifyEnabled && "pointer-events-none opacity-50",
        )}
      >
        <div className="sm:col-span-2">
          <label htmlFor="wake-schedules-liveness-source" className={labelCls}>
            Liveness source
          </label>
          <select
            id="wake-schedules-liveness-source"
            className={inputCls}
            disabled={!verifyEnabled}
            value={verifyMethod}
            onChange={(e) => setVerifyMethod(e.target.value as WolVerifyMethod)}
          >
            <option value="auto">Auto (ping → TCP → seen on network)</option>
            <option value="ping">Ping (ICMP)</option>
            <option value="tcp">TCP connect</option>
            <option value="seen">Seen on network (passive)</option>
          </select>
          <p className="mt-1 text-[11px] text-muted-foreground">
            {VERIFY_METHOD_HELP[verifyMethod]}
          </p>
          {(verifyMethod === "seen" || verifyMethod === "auto") && (
            <p className="mt-1 text-[11px] text-muted-foreground">
              A sighting only counts if it was recorded{" "}
              <em>after this wake fired</em>, so a stale ARP entry can never
              pass a host that never woke. Note that the read-only integration
              mirrors (UniFi, OPNsense, Proxmox, Tailscale) do not yet record
              last-seen timestamps, so they do not contribute sightings.
            </p>
          )}
        </div>
        <div>
          <label
            htmlFor="wake-schedules-wait-before-probing-seconds"
            className={labelCls}
          >
            Wait before probing (seconds)
          </label>
          <input
            id="wake-schedules-wait-before-probing-seconds"
            type="number"
            min={5}
            max={3600}
            disabled={!verifyEnabled}
            className={cn(
              inputCls,
              errors.verifyWaitSeconds &&
                "border-destructive focus:ring-destructive",
            )}
            value={verifyWaitSeconds}
            onChange={(e) => setVerifyWaitSeconds(Number(e.target.value))}
          />
          {errors.verifyWaitSeconds ? (
            <p className="mt-1 text-[11px] text-destructive">
              {errors.verifyWaitSeconds}
            </p>
          ) : (
            <p className="mt-1 text-[11px] text-muted-foreground">
              Grace for the host to POST + bring up its NIC before the first
              ping (and between retry passes).
            </p>
          )}
        </div>
        <div>
          <label htmlFor="wake-schedules-re-wake-retries" className={labelCls}>
            Re-wake retries
          </label>
          <input
            id="wake-schedules-re-wake-retries"
            type="number"
            min={0}
            max={10}
            disabled={!verifyEnabled}
            className={cn(
              inputCls,
              errors.verifyRetries &&
                "border-destructive focus:ring-destructive",
            )}
            value={verifyRetries}
            onChange={(e) => setVerifyRetries(Number(e.target.value))}
          />
          {errors.verifyRetries ? (
            <p className="mt-1 text-[11px] text-destructive">
              {errors.verifyRetries}
            </p>
          ) : (
            <p className="mt-1 text-[11px] text-muted-foreground">
              Extra wake passes for non-responders. 0 = probe once, never
              re-wake. {totalPasses} probe pass
              {totalPasses === 1 ? "" : "es"} total.
            </p>
          )}
        </div>
      </div>

      <label
        className={cn(
          "flex items-start gap-2 text-sm",
          !verifyEnabled && "pointer-events-none opacity-50",
        )}
      >
        <input
          type="checkbox"
          className="mt-0.5"
          disabled={!verifyEnabled}
          checked={verifyAlertEnabled}
          onChange={(e) => setVerifyAlertEnabled(e.target.checked)}
        />
        <span>
          Alert when a wake fails
          <span className="mt-0.5 block text-[11px] font-normal text-muted-foreground">
            Opens one alert for this schedule (not one per host, and not one per
            run) when a finished run leaves hosts that never came up and they
            are still not visible on the network. Resolves itself once they are
            seen, or after a clean run. Requires the{" "}
            <span className="font-mono">Wake-on-LAN verify failed</span> rule to
            be enabled under Administration → Alerts, where it ships switched
            off.
          </span>
        </span>
      </label>

      {verifyEnabled &&
        vantage.kind === "appliance" &&
        verifyMethod !== "seen" && (
          <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-700 dark:text-amber-300">
            <strong>Active probes run from the server.</strong> The wake is sent
            from a Fleet appliance, but ping and TCP always probe from the
            control-plane server regardless of the wake vantage. If the server
            can&apos;t reach the target segment directly, a live host reads as{" "}
            <span className="font-mono">down</span> (a false negative) — never a
            false wake.{" "}
            {verifyMethod === "auto" ? (
              <>
                Because you picked <span className="font-mono">auto</span>, such
                a host can still be rescued by a{" "}
                <span className="font-mono">seen</span> sighting, which needs no
                route to the segment.
              </>
            ) : (
              <>
                Consider <span className="font-mono">auto</span> or{" "}
                <span className="font-mono">seen</span>, which confirm hosts via
                sightings recorded by other subsystems and need no route to the
                segment.
              </>
            )}
          </div>
        )}
    </div>
  );
}

// ── Send options step ─────────────────────────────────────────────────
function SendStep({
  vantage,
  setVantage,
  repeatCount,
  setRepeatCount,
  repeatIntervalMs,
  setRepeatIntervalMs,
  staggerMs,
  setStaggerMs,
  port,
  setPort,
  senderIp,
  setSenderIp,
  preview,
  subnetIds,
  mode,
  errors,
}: {
  vantage: WolVantage;
  setVantage: (v: WolVantage) => void;
  repeatCount: number;
  setRepeatCount: (n: number) => void;
  repeatIntervalMs: number;
  setRepeatIntervalMs: (n: number) => void;
  staggerMs: number;
  setStaggerMs: (n: number) => void;
  port: number;
  setPort: (n: number) => void;
  senderIp: string;
  setSenderIp: (s: string) => void;
  preview: WolTargetPreview | undefined;
  subnetIds: string[];
  mode: WolSelectorMode;
  errors: {
    repeatCount: string | null;
    repeatIntervalMs: string | null;
    staggerMs: string | null;
    port: string | null;
  };
}) {
  const appliancesQ = useQuery({
    queryKey: ["appliance-approval-list"],
    queryFn: () => applianceApprovalApi.list(),
    refetchInterval: pollUnlessRefused(30_000),
    staleTime: 15_000,
  });
  const onlineAppliances = useMemo(
    () => (appliancesQ.data ?? []).filter(applianceOnline),
    [appliancesQ.data],
  );

  const vantageSelection =
    vantage.kind === "server" ? "server" : (vantage.id ?? "server");

  // Resolve target subnets for the router-help block. We map the preview
  // sample's subnet_id → its CIDR (via the subnet list) and directed
  // broadcast (the sample carries it directly).
  const subnetsQ = useQuery({
    queryKey: ["ipam-subnets-all"],
    queryFn: () => ipamApi.listSubnets(),
    enabled: vantage.kind === "server",
  });
  const targetSubnets = useMemo(() => {
    const byId = new Map<string, Subnet>();
    for (const s of subnetsQ.data ?? []) byId.set(s.id, s);
    const seen = new Map<
      string,
      { cidr: string; name: string; broadcast: string }
    >();
    // From explicit-subnet mode, use the picked ids directly.
    if (mode === "subnet") {
      for (const id of subnetIds) {
        const s = byId.get(id);
        if (s) {
          const parts = ipv4Parts(s.network);
          if (parts)
            seen.set(id, {
              cidr: s.network,
              name: s.name,
              broadcast: parts.broadcast,
            });
        }
      }
    }
    // From the resolved preview sample, group by subnet_id.
    for (const w of preview?.sample ?? []) {
      if (!w.subnet_id || seen.has(w.subnet_id)) continue;
      const s = byId.get(w.subnet_id);
      const cidr = s?.network ?? "";
      if (cidr && !ipv4Parts(cidr)) continue; // skip IPv6
      seen.set(w.subnet_id, {
        cidr,
        name: s?.name ?? "",
        broadcast: w.broadcast,
      });
    }
    return Array.from(seen.values()).filter((x) => !!x.broadcast);
  }, [subnetsQ.data, preview, mode, subnetIds]);

  const showRouterHelp = vantage.kind === "server" && targetSubnets.length > 0;

  return (
    <div className="space-y-4">
      {/* Vantage picker — reuses #533's server-vs-appliance concept */}
      <div>
        <label htmlFor="wake-schedules-send-from-vantage" className={labelCls}>
          Send from (vantage)
        </label>
        <select
          id="wake-schedules-send-from-vantage"
          className={inputCls}
          value={vantageSelection}
          onChange={(e) => {
            const v = e.target.value;
            setVantage(
              v === "server"
                ? { kind: "server", id: null }
                : { kind: "appliance", id: v },
            );
          }}
        >
          <option value="server">Server (control plane broadcast)</option>
          {onlineAppliances.map((a) => (
            <option key={a.id} value={a.id}>
              Appliance · {a.hostname}
            </option>
          ))}
        </select>
        <p className="mt-1 text-[11px] text-muted-foreground">
          {onlineAppliances.length === 0
            ? "No Fleet appliances online — the packet broadcasts from the control-plane server (only reaches segments it can reach directly)."
            : "A magic packet only reaches the L2 segment it is sent on. Pick a Fleet appliance on the target LAN for reliable delivery across an L3 boundary."}
        </p>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="wake-schedules-repeat-count" className={labelCls}>
            Repeat count
          </label>
          <input
            id="wake-schedules-repeat-count"
            type="number"
            min={1}
            max={10}
            className={cn(
              inputCls,
              errors.repeatCount && "border-destructive focus:ring-destructive",
            )}
            value={repeatCount}
            onChange={(e) => setRepeatCount(Number(e.target.value))}
          />
          {errors.repeatCount ? (
            <p className="mt-1 text-[11px] text-destructive">
              {errors.repeatCount}
            </p>
          ) : (
            <p className="mt-1 text-[11px] text-muted-foreground">
              UDP is fire-and-forget; 2–3 improves odds.
            </p>
          )}
        </div>
        <div>
          <label
            htmlFor="wake-schedules-repeat-interval-ms"
            className={labelCls}
          >
            Repeat interval (ms)
          </label>
          <input
            id="wake-schedules-repeat-interval-ms"
            type="number"
            min={0}
            max={10000}
            className={cn(
              inputCls,
              errors.repeatIntervalMs &&
                "border-destructive focus:ring-destructive",
            )}
            value={repeatIntervalMs}
            onChange={(e) => setRepeatIntervalMs(Number(e.target.value))}
          />
          {errors.repeatIntervalMs && (
            <p className="mt-1 text-[11px] text-destructive">
              {errors.repeatIntervalMs}
            </p>
          )}
        </div>
        <div>
          <label
            htmlFor="wake-schedules-stagger-between-hosts-ms"
            className={labelCls}
          >
            Stagger between hosts (ms)
          </label>
          <input
            id="wake-schedules-stagger-between-hosts-ms"
            type="number"
            min={0}
            max={60000}
            className={cn(
              inputCls,
              errors.staggerMs && "border-destructive focus:ring-destructive",
            )}
            value={staggerMs}
            onChange={(e) => setStaggerMs(Number(e.target.value))}
          />
          {errors.staggerMs && (
            <p className="mt-1 text-[11px] text-destructive">
              {errors.staggerMs}
            </p>
          )}
        </div>
        <div>
          <label htmlFor="wake-schedules-wol-port" className={labelCls}>
            WoL port
          </label>
          <input
            id="wake-schedules-wol-port"
            type="number"
            min={1}
            max={65535}
            className={cn(
              inputCls,
              errors.port && "border-destructive focus:ring-destructive",
            )}
            value={port}
            onChange={(e) => setPort(Number(e.target.value))}
          />
          {errors.port ? (
            <p className="mt-1 text-[11px] text-destructive">{errors.port}</p>
          ) : (
            <p className="mt-1 text-[11px] text-muted-foreground">
              Usually 9 (some stacks use 7).
            </p>
          )}
        </div>
      </div>

      <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-700 dark:text-amber-300">
        <strong>Stagger large fleets.</strong> Waking hundreds of PCs in the
        same second is a power-inrush event <em>and</em> a DHCP / PXE thundering
        herd — especially with FOG re-imaging where every host PXE-boots at
        once.{" "}
        {preview && preview.wake_count > 50 && (
          <span>
            This target resolves to {countNoun(preview.wake_count, "host")} — a{" "}
            {staggerMs}ms stagger spreads the wake over ~
            {Math.round((preview.wake_count * staggerMs) / 1000)}s.
          </span>
        )}
        {preview && preview.suggested_stagger_ms > 0 && staggerMs === 0 && (
          <span className="mt-1 block">
            Leaving stagger at <strong>0</strong> auto-ramps this fleet — the
            server will apply <strong>~{preview.suggested_stagger_ms}ms</strong>{" "}
            between hosts.{" "}
            <button
              type="button"
              className="underline underline-offset-2 hover:opacity-80"
              onClick={() => setStaggerMs(preview.suggested_stagger_ms)}
            >
              Set {preview.suggested_stagger_ms}ms
            </button>
          </span>
        )}
        {preview &&
          preview.suggested_stagger_ms > 0 &&
          staggerMs > 0 &&
          staggerMs < preview.suggested_stagger_ms && (
            <span className="mt-1 block">
              For {countNoun(preview.wake_count, "host")} we suggest at least{" "}
              <strong>~{preview.suggested_stagger_ms}ms</strong> between hosts.{" "}
              <button
                type="button"
                className="underline underline-offset-2 hover:opacity-80"
                onClick={() => setStaggerMs(preview.suggested_stagger_ms)}
              >
                Use {preview.suggested_stagger_ms}ms
              </button>
            </span>
          )}
      </div>

      {showRouterHelp && (
        <RouterSetupHelp
          senderIp={senderIp}
          setSenderIp={setSenderIp}
          port={port}
          subnets={targetSubnets}
        />
      )}
    </div>
  );
}

// ── Router setup help (server-vantage + remote/L3 target only) ─────────
// Directed-broadcast forwarding is disabled by default on virtually all
// modern gear (smurf-amplification vector), so a server-vantage wake
// across an L3 boundary silently fails until the operator scopes it open
// to just our sender. The appliance vantage needs NONE of this.
function RouterSetupHelp({
  senderIp,
  setSenderIp,
  port,
  subnets,
}: {
  senderIp: string;
  setSenderIp: (s: string) => void;
  port: number;
  subnets: { cidr: string; name: string; broadcast: string }[];
}) {
  const [open, setOpen] = useState(false);
  const [subnetIdx, setSubnetIdx] = useState(0);
  const sub = subnets[Math.min(subnetIdx, subnets.length - 1)] ?? subnets[0];
  const parts = ipv4Parts(sub.cidr);

  const sender = senderIp.trim() || "<sender-ip>";
  const cidr = sub.cidr || "<target-cidr>";
  const netwild =
    parts && sub.cidr
      ? `${parts.network} ${parts.wildcard}`
      : "<network> <wildcard>";
  const network = parts?.network ?? "<network>";
  const wildcard = parts?.wildcard ?? "<wildcard>";
  const bcast = sub.broadcast || "<target-directed-broadcast>";
  const p = String(port || 9);

  const snippets: { vendor: string; code: string; note?: string }[] = [
    {
      vendor: "Cisco IOS / IOS-XE",
      code: `access-list 110 permit udp host ${sender} ${netwild} eq ${p}
!
interface Vlan10
 ip directed-broadcast 110`,
      note: `The ACL scopes directed-broadcast forwarding to only ${sender} → ${cidr}, so it is not left open as a smurf reflector.`,
    },
    {
      vendor: "Juniper Junos",
      code: `firewall {
    family inet {
        filter WOL-ONLY {
            term permit-wol {
                from {
                    source-address {
                        ${sender}/32;
                    }
                    destination-address {
                        ${bcast}/32;
                    }
                    protocol udp;
                    destination-port [ 7 ${p} ];
                }
                then accept;
            }
            term default {
                then accept;   # or your normal policy
            }
        }
    }
}`,
      note: "Junos also needs the receiving IRB / interface to allow the directed broadcast — apply this filter alongside that.",
    },
    {
      vendor: "Arista EOS",
      code: `ip access-list WOL-DIRECTED-BCAST
   permit udp host ${sender} ${netwild} eq ${p}
!
interface Vlan10
   ip directed-broadcast WOL-DIRECTED-BCAST`,
      note: "IOS-like: the ACL pins the single sender so the interface only forwards our directed broadcast.",
    },
    {
      vendor: "MikroTik RouterOS 7",
      code: `/ip firewall filter
add chain=forward action=accept protocol=udp \\
    src-address=${sender} dst-address=${bcast} \\
    dst-port=${p} comment="WOL directed broadcast"`,
      note: "Scope the rule to the single sender + the subnet's directed-broadcast address; never src-address=0.0.0.0/0.",
    },
    {
      vendor: "VyOS / EdgeOS",
      code: `set firewall name WOL-ONLY rule 10 action accept
set firewall name WOL-ONLY rule 10 protocol udp
set firewall name WOL-ONLY rule 10 source address ${sender}
set firewall name WOL-ONLY rule 10 destination address ${bcast}
set firewall name WOL-ONLY rule 10 destination port ${p}
set interfaces ethernet eth0 ip enable-directed-broadcast`,
      note: "EdgeOS / VyOS forward subnet-directed broadcasts only when enable-directed-broadcast is set on the egress interface — keep the firewall rule pinned to our sender.",
    },
    {
      vendor: "pfSense / OPNsense",
      code: `# Firewall → Rules → (transit interface)
#   Action:      Pass
#   Protocol:    UDP
#   Source:      ${sender}
#   Destination: ${bcast}/32
#   Dest port:   ${p}`,
      note: "FreeBSD/pf does not forward subnet-directed broadcasts by default. Prefer a Fleet appliance on the target segment; the pass rule only helps where directed-broadcast forwarding is otherwise enabled.",
    },
  ];

  return (
    <div className="rounded-md border">
      <button
        type="button"
        onClick={() => setOpen(!open)}
        className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm font-medium"
      >
        {open ? (
          <ChevronDown className="h-4 w-4" />
        ) : (
          <ChevronRight className="h-4 w-4" />
        )}
        Router setup help — server vantage across an L3 boundary
      </button>

      {open && (
        <div className="space-y-3 border-t px-3 py-3">
          <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-[11px] text-emerald-700 dark:text-emerald-300">
            <strong>The appliance vantage needs none of this.</strong> Enabling
            directed broadcast is a security downgrade — steer to a Fleet
            appliance on the target segment first, where the packet is broadcast
            locally and no router change is required. Only use the snippets
            below when no on-segment appliance is available. When you do, always
            pin the ACL / filter to our single sender host — never{" "}
            <code>any</code> — so the router is not left as a smurf reflector.
          </div>

          <div className="grid gap-2 sm:grid-cols-2">
            <div>
              <label
                htmlFor="wake-schedules-sender-ip-this-vantage"
                className={labelCls}
              >
                Sender IP (this vantage)
              </label>
              <input
                id="wake-schedules-sender-ip-this-vantage"
                className={cn(inputCls, "font-mono")}
                value={senderIp}
                onChange={(e) => setSenderIp(e.target.value)}
                placeholder="10.0.0.5"
              />
            </div>
            {subnets.length > 1 && (
              <div>
                <label
                  htmlFor="wake-schedules-target-subnet"
                  className={labelCls}
                >
                  Target subnet
                </label>
                <select
                  id="wake-schedules-target-subnet"
                  className={inputCls}
                  value={subnetIdx}
                  onChange={(e) => setSubnetIdx(Number(e.target.value))}
                >
                  {subnets.map((s, i) => (
                    <option key={s.cidr + i} value={i}>
                      {s.cidr} {s.name ? `(${s.name})` : ""}
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>

          <div className="rounded-md border bg-muted/30 px-3 py-2 text-[11px] font-mono">
            sender {sender} · target {cidr} · directed-broadcast {bcast} · port{" "}
            {p}
            {parts && (
              <>
                {" "}
                · network {network} · wildcard {wildcard}
              </>
            )}
          </div>

          {snippets.map((s) => (
            <RouterSnippet key={s.vendor} {...s} />
          ))}
        </div>
      )}
    </div>
  );
}

function RouterSnippet({
  vendor,
  code,
  note,
}: {
  vendor: string;
  code: string;
  note?: string;
}) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    void copyOrAlert(code).then((ok) => {
      if (!ok) return;
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  };
  return (
    <div className="rounded-md border">
      <div className="flex items-center justify-between border-b bg-muted/40 px-3 py-1.5">
        <span className="text-xs font-semibold">{vendor}</span>
        <button
          type="button"
          onClick={copy}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-muted-foreground hover:bg-muted hover:text-foreground"
        >
          {copied ? (
            <>
              <ClipboardCheck className="h-3.5 w-3.5" /> Copied
            </>
          ) : (
            <>
              <Clipboard className="h-3.5 w-3.5" /> Copy
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto px-3 py-2 text-[11px] leading-relaxed">
        <code>{code}</code>
      </pre>
      {note && (
        <p className="border-t px-3 py-1.5 text-[11px] text-muted-foreground">
          {note}
        </p>
      )}
    </div>
  );
}
