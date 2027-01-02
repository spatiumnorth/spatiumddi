import { useEffect, useId, useRef, useState } from "react";
import { ListInput } from "@/components/ui/list-input";
import { useInRouterContext, useLocation } from "react-router-dom";
import { ListReadError } from "@/components/ui/list-read-error";
import { UpdateCheckError } from "@/components/UpdateCheckError";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  settingsApi,
  authApi,
  formatApiError,
  type OUITaskStatus,
  type PlatformSettings,
  versionApi,
} from "@/lib/api";
import { ResizablePane, useFoldingPane } from "@/components/ui/resizable-pane";
import {
  AlertCircle,
  ArrowRight,
  ArrowLeftRight,
  CheckCircle2,
  Loader2,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { Modal } from "@/components/ui/modal";
import { Toggle } from "@/components/ui/toggle";
import { AuditForwardTargets } from "@/components/AuditForwardTargets";
import { InfluxDBTargets } from "@/components/InfluxDBTargets";
import { TldRegistrySection } from "@/components/TldRegistrySection";
import { IconDefaultsSection } from "@/components/icons/IconDefaultsSection";
import { AgentBootstrapKeysSection } from "@/components/AgentBootstrapKeysSection";
import { BrandLogo } from "@/components/BrandLogo";
import { usePublicSettings } from "@/hooks/usePublicSettings";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import { useTenantUser } from "@/hooks/useTenantUser";
import { PERMISSIONS_UNREADABLE, usePermissions } from "@/hooks/usePermissions";
import { FormError } from "@/components/ui/form-error";

const OUI_SOURCE_URL = "https://standards-oui.ieee.org/oui/oui.csv";

/** One-click colour pairs for the environment banner (#887). These are the
 *  four environments people actually label, in the colours they expect. */
const ENV_BANNER_PRESETS: {
  label: string;
  bg: string;
  fg: string;
}[] = [
  { label: "Dev", bg: "#b91c1c", fg: "#ffffff" },
  { label: "Test", bg: "#b45309", fg: "#ffffff" },
  { label: "Staging", bg: "#6d28d9", fg: "#ffffff" },
  { label: "Prod", bg: "#15803d", fg: "#ffffff" },
];

/** WCAG 2.x relative luminance → contrast ratio, so the UI can warn before
 *  an operator ships a banner nobody can read. Not a hard block: some
 *  houses have brand colours that fail and still want them. */
function contrastRatio(a: string, b: string): number {
  const luminance = (hex: string): number => {
    const m = /^#([0-9a-fA-F]{6})$/.exec(hex.trim());
    if (!m) return 0;
    const n = parseInt(m[1], 16);
    const channels = [(n >> 16) & 255, (n >> 8) & 255, n & 255].map((v) => {
      const c = v / 255;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
  };
  const la = luminance(a);
  const lb = luminance(b);
  const [hi, lo] = la > lb ? [la, lb] : [lb, la];
  return (hi + 0.05) / (lo + 0.05);
}

// Mirrors BRANDING_ASSET_MAX_BYTES in the API's settings router.
const LOGO_MAX_BYTES = 512 * 1024;
const LOGO_TOO_LARGE = `Logo must be ${LOGO_MAX_BYTES / 1024} KB or smaller`;

// Form controls a Field may wrap. A switch is a button, so it is listed
// explicitly; other buttons are actions, not settings, and are left alone.
const FIELD_CONTROLS =
  'input:not([type="hidden"]), select, textarea, [role="switch"]';

/** Does this control already have a name from somewhere other than the
 *  Field's own label? (aria-label, aria-labelledby, an associated <label>,
 *  or a title on a switch, which Toggle has always used as its name.) */
function hasOwnName(el: Element): boolean {
  if (el.getAttribute("aria-label") || el.getAttribute("aria-labelledby"))
    return true;
  const labels = (el as HTMLInputElement).labels;
  return !!labels && labels.length > 0;
}

function Field({
  label,
  description,
  children,
}: {
  label: string;
  description?: string;
  children: React.ReactNode;
}) {
  // One place names every control a Settings row edits (#2952): the visible
  // label is tied to the control by aria-labelledby, so a caller cannot
  // forget to and a screen reader reads "Minimum length", not just "12".
  const labelId = useId();
  const controlsRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    controlsRef.current?.querySelectorAll(FIELD_CONTROLS).forEach((el) => {
      if (!hasOwnName(el)) el.setAttribute("aria-labelledby", labelId);
    });
  });
  return (
    <div className="flex flex-col gap-2 py-3 md:flex-row md:items-center md:justify-between md:gap-8">
      <div>
        <div id={labelId} className="text-sm font-medium">
          {label}
        </div>
        {description && (
          <div className="text-xs text-muted-foreground">{description}</div>
        )}
      </div>
      <div
        ref={controlsRef}
        className="flex-shrink-0 max-md:max-w-full max-md:[&_input]:max-w-full max-md:[&_select]:max-w-full"
      >
        {children}
      </div>
    </div>
  );
}

/** Under the text box of a banner that is on and has nothing to show (#6592). */
function BannerNeedsText({ children }: { children: React.ReactNode }) {
  return (
    <p role="status" className="text-xs text-amber-600 dark:text-amber-400">
      {children}
    </p>
  );
}

type SectionId =
  | "branding"
  | "data-retention"
  | "dns"
  | "dns-auto-sync"
  | "reverse-dns"
  | "dns-pull-from-server"
  | "dns-delegation"
  | "dns-tld-registry"
  | "icons"
  | "dhcp"
  | "dhcp-lease-sync"
  | "audit-forward"
  | "ip-allocation"
  | "oui-lookup"
  | "device-profiling"
  | "network-asn"
  | "network-domains"
  | "network-vrf"
  | "ai-digest"
  | "influxdb-export"
  | "password-policy"
  | "account-lockout"
  | "agent-bootstrap-keys"
  | "maintenance-mode"
  | "session"
  | "subnet-tree"
  | "updates"
  | "utilization";

type SectionGroup =
  | "Application"
  | "Security"
  | "IPAM"
  | "DNS"
  | "DHCP"
  | "Network"
  | "Metrics"
  | "AI";

interface SectionDef {
  id: SectionId;
  title: string;
  description: string;
  /** Sidebar grouping — separator + label rendered between groups. */
  group: SectionGroup;
  /** Search keywords (lowercased) so the section sidebar filter can match deeper terms. */
  keywords: string[];
  /** Feature module the section belongs to. Hidden while it is off (#2130). */
  module?: string;
}

// Group display order. Within each group, entries render in the order
// they appear in SECTIONS below (alphabetical by title).
const GROUP_ORDER: SectionGroup[] = [
  "Application",
  "Security",
  "IPAM",
  "DNS",
  "DHCP",
  "Network",
  "Metrics",
  // "AI" was missing here while an "ai-digest" section declared it, so
  // that section rendered only when the sidebar filter was non-empty.
  "AI",
];

// Which PlatformSettings keys each section owns — drives the per-section
// "Reset to defaults" button so it only overwrites that section's fields.
const SECTION_FIELDS: Record<SectionId, (keyof PlatformSettings)[]> = {
  branding: [
    "app_title",
    "app_base_url",
    "login_banner_enabled",
    "login_banner_title",
    "login_banner_text",
    "login_banner_require_ack",
    "env_banner_enabled",
    "env_banner_text",
    "env_banner_bg",
    "env_banner_fg",
    "env_banner_position",
  ],
  "data-retention": [
    "log_retention_hours",
    "metric_retention_days",
    "dhcp_lease_history_retention_days",
    "soft_delete_purge_days",
    "pcap_retention_days",
    "appliance_revoked_retention_days",
    "e911_resolution_log_retention_days",
    "e911_lookup_log_budget_per_minute",
  ],
  dns: [
    "dns_default_ttl",
    "dns_default_zone_type",
    "dns_default_dnssec_validation",
    "dns_recursive_by_default",
  ],
  "dns-auto-sync": [
    "dns_auto_sync_enabled",
    "dns_auto_sync_interval_minutes",
    "dns_auto_sync_delete_stale",
  ],
  "reverse-dns": [
    "reverse_dns_enabled",
    "reverse_dns_interval_minutes",
    "reverse_dns_resolvers",
  ],
  "dns-pull-from-server": [
    "dns_pull_from_server_enabled",
    "dns_pull_from_server_interval_minutes",
  ],
  "dns-delegation": [
    "dns_delegation_check_enabled",
    "dns_delegation_public_lookup_enabled",
  ],
  // Managed through the dedicated TldRegistrySection component — the list
  // is its own singleton row with its own refresh endpoint, not a
  // PlatformSettings column, so the singleton Save button owns nothing here.
  "dns-tld-registry": [],
  // Managed through the dedicated IconDefaultsSection (the mappings are rows
  // of their own, #5022), so the singleton Save button owns nothing here.
  icons: [],
  dhcp: [
    "dhcp_default_dns_servers",
    "dhcp_default_domain_name",
    "dhcp_default_domain_search",
    "dhcp_default_ntp_servers",
    "dhcp_default_lease_time",
  ],
  "dhcp-lease-sync": [
    "dhcp_pull_leases_enabled",
    "dhcp_pull_leases_interval_seconds",
    "dhcp_health_interval_seconds",
    "dhcp_mac_blocks_sync_interval_seconds",
  ],
  // Managed through the dedicated AuditForwardTargets component, not
  // the flat settings form. Legacy flat columns stay on
  // PlatformSettings for one release as a fallback (see audit_forward
  // service); they're intentionally not listed here so the singleton
  // Save button doesn't hit them.
  "audit-forward": [],
  // Managed through the dedicated InfluxDBTargets component — the
  // targets are their own rows, not PlatformSettings columns, so the
  // singleton Save button owns nothing here.
  "influxdb-export": [],
  "ip-allocation": ["ip_allocation_strategy"],
  "oui-lookup": ["oui_lookup_enabled", "oui_update_interval_hours"],
  "device-profiling": ["fingerbank_api_key"],
  "network-asn": [
    "asn_whois_interval_hours",
    "rpki_roa_source",
    "rpki_roa_refresh_interval_hours",
  ],
  "network-domains": ["domain_whois_interval_hours"],
  "network-vrf": ["vrf_strict_rd_validation"],
  "ai-digest": ["ai_daily_digest_enabled"],
  "password-policy": [
    "password_min_length",
    "password_require_uppercase",
    "password_require_lowercase",
    "password_require_digit",
    "password_require_symbol",
    "password_history_count",
    "password_max_age_days",
  ],
  "account-lockout": [
    "lockout_threshold",
    "lockout_duration_minutes",
    "lockout_reset_minutes",
  ],
  // Agent bootstrap keys aren't PlatformSettings columns — they're env
  // vars on the api container. The reveal section drives no
  // "Reset to defaults" button, so this key just exists for the
  // type-completeness check.
  "agent-bootstrap-keys": [],
  "maintenance-mode": ["maintenance_mode_enabled", "maintenance_message"],
  session: ["session_timeout_minutes", "auto_logout_minutes"],
  "subnet-tree": ["subnet_tree_default_expanded_depth"],
  updates: ["github_release_check_enabled"],
  utilization: [
    "utilization_warn_threshold",
    "utilization_critical_threshold",
    "utilization_max_prefix_ipv4",
    "utilization_max_prefix_ipv6",
  ],
};

/** Three-tier horizontal flow with one arrow highlighted to indicate which
 *  boundary this particular reconciliation job crosses. */
function LayerDiagram({
  highlight,
}: {
  highlight: "ipam-to-db" | "db-to-server";
}) {
  const pill =
    "rounded-md border bg-background px-3 py-1.5 text-xs font-medium whitespace-nowrap";
  const arrowIdle = "h-4 w-4 text-muted-foreground/50";
  const arrowActive = "h-4 w-4 text-primary";
  return (
    <div className="flex items-center gap-2 rounded-md border border-dashed bg-muted/30 px-3 py-2 text-xs">
      <span className={pill}>IPAM</span>
      <ArrowRight
        className={highlight === "ipam-to-db" ? arrowActive : arrowIdle}
      />
      <span className={pill}>SpatiumDDI DNS</span>
      <ArrowLeftRight
        className={highlight === "db-to-server" ? arrowActive : arrowIdle}
      />
      <span className={pill}>Windows / BIND9</span>
    </div>
  );
}

function OUIRefreshModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  // ``null`` = we haven't POSTed yet; kicked by the button below.
  const [taskId, setTaskId] = useState<string | null>(null);
  const [startedAt] = useState<number>(() => Date.now());
  const [hardError, setHardError] = useState<string | null>(null);
  // Poll the status endpoint until the task reaches a terminal state.
  // PENDING vs STARTED aren't distinguishable up-front so we keep
  // polling every 2s and stop as soon as ``ready`` flips true.
  const { data: taskStatus, error: pollError } = useQuery<OUITaskStatus>({
    queryKey: ["oui-refresh-task", taskId],
    queryFn: () => settingsApi.getOUIRefreshStatus(taskId!),
    enabled: !!taskId && !hardError,
    refetchInterval: (q) => (q.state.data?.ready || hardError ? false : 2000),
  });
  const terminal =
    taskStatus?.state === "SUCCESS" || taskStatus?.state === "FAILURE";
  // Kick the refresh on mount. Separate effect so we can bail out
  // cleanly if the feature's been disabled behind our back.
  useEffect(() => {
    let cancelled = false;
    settingsApi
      .refreshOUI()
      .then((res) => {
        if (cancelled) return;
        if (res.status === "disabled") {
          setHardError(
            "OUI lookup is disabled. Enable the toggle + Save first, then try again.",
          );
          return;
        }
        if (res.task_id) setTaskId(res.task_id);
      })
      .catch(() =>
        setHardError("Could not queue the refresh — check API logs."),
      );
    return () => {
      cancelled = true;
    };
  }, []);
  // When the task finishes, invalidate the status query so the outer
  // "Last Updated" + "Vendor Count" rows pick up the new numbers.
  useEffect(() => {
    if (terminal) qc.invalidateQueries({ queryKey: ["oui-status"] });
  }, [terminal, qc]);
  const elapsed = Math.max(0, Math.floor((Date.now() - startedAt) / 1000));
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (terminal || hardError) return;
    const id = setInterval(() => setTick((t) => t + 1), 1000);
    return () => clearInterval(id);
  }, [terminal, hardError]);
  // Reading ``tick`` so ESLint + the compiler know the interval side-effect
  // matters for re-rendering the elapsed-seconds counter.
  void tick;

  const result = taskStatus?.result ?? null;
  const counters =
    taskStatus?.state === "SUCCESS" && result?.status === "ran"
      ? [
          { label: "Total", value: result.total ?? 0 },
          { label: "Added", value: result.added ?? 0 },
          { label: "Updated", value: result.updated ?? 0 },
          { label: "Removed", value: result.removed ?? 0 },
          { label: "Unchanged", value: result.unchanged ?? 0 },
        ]
      : null;

  let stageIcon: React.ReactNode;
  let stageText: string;
  let stageClass: string;
  if (hardError) {
    stageIcon = <AlertCircle className="h-5 w-5" />;
    stageText = hardError;
    stageClass = "text-destructive";
  } else if (!taskStatus && pollError) {
    // The poll keeps trying every 2 s, but "Queued" over a read that failed
    // says the worker has not picked the task up, which nothing knows.
    stageIcon = <AlertCircle className="h-5 w-5" />;
    stageText = `Couldn't read the refresh's progress: ${formatApiError(pollError, "the request failed")}`;
    stageClass = "text-destructive";
  } else if (!taskStatus || !taskStatus.ready) {
    stageIcon = <Loader2 className="h-5 w-5 animate-spin" />;
    stageText =
      taskStatus?.state === "STARTED"
        ? "Fetching the IEEE CSV + applying diff…"
        : "Queued — waiting for the worker to pick up the task…";
    stageClass = "text-muted-foreground";
  } else if (taskStatus.state === "SUCCESS") {
    if (result?.status === "ran") {
      stageIcon = <CheckCircle2 className="h-5 w-5" />;
      stageText = `Refresh complete in ${elapsed}s.`;
      stageClass = "text-emerald-600 dark:text-emerald-400";
    } else if (result?.status === "skipped") {
      stageIcon = <AlertCircle className="h-5 w-5" />;
      stageText = `Skipped — interval not elapsed (${Math.ceil((result.wait_seconds as number | undefined) ?? 0)}s remaining).`;
      stageClass = "text-muted-foreground";
    } else if (result?.status === "error") {
      stageIcon = <AlertCircle className="h-5 w-5" />;
      stageText = `Refresh failed: ${result.reason ?? "unknown"}${result.detail ? ` — ${result.detail}` : ""}`;
      stageClass = "text-destructive";
    } else {
      stageIcon = <AlertCircle className="h-5 w-5" />;
      stageText = `Disabled — ${result?.status ?? "unknown state"}`;
      stageClass = "text-muted-foreground";
    }
  } else {
    stageIcon = <AlertCircle className="h-5 w-5" />;
    stageText = taskStatus.error ?? "Refresh failed.";
    stageClass = "text-destructive";
  }

  return (
    <Modal title="Refresh OUI Vendor Database" onClose={onClose}>
      <div className="space-y-4 text-sm">
        <div className="rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
          Source:{" "}
          <a
            href={OUI_SOURCE_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="font-mono underline decoration-dotted underline-offset-2 hover:text-foreground"
          >
            {OUI_SOURCE_URL}
          </a>
        </div>

        <div className={cn("flex items-start gap-3", stageClass)}>
          <div className="mt-0.5">{stageIcon}</div>
          <div className="flex-1">
            <div className="font-medium">{stageText}</div>
            {!terminal && !hardError && (
              <div className="mt-1 text-xs text-muted-foreground">
                Elapsed: {elapsed}s (cold fetches can take 30–90s)
              </div>
            )}
            {taskId && (
              <div className="mt-1 font-mono text-[10px] text-muted-foreground/70">
                task {taskId}
              </div>
            )}
          </div>
        </div>

        {counters && (
          <div className="grid grid-cols-5 gap-2 rounded-md border bg-muted/20 p-3">
            {counters.map((c) => (
              <div key={c.label} className="text-center">
                <div className="text-lg font-semibold tabular-nums">
                  {c.value.toLocaleString()}
                </div>
                <div className="text-[10px] uppercase tracking-wider text-muted-foreground">
                  {c.label}
                </div>
              </div>
            ))}
          </div>
        )}

        <div className="flex justify-end">
          <button
            onClick={onClose}
            disabled={!terminal && !hardError}
            className="rounded-md bg-primary px-4 py-1.5 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-40"
          >
            {terminal || hardError ? "Close" : "Please wait…"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// #2273 — every window a prune task reads (hourly for log_retention_hours and appliance_revoked_retention_days, daily for the rest). Ranges mirror the
// server-side limits in ``SettingsUpdate``; the API rejects anything outside
// them with a 422. ``offAtZero`` rows treat 0 as "never delete".
type RetentionKey =
  | "soft_delete_purge_days"
  | "dhcp_lease_history_retention_days"
  | "pcap_retention_days"
  | "appliance_revoked_retention_days"
  | "metric_retention_days"
  | "log_retention_hours"
  | "e911_resolution_log_retention_days"
  | "e911_lookup_log_budget_per_minute";

const RETENTION_ROWS: {
  key: RetentionKey;
  label: string;
  description: string;
  unit: "days" | "hours" | "lookups / min";
  min: number;
  max: number;
  fallback: number;
}[] = [
  {
    key: "log_retention_hours",
    label: "DNS query & DHCP activity logs",
    description:
      "Agent-shipped query and activity log rows. 1–168 hours. Capped at a week: the hourly prune is one DELETE, and a longer window makes it larger. Ship to Loki or a SIEM for longer history.",
    unit: "hours",
    min: 1,
    max: 168,
    fallback: 24,
  },
  {
    key: "metric_retention_days",
    label: "DNS & DHCP metrics",
    description:
      "Per-server metric samples behind the dashboard charts. 1–365 days. InfluxDB export can only backfill what is still inside this window.",
    unit: "days",
    min: 1,
    max: 365,
    fallback: 7,
  },
  {
    key: "dhcp_lease_history_retention_days",
    label: "DHCP lease history",
    description:
      "Expired and released lease records. 0–3650 days; 0 keeps them forever.",
    unit: "days",
    min: 0,
    max: 3650,
    fallback: 90,
  },
  {
    key: "soft_delete_purge_days",
    label: "Trash",
    description:
      "Deleted items (IPAM, DNS, DHCP, customers, overlay networks and services) stay restorable this long, then are purged for good. 0–365 days; 0 turns the purge off.",
    unit: "days",
    min: 0,
    max: 365,
    fallback: 30,
  },
  {
    key: "pcap_retention_days",
    label: "Packet captures",
    description:
      "Finished captures and their .pcap files. 1–90 days. Captures can hold plaintext credentials, so there is no keep-forever option.",
    unit: "days",
    min: 1,
    max: 90,
    fallback: 7,
  },
  {
    key: "appliance_revoked_retention_days",
    label: "Deleted appliances",
    description:
      "Fleet rows in the revoked state before they are removed for good. 0–365 days; 0 keeps them until you permanently delete them.",
    unit: "days",
    min: 0,
    max: 365,
    fallback: 30,
  },
  {
    key: "e911_resolution_log_retention_days",
    label: "E911 location-lookup trail",
    description:
      "Who asked where a device is, and what they were told (/location and HELD). 7–3650 days. No keep-forever option: a read-only API token can add rows.",
    unit: "days",
    min: 7,
    max: 3650,
    fallback: 90,
  },
  {
    key: "e911_lookup_log_budget_per_minute",
    label: "E911 HELD lookups per caller",
    description:
      "Per API token or user, per minute; a device self-query has neither, so it is counted per source address. 1–6000. Past it, a HELD lookup is refused (429, Retry-After) and returns no location, so every location returned has its own trail row and a read-only token cannot grow the table without bound. Size it for the caller's busiest minute, such as phones re-registering after an outage, and give each integration its own token.",
    unit: "lookups / min",
    min: 1,
    max: 6000,
    fallback: 120,
  },
];

function DataRetentionSection({
  values,
  set,
  isSuperadmin,
  inputCls,
}: {
  values: PlatformSettings;
  set: <K extends keyof PlatformSettings>(
    key: K,
    value: PlatformSettings[K],
  ) => void;
  isSuperadmin: boolean;
  inputCls: string;
}) {
  return (
    <>
      {RETENTION_ROWS.map((row) => (
        <Field key={row.key} label={row.label} description={row.description}>
          <div className="flex items-center gap-2">
            <input
              type="number"
              min={row.min}
              max={row.max}
              value={values[row.key] ?? row.fallback}
              onChange={(e) => set(row.key, Number(e.target.value))}
              disabled={!isSuperadmin}
              aria-label={row.label}
              className={cn(inputCls, "w-24")}
            />
            <span className="text-xs text-muted-foreground">{row.unit}</span>
          </div>
        </Field>
      ))}
    </>
  );
}

function OUILookupSection({
  values,
  set,
  isSuperadmin,
  canWrite,
  inputCls,
}: {
  values: PlatformSettings;
  set: <K extends keyof PlatformSettings>(
    key: K,
    value: PlatformSettings[K],
  ) => void;
  isSuperadmin: boolean;
  // POST /settings/oui/refresh takes `write` on `settings`, not superadmin.
  canWrite: boolean;
  inputCls: string;
}) {
  const [showRefreshModal, setShowRefreshModal] = useState(false);
  const {
    data: status,
    error: statusError,
    isLoading: statusLoading,
  } = useQuery({
    queryKey: ["oui-status"],
    queryFn: settingsApi.getOUIStatus,
    refetchInterval: 30_000,
  });
  return (
    <>
      <div className="py-3">
        <div className="text-xs text-muted-foreground">
          Source file:{" "}
          <a
            href={OUI_SOURCE_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="font-mono underline decoration-dotted underline-offset-2 hover:text-foreground"
          >
            {OUI_SOURCE_URL}
          </a>
        </div>
        <div className="mt-1 text-xs text-muted-foreground">
          Fetched by the control plane (not your browser). ~5 MB CSV, ~35k
          prefixes. Stored in Postgres as the <code>oui_vendor</code> table and
          updated incrementally — only prefixes that actually changed bump their{" "}
          <code>updated_at</code>.
        </div>
      </div>
      <Field
        label="Enable OUI Lookup"
        description="Turn on to render MAC addresses with their vendor name in IP tables and DHCP leases. Off by default."
      >
        <Toggle
          checked={!!values.oui_lookup_enabled}
          onChange={(v) => set("oui_lookup_enabled", v)}
          disabled={!isSuperadmin}
        />
      </Field>
      <Field
        label="Refresh Interval"
        description="Hours between automatic fetches. The IEEE file updates roughly daily — leave at 24 unless you're debugging loader behaviour."
      >
        <div className="flex items-center gap-2">
          <input
            type="number"
            min={1}
            max={168}
            value={values.oui_update_interval_hours ?? 24}
            onChange={(e) =>
              set("oui_update_interval_hours", Number(e.target.value))
            }
            disabled={!isSuperadmin || !values.oui_lookup_enabled}
            className={cn(inputCls, "w-24")}
          />
          <span className="text-xs text-muted-foreground">hours</span>
        </div>
      </Field>
      <Field
        label="Last Updated"
        description="Timestamp of the most recent successful fetch."
      >
        <span className="rounded bg-muted px-2 py-1 text-xs font-mono text-muted-foreground">
          {!status
            ? "—"
            : status.last_updated_at
              ? new Date(status.last_updated_at).toLocaleString()
              : "never"}
        </span>
        {!status && !statusLoading && !!statusError && (
          <p role="alert" className="mt-1 text-xs">
            <ListReadError error={statusError} what="the OUI status" />
          </p>
        )}
        {status?.last_error_at && (
          <p
            role="alert"
            className="mt-1 text-xs text-amber-700 dark:text-amber-400"
          >
            Last refresh failed at{" "}
            {new Date(status.last_error_at).toLocaleString()}:{" "}
            {status.last_error ?? "unknown error"}
          </p>
        )}
      </Field>
      <Field
        label="Vendor Count"
        description="Number of OUI prefixes currently loaded."
      >
        <span className="rounded bg-muted px-2 py-1 text-xs font-mono text-muted-foreground">
          {status ? (status.vendor_count ?? 0).toLocaleString() : "—"}
        </span>
      </Field>
      <Field
        label="Refresh Now"
        description="Kick off a fetch immediately without waiting for the next scheduled tick. Save the settings first if you just toggled the feature on."
      >
        <button
          onClick={() => setShowRefreshModal(true)}
          disabled={!canWrite || !values.oui_lookup_enabled}
          className="flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium hover:bg-accent disabled:opacity-40"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </Field>
      {showRefreshModal && (
        <OUIRefreshModal onClose={() => setShowRefreshModal(false)} />
      )}
    </>
  );
}

// ── Device Profiling ───────────────────────────────────────────────────
//
// Backend stores ``fingerbank_api_key_encrypted`` (Fernet at rest) and
// surfaces a read-only ``fingerbank_api_key_set`` boolean on the
// settings response. To set or clear the key, the operator submits a
// plaintext value on the update payload — empty string clears, a
// non-empty value encrypts + replaces. We mirror that in this UI: a
// toggle between "Configured ✓ Replace…" and a password-style input,
// and a separate "Clear" button when one is on file.
function DeviceProfilingSection({
  values,
  set,
  isSuperadmin,
  inputCls,
}: {
  values: PlatformSettings;
  set: <K extends keyof PlatformSettings>(
    key: K,
    value: PlatformSettings[K],
  ) => void;
  isSuperadmin: boolean;
  inputCls: string;
}) {
  const isSet = !!values.fingerbank_api_key_set;
  const draft = values.fingerbank_api_key;
  // Tri-state UI: configured + idle, or replacing/setting (input
  // visible), or clear-pending (draft === "").
  // When the operator clicks Replace… we set draft to "" — that
  // *would* clear the key on save. To keep the "replacing" intent
  // distinct from "clear", we rely on the empty-string draft being
  // typed-over before save. If they save with the input still empty,
  // that's a clear, which matches what the Clear button does anyway.
  const [replacing, setReplacing] = useState(false);
  const clearPending = isSet && draft === "";
  const showInput =
    !isSet || replacing || (draft !== undefined && draft !== "");
  return (
    <>
      <Field
        label="fingerbank API key"
        description="Sign up at fingerbank.org for a free key. Stored Fernet-encrypted server-side; the plaintext is never returned. Without a key, raw DHCP signatures still surface in the IP detail modal but no enrichment runs."
      >
        {clearPending ? (
          <div className="flex items-center gap-2">
            <span className="rounded bg-amber-500/10 px-2 py-1 text-xs font-medium text-amber-700 dark:text-amber-400">
              Pending clear — save to apply
            </span>
            <button
              type="button"
              onClick={() => set("fingerbank_api_key", undefined)}
              disabled={!isSuperadmin}
              className="rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:opacity-40"
            >
              Undo
            </button>
          </div>
        ) : showInput ? (
          <div className="flex items-center gap-2">
            <input
              type="password"
              autoComplete="new-password"
              spellCheck={false}
              value={draft ?? ""}
              onChange={(e) => set("fingerbank_api_key", e.target.value)}
              placeholder={isSet ? "(replace existing key)" : "Paste API key"}
              disabled={!isSuperadmin}
              className={cn(inputCls, "w-96 max-w-full font-mono")}
            />
            {isSet && (
              <button
                type="button"
                onClick={() => {
                  set("fingerbank_api_key", undefined);
                  setReplacing(false);
                }}
                disabled={!isSuperadmin}
                className="rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:opacity-40"
                title="Cancel — keep the existing key"
              >
                Cancel
              </button>
            )}
          </div>
        ) : (
          <div className="flex items-center gap-2">
            <span className="rounded bg-emerald-500/10 px-2 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-400">
              Configured ✓
            </span>
            <button
              type="button"
              onClick={() => setReplacing(true)}
              disabled={!isSuperadmin}
              className="rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:opacity-40"
            >
              Replace…
            </button>
            <button
              type="button"
              onClick={() => set("fingerbank_api_key", "")}
              disabled={!isSuperadmin}
              className="rounded-md border border-destructive/40 px-2 py-1 text-xs text-destructive hover:bg-destructive/10 disabled:opacity-40"
            >
              Clear
            </button>
          </div>
        )}
      </Field>
      <Field
        label="How it gets used"
        description="The DHCP agent's scapy sniffer (when enabled with DHCP_FINGERPRINT_ENABLED=1) ships option-55 / option-60 / option-77 / client-id captures to the control plane. A Celery task looks up each fingerprint via the fingerbank API and stamps Type / Class / Manufacturer onto every IPAM row sharing the MAC. 7-day cache; failures are swallowed so collection never breaks."
      >
        <span className="text-xs text-muted-foreground">
          See the IP detail modal's "Device profile" section for live results.
        </span>
      </Field>
    </>
  );
}

// Grouped, then alphabetical by title within each group. The sidebar
// renders a section header + divider at every group boundary.
const SECTIONS: SectionDef[] = [
  // ── Application ──────────────────────────────────────────────────────
  {
    id: "branding",
    title: "Branding & URL",
    group: "Application",
    description: "Application title, external URL, and visual identity.",
    keywords: [
      "title",
      "name",
      "logo",
      "header",
      "url",
      "base",
      "saml",
      "oidc",
    ],
  },
  {
    id: "data-retention",
    title: "Data Retention",
    group: "Application",
    description:
      "How long SpatiumDDI keeps what it collects: query and activity logs, metrics, lease history, trash, packet captures, deleted appliances, and the E911 location-lookup trail. Sweeps delete anything older: hourly for query and activity logs and deleted appliances, daily for the rest. Audit log entries are never pruned.",
    keywords: [
      "retention",
      "retain",
      "prune",
      "purge",
      "keep",
      "history",
      "logs",
      "query log",
      "metrics",
      "trash",
      "pcap",
      "lease history",
      "disk",
      "storage",
    ],
  },
  {
    id: "updates",
    title: "Updates",
    group: "Application",
    description:
      "Release-check behavior — the only outbound connection SpatiumDDI makes on its own.",
    keywords: [
      "github",
      "release",
      "version",
      "check",
      "privacy",
      "telemetry",
      "phone home",
      "air-gap",
    ],
  },

  // ── Security ─────────────────────────────────────────────────────────
  // Sorted alphabetically by title (operator request — Agent bootstrap
  // keys was previously at the bottom).
  {
    id: "account-lockout",
    title: "Account Lockout",
    group: "Security",
    description:
      "Block local-auth login after N failed attempts inside a rolling window. Threshold of 0 disables. External-IdP users are unaffected — they're locked at the upstream provider, not here.",
    keywords: [
      "lockout",
      "lock",
      "brute",
      "force",
      "fail",
      "attempt",
      "rate",
      "limit",
      "throttle",
      "pci",
      "hipaa",
      "soc2",
    ],
  },
  {
    id: "agent-bootstrap-keys",
    title: "Agent bootstrap keys",
    group: "Security",
    description:
      "Reveal the DNS_AGENT_KEY + DHCP_AGENT_KEY this control plane uses to validate first-boot agent registration. Password-confirm gate; superadmin only; every reveal is audited. Same keys work for appliance role-split installs, docker / k8s agents, and bare-metal deployments.",
    keywords: [
      "agent",
      "bootstrap",
      "key",
      "dns_agent_key",
      "dhcp_agent_key",
      "registration",
      "psk",
      "preshared",
      "distributed",
      "appliance",
      "role",
      "split",
    ],
  },
  {
    id: "audit-forward",
    title: "Audit Event Forwarding",
    group: "Security",
    description:
      "Multi-target forwarding for AuditLog events. Add syslog (UDP/TCP/TLS with RFC 5424 JSON, CEF, LEEF, RFC 3164, or raw JSON-lines), HTTP webhook, or email (SMTP) targets; each filters independently and a dead collector never blocks the audit write.",
    keywords: [
      "syslog",
      "siem",
      "webhook",
      "audit",
      "forward",
      "splunk",
      "elastic",
      "graylog",
      "arcsight",
      "qradar",
      "cef",
      "leef",
      "tls",
      "log",
      "export",
    ],
  },
  {
    id: "maintenance-mode",
    title: "Maintenance Mode",
    group: "Security",
    description:
      "System-wide read-only switch (issue #57). When on, every mutating API request (create/update/delete) is rejected with HTTP 503 for everyone except superadmins. Auth, settings, health probes, and agent config-caching endpoints stay reachable so admins can recover and agents keep their last-known-good config. The message shows in a banner across every page and in the 503 body.",
    keywords: [
      "maintenance",
      "read-only",
      "readonly",
      "freeze",
      "lockdown",
      "downtime",
      "503",
      "outage",
      "window",
      "migrate",
      "upgrade",
    ],
  },
  {
    id: "password-policy",
    title: "Password Policy",
    group: "Security",
    description:
      "Complexity, history, and rotation rules applied to local-auth users on every password set. Defaults are deliberately permissive — operators tighten as their compliance footprint grows.",
    keywords: [
      "password",
      "policy",
      "complexity",
      "history",
      "rotation",
      "expire",
      "expiry",
      "max age",
      "min length",
      "uppercase",
      "lowercase",
      "digit",
      "symbol",
      "pci",
      "hipaa",
      "soc2",
    ],
  },
  {
    id: "session",
    title: "Session & Security",
    group: "Security",
    description: "Login session lifetime and idle behavior.",
    keywords: ["timeout", "logout", "expiry", "auth"],
  },

  // ── IPAM ─────────────────────────────────────────────────────────────
  {
    id: "icons",
    title: "Icons",
    group: "IPAM",
    description:
      "Which built-in icon an IP address or DNS record shows when it has none of its own, by device class and IP role.",
    keywords: [
      "icon",
      "icons",
      "device",
      "class",
      "role",
      "printer",
      "camera",
      "default",
      "mapping",
      "glyph",
    ],
  },
  {
    id: "ip-allocation",
    title: "IP Allocation",
    group: "IPAM",
    description: "How the next IP is chosen during auto-allocation.",
    keywords: ["sequential", "random", "next ip", "strategy"],
  },
  {
    id: "oui-lookup",
    title: "OUI Vendor Lookup",
    group: "IPAM",
    description:
      "Pull the IEEE OUI database so MAC addresses in IP tables and DHCP leases render with the vendor name alongside. Opt-in — off by default.",
    keywords: [
      "oui",
      "vendor",
      "mac",
      "ieee",
      "manufacturer",
      "lookup",
      "prefix",
    ],
  },
  {
    id: "device-profiling",
    module: "core.dhcp",
    title: "Device Profiling",
    group: "IPAM",
    description:
      "Optional fingerbank API key — turns the DHCP fingerprints captured by the agent's scapy sniffer into Type / Class / Manufacturer on every IP. Without a key, raw signatures still surface in the IP detail modal but no enrichment runs. Free tier exists at fingerbank.org.",
    keywords: [
      "fingerbank",
      "fingerprint",
      "device",
      "profile",
      "profiling",
      "dhcp",
      "passive",
      "nmap",
      "manufacturer",
      "class",
    ],
  },
  {
    id: "subnet-tree",
    title: "Subnet Tree UI",
    group: "IPAM",
    description: "Tree view defaults in the IPAM browser.",
    keywords: ["expand", "collapse", "depth", "tree"],
  },
  {
    id: "utilization",
    title: "Utilization Thresholds",
    group: "IPAM",
    description: "Warning and critical percentages for utilization indicators.",
    keywords: ["warn", "critical", "threshold", "color"],
  },

  // ── DNS ──────────────────────────────────────────────────────────────
  {
    id: "dns",
    title: "DNS Defaults",
    group: "DNS",
    module: "core.dns",
    description: "Default values applied to new zones and server groups.",
    keywords: ["zone", "ttl", "dnssec", "recursion", "agent", "key"],
  },
  {
    id: "dns-auto-sync",
    title: "IPAM → DNS Reconciliation",
    group: "DNS",
    module: "core.dns",
    description:
      "Catches drift between IPAM's expected records (hostname + IP) and SpatiumDDI's DNS DB. Fills in missing A/AAAA/PTR when the live sync missed one — e.g. bulk imports or a previously failed push.",
    keywords: [
      "dns",
      "ipam",
      "sync",
      "reconcile",
      "drift",
      "auto",
      "job",
      "auto-sync",
    ],
  },
  {
    id: "reverse-dns",
    title: "Reverse DNS (PTR)",
    group: "IPAM",
    description:
      "Periodically PTR-resolve IP rows that have no hostname and fill in the name from reverse DNS. Hostname gets the short label; the full FQDN goes in the description (only when it's blank). Skips integration-owned rows whose name is authoritative upstream. Opt-in — off by default.",
    keywords: [
      "reverse",
      "ptr",
      "dns",
      "hostname",
      "resolve",
      "lookup",
      "auto",
      "populate",
      "rdns",
    ],
  },
  {
    id: "dns-delegation",
    title: "Delegation health",
    group: "DNS",
    module: "core.dns",
    description:
      "Re-checks every six hours that what a zone's parent publishes (NS, glue, DS) still matches what the zone serves, and that each parent nameserver answers for it. Looking up a public zone's parent in the public DNS is a separate, off-by-default opt-in.",
    keywords: [
      "dns",
      "delegation",
      "lame",
      "glue",
      "ns",
      "ds",
      "parent",
      "health",
    ],
  },
  {
    id: "dns-pull-from-server",
    title: "Zone ↔ Server Reconciliation",
    group: "DNS",
    module: "core.dns",
    description:
      "Catches drift between SpatiumDDI's DNS DB and the authoritative server's wire (Windows DNS today). AXFR imports out-of-band edits; any DB-only records get pushed back (RFC 2136, or WinRM for a server with credentials). Additive only — never deletes.",
    keywords: [
      "dns",
      "server",
      "sync",
      "pull",
      "push",
      "axfr",
      "rfc 2136",
      "windows",
      "import",
      "export",
      "additive",
      "bidirectional",
      "auto",
    ],
  },

  {
    id: "dns-tld-registry",
    title: "TLD Registry",
    group: "DNS",
    module: "core.dns",
    description:
      "IANA's root-zone list, which decides whether a zone name reads as Public, Private, Undelegated or Reverse. A copy ships with every release; refresh on demand to pick up TLDs delegated since. No scheduled fetch.",
    keywords: [
      "tld",
      "iana",
      "root",
      "zone",
      "scope",
      "public",
      "reserved",
      "undelegated",
      "internal",
      "local",
      "lan",
      "name",
      "registry",
      "refresh",
    ],
  },

  // ── DHCP ─────────────────────────────────────────────────────────────
  {
    id: "dhcp",
    module: "core.dhcp",
    title: "DHCP Defaults",
    group: "DHCP",
    description:
      "Default DNS servers, domain, NTP, and lease time pre-filled when creating a new scope.",
    keywords: ["dns", "domain", "search", "ntp", "lease", "option 42", "scope"],
  },
  {
    id: "dhcp-lease-sync",
    module: "core.dhcp",
    title: "DHCP Lease Sync",
    group: "DHCP",
    description:
      "Mirrors the active leases of agentless DHCP servers (e.g. Windows DHCP, FortiGate) into DHCP + IPAM. It also removes: a lease the server no longer lists goes, with the IPAM address made from it and that address's DNS records. For a Windows server, pools and reservations that are not on the server go too, in every scope that matches a subnet.",
    keywords: [
      "dhcp",
      "lease",
      "windows",
      "winrm",
      "poll",
      "ipam",
      "mirror",
      "delete",
      "remove",
      "auto",
    ],
  },

  // ── Network ──────────────────────────────────────────────────────────
  {
    id: "network-asn",
    module: "network.asn",
    title: "ASN Refresh",
    group: "Network",
    description:
      "Cadence for the RDAP / WHOIS refresh of tracked ASNs and the RPKI ROA pull. Beat ticks hourly; the tasks gate on per-row next_check_at + the platform-level interval below, so cadence changes take effect on the next tick without restarting beat.",
    keywords: [
      "asn",
      "autonomous system",
      "rdap",
      "whois",
      "rpki",
      "roa",
      "cloudflare",
      "ripe",
      "bgp",
      "interval",
    ],
  },
  {
    id: "network-domains",
    module: "network.domains",
    title: "Domain Refresh",
    group: "Network",
    description:
      "Cadence for the RDAP / WHOIS refresh of tracked domain registrations. Per-row next_check_at gates against this knob.",
    keywords: ["domain", "rdap", "whois", "registrar", "refresh", "expiry"],
  },
  {
    id: "network-vrf",
    module: "network.vrf",
    title: "VRF Validation",
    group: "Network",
    description:
      "Strict mode for VRF route distinguisher / route target validation. When off, ASN-portion mismatches between an RD/RT and the VRF's linked ASN produce a non-blocking warning. When on, the same mismatch is a 422 hard-fail on create / update.",
    keywords: [
      "vrf",
      "route distinguisher",
      "route target",
      "rd",
      "rt",
      "validation",
      "strict",
    ],
  },

  // ── Metrics ───────────────────────────────────────────────────────────
  {
    id: "influxdb-export",
    title: "InfluxDB Export",
    group: "Metrics",
    description:
      "Push DNS + DHCP counter deltas and IPAM / lease gauges to InfluxDB v1, v2 or v3 as line protocol, for Grafana dashboards. Multiple destinations can run at once (a local InfluxDB alongside a hosted one); each has its own interval, measurement prefix and metric selection. Prometheus scraping at /metrics is unaffected — the two exports are independent.",
    keywords: [
      "influx",
      "influxdb",
      "metrics",
      "export",
      "push",
      "grafana",
      "timeseries",
      "time-series",
      "telegraf",
      "line protocol",
      "bucket",
      "observability",
    ],
  },

  // ── AI ────────────────────────────────────────────────────────────────
  {
    id: "ai-digest",
    module: "ai.copilot",
    title: "Operator Daily Digest",
    group: "AI",
    description:
      "Once-per-day rollup of audit events, alert activity, and DHCP lease churn — summarised by the highest-priority enabled AI provider and pushed through the enabled audit-forward targets (syslog, webhook — generic, Slack, Teams or Discord — or SMTP) whose minimum severity and resource type filters accept an info event of type ai.digest. Default off; flip on once you have at least one such target wired in Audit-forward and at least one AI provider enabled.",
    keywords: [
      "ai",
      "copilot",
      "digest",
      "summary",
      "daily",
      "rollup",
      "report",
      "executive",
    ],
  },

  // Integrations were removed from this page in favor of a unified
  // toggle in Settings → Features → Integrations. That feature module is
  // the integration's only switch (#2196): ``GET /settings`` reports each
  // ``integration_*_enabled`` from it, and the reconcilers gate on it.
];

/** Opens the section a link names (``/settings?section=audit-forward``).
 *  Keyed on the navigation, so the same link works a second time. */
function SectionFromUrl({ onSection }: { onSection: (id: SectionId) => void }) {
  const { key, search } = useLocation();
  useEffect(() => {
    const wanted = new URLSearchParams(search).get("section");
    const section = SECTIONS.find((s) => s.id === wanted);
    if (section) onSection(section.id);
  }, [key, search, onSection]);
  return null;
}

export function SettingsPage() {
  const qc = useQueryClient();
  const { data: me } = useQuery({
    queryKey: ["me"],
    queryFn: authApi.me,
    staleTime: 60_000,
  });
  const isSuperadmin = me?.is_superadmin ?? false;
  // PUT /settings admits a superadmin OR anyone holding `write` on
  // `settings` (#3429), so Save follows the same check. A delegate may write
  // only the fields the API lists in `delegate_writable_fields` (its
  // SETTINGS_DELEGATE_WRITABLE, served rather than copied here so the two
  // cannot drift); every other control stays superadmin-only.
  const { can, isError: permsFailed, unanswered } = usePermissions();
  const canWrite = isSuperadmin || can("write", "settings");

  const {
    data,
    isLoading,
    isError: settingsFailed,
  } = useQuery({
    queryKey: ["settings"],
    queryFn: settingsApi.get,
  });

  // Refused to every tenant user, and each refusal is an audit row (#6316).
  const tenantUser = useTenantUser();
  const { data: defaults } = useQuery({
    enabled: !tenantUser,
    queryKey: ["settings-defaults"],
    queryFn: settingsApi.getDefaults,
    staleTime: Infinity,
  });

  const [form, setForm] = useState<Partial<PlatformSettings>>({});
  const [saved, setSaved] = useState(false);
  const [activeId, setActiveId] = useState<SectionId>("branding");
  const inRouter = useInRouterContext();
  // Shares the sidebar's ["version"] query so the Updates section shows the
  // stored result of the last release check without a second request.
  const { data: versionInfo } = useQuery({
    queryKey: ["version"],
    queryFn: versionApi.get,
    staleTime: 60 * 60 * 1000,
  });
  const [search, setSearch] = useState("");
  // #2130 — sections that belong to a feature module exist only while it is
  // on. The agent bootstrap keys deliberately do NOT carry a module: agents
  // already deployed may still need them.
  const { enabled: moduleEnabled, ready: modulesReady } = useFeatureModules();
  const visibleSections = SECTIONS.filter(
    (s) => !s.module || (modulesReady && moduleEnabled(s.module)),
  );
  const active = visibleSections.find((s) => s.id === activeId) ?? SECTIONS[0];
  // #6063: below md the section list folds away behind a button above the
  // content, and a pick moves focus to the section's heading.
  const headingRef = useRef<HTMLHeadingElement>(null);
  const fold = useFoldingPane(active.title, headingRef);
  useEffect(() => {
    // The open section vanished (module switched off): fall back to the first.
    if (!visibleSections.some((s) => s.id === activeId))
      setActiveId(SECTIONS[0].id);
  });

  const delegateWritable = new Set<string>(
    data?.delegate_writable_fields ?? [],
  );
  const canEdit = (key: keyof PlatformSettings): boolean =>
    isSuperadmin || (canWrite && delegateWritable.has(key));

  const values: PlatformSettings = {
    ...(data ?? ({} as PlatformSettings)),
    ...form,
  };

  const mutation = useMutation({
    mutationFn: (patch: Partial<PlatformSettings>) => settingsApi.update(patch),
    onSuccess: (updated) => {
      qc.setQueryData(["settings"], updated);
      // Branding fields are also served from the unauthenticated
      // /settings/public payload the app shell reads (#885–#888). Without
      // this the operator would save a banner and not see it until that
      // query's 5-minute TTL expired.
      qc.invalidateQueries({ queryKey: ["public-settings"] });
      setForm({});
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    },
  });

  // Issue #886 — branding logo. Independent of the settings form: the
  // bytes go to their own multipart endpoint, not into the PUT patch.
  const { settings: publicSettings } = usePublicSettings();
  const [logoError, setLogoError] = useState("");
  const logoUpload = useMutation({
    mutationFn: (file: File) => settingsApi.uploadLogo(file),
    onSuccess: () => {
      setLogoError("");
      qc.invalidateQueries({ queryKey: ["public-settings"] });
    },
    onError: (err: unknown) => {
      const resp = (
        err as {
          response?: { status?: number; data?: { detail?: string } };
        }
      )?.response;
      const detail = resp?.data?.detail;
      // A 413 may come from nginx (an HTML body, no `detail`) rather than
      // the API when the upload is over nginx's 1 MiB default (#2951), so
      // the status alone is read as "too large".
      setLogoError(
        typeof detail === "string"
          ? detail
          : resp?.status === 413
            ? LOGO_TOO_LARGE
            : "Logo upload failed.",
      );
    },
  });
  const logoDelete = useMutation({
    mutationFn: () => settingsApi.deleteLogo(),
    onSuccess: () => {
      setLogoError("");
      qc.invalidateQueries({ queryKey: ["public-settings"] });
    },
  });

  // Issue #41 — on-demand reverse-DNS sweep ("Run now"). Independent of
  // the save flow; reports a transient queued/failed status.
  const [rdnsRun, setRdnsRun] = useState<"idle" | "queued" | "error">("idle");
  const runReverseDns = useMutation({
    mutationFn: () => settingsApi.runReverseDns(),
    onSuccess: (res) => {
      setRdnsRun(res.status === "queued" ? "queued" : "error");
      setTimeout(() => setRdnsRun("idle"), 4000);
    },
    onError: () => {
      setRdnsRun("error");
      setTimeout(() => setRdnsRun("idle"), 4000);
    },
  });

  function set<K extends keyof PlatformSettings>(
    key: K,
    value: PlatformSettings[K],
  ) {
    setForm((prev) => ({ ...prev, [key]: value }));
    setSaved(false);
  }

  function handleSave() {
    if (Object.keys(form).length > 0) mutation.mutate(form);
  }

  function handleReset() {
    if (!defaults) return;
    const keys = SECTION_FIELDS[activeId];
    const patch: Partial<PlatformSettings> = {};
    for (const k of keys) {
      if (k in defaults) {
        // Copy arrays so the form holds its own reference.
        const v = defaults[k];
        (patch as Record<string, unknown>)[k] = Array.isArray(v) ? [...v] : v;
      }
    }
    setForm((prev) => ({ ...prev, ...patch }));
    setSaved(false);
  }

  function sectionIsDefault(): boolean {
    if (!defaults) return true;
    for (const k of SECTION_FIELDS[activeId]) {
      if (!(k in defaults)) continue;
      // A list that was never set reads as null: it is the empty list (#6594).
      const def = defaults[k];
      const current = values[k] ?? (Array.isArray(def) ? [] : values[k]);
      if (Array.isArray(def) && Array.isArray(current)) {
        if (
          def.length !== current.length ||
          def.some((v, i) => v !== current[i])
        )
          return false;
      } else if (current !== def) {
        return false;
      }
    }
    return true;
  }

  if (isLoading) {
    return (
      <div className="p-8 text-sm text-muted-foreground">Loading settings…</div>
    );
  }

  // With no answer at all the page would draw every field off / empty, the
  // same false face as the public subset below (#5209).
  if (!data && settingsFailed) {
    return (
      <div className="p-8">
        <div
          role="alert"
          className="mx-auto max-w-2xl rounded-lg border bg-card px-5 py-4 text-sm text-muted-foreground"
        >
          <h1 className="mb-1 text-sm font-semibold text-foreground">
            Settings
          </h1>
          The platform settings could not be read. Reload to try again.
        </div>
      </div>
    );
  }

  // A caller without `read`/`write` on `settings` is answered only the public
  // subset (#4933), which never carries `delegate_writable_fields` while the
  // full document always does. Drawing that subset would show every omitted
  // field as off / empty / a hard-coded default as if it were the install's
  // value (#5209), so say the settings may not be seen instead.
  if (data && data.delegate_writable_fields === undefined) {
    return (
      <div className="p-8">
        <div
          role="alert"
          className="mx-auto max-w-2xl rounded-lg border bg-card px-5 py-4 text-sm text-muted-foreground"
        >
          <h1 className="mb-1 text-sm font-semibold text-foreground">
            Settings
          </h1>
          You don&apos;t have permission to see the platform settings (needs
          read on settings).
        </div>
      </div>
    );
  }

  const dirty = Object.keys(form).length > 0;
  const q = search.trim().toLowerCase();
  const filteredSections = q
    ? visibleSections.filter(
        (s) =>
          s.title.toLowerCase().includes(q) ||
          s.description.toLowerCase().includes(q) ||
          s.keywords.some((k) => k.includes(q)),
      )
    : visibleSections;

  const inputCls =
    "rounded-md border bg-background px-3 py-1.5 text-sm disabled:opacity-60";

  function openSection(id: SectionId) {
    setActiveId(id);
    fold.pick();
  }

  function sectionButton(s: SectionDef) {
    return (
      <button
        key={s.id}
        aria-current={activeId === s.id ? "page" : undefined}
        onClick={() => openSection(s.id)}
        className={cn(
          "block w-full rounded-md px-3 py-1.5 text-left text-sm hover:bg-accent",
          activeId === s.id && "bg-accent font-medium",
        )}
      >
        {s.title}
      </button>
    );
  }

  const intro = (
    <div className="border-b px-4 py-3">
      <h1 className="text-sm font-semibold">Settings</h1>
      <p className="text-xs text-muted-foreground">
        {isSuperadmin
          ? "Configure SpatiumDDI."
          : canWrite
            ? "You can edit the settings delegated to your role; the rest need a superadmin."
            : permsFailed
              ? `View-only — ${PERMISSIONS_UNREADABLE}`
              : unanswered
                ? unanswered
                : "View-only — you need write access on settings to edit."}
      </p>
    </div>
  );

  const sectionList = (
    <>
      <div className="border-b p-3">
        <div className="relative">
          <Search className="absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter…"
            className="w-full rounded-md border bg-background pl-7 pr-2 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
          />
        </div>
      </div>
      <nav className="p-2">
        {filteredSections.length === 0 && (
          <p className="px-2 py-3 text-xs text-muted-foreground italic">
            No sections match.
          </p>
        )}
        {/* When filtering we drop the group headers so results read as a
            single flat list; otherwise render grouped with separators. */}
        {q
          ? filteredSections.map(sectionButton)
          : GROUP_ORDER.map((group, idx) => {
              // Each group keeps its declared order — the grouping
              // is intentional (e.g. IPAM Import/Export reads
              // naturally grouped, not alphabetized).
              const entries = visibleSections.filter((s) => s.group === group);
              if (entries.length === 0) return null;
              return (
                <div
                  key={group}
                  className={cn(idx > 0 && "mt-3 border-t pt-3")}
                >
                  <p className="mb-1 px-3 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground/70">
                    {group}
                  </p>
                  {entries.map(sectionButton)}
                </div>
              );
            })}
      </nav>
    </>
  );

  return (
    <div className="flex h-full overflow-hidden max-md:flex-col">
      {inRouter && <SectionFromUrl onSection={setActiveId} />}
      {/* ── Sidebar ── */}
      <ResizablePane
        fold={fold}
        foldName="Section"
        header={intro}
        storageKey="settings"
        defaultWidth={256}
        label="Resize settings sections"
        as="aside"
        className="border-r bg-card overflow-y-auto"
      >
        {sectionList}
      </ResizablePane>

      {/* ── Main pane ── */}
      <main
        className={cn("min-w-0 flex-1 overflow-y-auto", fold.detailClassName)}
      >
        <div className="mx-auto max-w-2xl space-y-5 p-4 md:p-8">
          <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between md:gap-4">
            <div>
              <h2
                ref={headingRef}
                tabIndex={-1}
                className="text-lg font-semibold focus:outline-none"
              >
                {active.title}
              </h2>
              <p className="text-sm text-muted-foreground">
                {active.description}
              </p>
            </div>
            {canWrite && (
              <div className="flex flex-shrink-0 items-center gap-2">
                <button
                  onClick={handleReset}
                  disabled={
                    mutation.isPending ||
                    !defaults ||
                    sectionIsDefault() ||
                    !SECTION_FIELDS[activeId].every((k) => canEdit(k))
                  }
                  title="Populate this section's fields with their default values — still requires Save to apply."
                  className="flex items-center gap-1.5 rounded-md border px-3 py-2 text-xs font-medium hover:bg-accent disabled:opacity-40"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Reset to defaults
                </button>
                <button
                  onClick={handleSave}
                  disabled={!dirty || mutation.isPending}
                  className="flex items-center gap-2 rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-40"
                >
                  <Save className="h-4 w-4" />
                  {saved ? "Saved!" : mutation.isPending ? "Saving…" : "Save"}
                </button>
              </div>
            )}
          </div>

          {activeId === "dns-auto-sync" && (
            <LayerDiagram highlight="ipam-to-db" />
          )}
          {activeId === "dns-pull-from-server" && (
            <LayerDiagram highlight="db-to-server" />
          )}

          {mutation.isError && (
            <FormError className="rounded-md border border-destructive/30 bg-destructive/10 px-4 py-2 text-sm">
              {formatApiError(
                mutation.error,
                "Failed to save settings. Please try again.",
              )}
            </FormError>
          )}

          {/* #6914: off while a Save runs, which then empties the form. */}
          <fieldset
            disabled={mutation.isPending}
            className="min-w-0 rounded-lg border bg-card divide-y px-4 md:px-5"
          >
            {activeId === "branding" && (
              <>
                <Field
                  label="Application Title"
                  description="Shown in the browser tab and header."
                >
                  <input
                    value={values.app_title ?? ""}
                    maxLength={255}
                    onChange={(e) => set("app_title", e.target.value)}
                    disabled={!isSuperadmin}
                    className={cn(inputCls, "w-48")}
                  />
                </Field>
                <Field
                  label="External URL"
                  description="Public-facing URL (no trailing slash) used to build OIDC/SAML redirect + callback URLs. Leave blank to derive from the incoming request."
                >
                  <input
                    value={values.app_base_url ?? ""}
                    maxLength={500}
                    onChange={(e) => set("app_base_url", e.target.value)}
                    placeholder="https://ddi.example.com"
                    disabled={!isSuperadmin}
                    className={cn(inputCls, "w-72")}
                  />
                  {/* #6587: a value saved before this was checked. */}
                  {data?.app_base_url &&
                    !/^https?:\/\/[^\s/?#]+[^\s?#]*$/i.test(
                      data.app_base_url,
                    ) &&
                    form.app_base_url === undefined && (
                      <p className="mt-1 text-[11px] text-amber-700 dark:text-amber-400">
                        The stored value is not a full http:// or https://
                        address, so links built from it do not work.
                      </p>
                    )}
                </Field>

                {/* ── Logo (#886) ──────────────────────────────────── */}
                <Field
                  label="Logo"
                  description="PNG, 512 KB maximum. Shown on the sign-in screen and in the sidebar. Stored in the database, so it reaches every node without a shared volume."
                >
                  <div className="flex items-center gap-3">
                    <BrandLogo className="h-8 w-8" />
                    <input
                      type="file"
                      accept="image/png"
                      disabled={!isSuperadmin || logoUpload.isPending}
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        // Reset the input so re-picking the same file
                        // after a failed upload still fires onChange.
                        e.target.value = "";
                        if (!file) return;
                        // Checked here so the reason is the real limit
                        // whichever layer would have refused it (#2951).
                        if (file.size > LOGO_MAX_BYTES) {
                          setLogoError(LOGO_TOO_LARGE);
                          return;
                        }
                        setLogoError("");
                        logoUpload.mutate(file);
                      }}
                      className="max-w-[14rem] text-xs file:mr-2 file:rounded-md file:border file:bg-background file:px-2 file:py-1 file:text-xs"
                    />
                    {publicSettings.logo_sha256 && (
                      <button
                        type="button"
                        onClick={() => logoDelete.mutate()}
                        disabled={!isSuperadmin || logoDelete.isPending}
                        className="rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:opacity-40"
                      >
                        Remove
                      </button>
                    )}
                  </div>
                </Field>
                {logoError && (
                  <FormError className="py-2">{logoError}</FormError>
                )}

                {/* ── Login banner (#885) ──────────────────────────── */}
                <Field
                  label="Login banner"
                  description="Show an acceptable-use / consent notice above the sign-in form. This text is served unauthenticated — anyone who can reach the login page can read it."
                >
                  <Toggle
                    checked={!!values.login_banner_enabled}
                    onChange={(v) => set("login_banner_enabled", v)}
                    disabled={!isSuperadmin}
                  />
                </Field>
                <Field
                  label="Banner heading"
                  description="Optional short heading, e.g. NOTICE."
                >
                  <input
                    value={values.login_banner_title ?? ""}
                    onChange={(e) => set("login_banner_title", e.target.value)}
                    placeholder="NOTICE"
                    maxLength={120}
                    disabled={!isSuperadmin || !values.login_banner_enabled}
                    className={cn(inputCls, "w-48")}
                  />
                </Field>
                <Field
                  label="Banner text"
                  description="Plain text; line breaks are preserved."
                >
                  <div className="flex w-72 max-w-full flex-col gap-1">
                    <textarea
                      value={values.login_banner_text ?? ""}
                      onChange={(e) => set("login_banner_text", e.target.value)}
                      rows={4}
                      maxLength={8000}
                      disabled={!isSuperadmin || !values.login_banner_enabled}
                      className={cn(inputCls, "w-full font-mono text-xs")}
                    />
                    {values.login_banner_enabled &&
                      !values.login_banner_text?.trim() && (
                        <BannerNeedsText>
                          A banner needs a text. With this box empty the sign-in
                          page shows no banner
                          {values.login_banner_require_ack &&
                            " and asks for no acknowledgement"}
                          .
                        </BannerNeedsText>
                      )}
                  </div>
                </Field>
                <Field
                  label="Require acknowledgement"
                  description="Gate the sign-in button on an “I acknowledge” checkbox. A consent affordance, not an access control — the API never sees the acknowledgement."
                >
                  <Toggle
                    checked={!!values.login_banner_require_ack}
                    onChange={(v) => set("login_banner_require_ack", v)}
                    disabled={!isSuperadmin || !values.login_banner_enabled}
                  />
                </Field>

                {/* ── Environment banner (#887) ────────────────────── */}
                <Field
                  label="Environment banner"
                  description="A coloured strip on every screen naming this environment — the cheap way to stop a change landing on the wrong box."
                >
                  <Toggle
                    checked={!!values.env_banner_enabled}
                    onChange={(v) => set("env_banner_enabled", v)}
                    disabled={!isSuperadmin}
                  />
                </Field>
                <Field label="Banner text">
                  <div className="flex w-72 max-w-full flex-col gap-1">
                    <input
                      value={values.env_banner_text ?? ""}
                      onChange={(e) => set("env_banner_text", e.target.value)}
                      placeholder="DEVELOPMENT — not production"
                      maxLength={200}
                      disabled={!isSuperadmin || !values.env_banner_enabled}
                      className={cn(inputCls, "w-full")}
                    />
                    {values.env_banner_enabled &&
                      !values.env_banner_text?.trim() && (
                        <BannerNeedsText>
                          A banner needs a text. With this box empty no strip is
                          shown.
                        </BannerNeedsText>
                      )}
                  </div>
                </Field>
                <Field
                  label="Position"
                  description="“Both” frames the page top and bottom."
                >
                  <select
                    value={values.env_banner_position ?? "top"}
                    onChange={(e) =>
                      set(
                        "env_banner_position",
                        e.target
                          .value as PlatformSettings["env_banner_position"],
                      )
                    }
                    disabled={!isSuperadmin || !values.env_banner_enabled}
                    className={inputCls}
                  >
                    <option value="top">Top</option>
                    <option value="bottom">Bottom</option>
                    <option value="both">Both</option>
                  </select>
                </Field>
                <Field
                  label="Colours"
                  description="Background and text colour for the strip."
                >
                  <div className="flex flex-col items-end gap-2">
                    <div className="flex items-center gap-2">
                      {ENV_BANNER_PRESETS.map((p) => (
                        <button
                          key={p.label}
                          type="button"
                          onClick={() => {
                            set("env_banner_bg", p.bg);
                            set("env_banner_fg", p.fg);
                          }}
                          disabled={!isSuperadmin || !values.env_banner_enabled}
                          style={{ backgroundColor: p.bg, color: p.fg }}
                          className="rounded-md px-2 py-1 text-xs font-semibold disabled:opacity-40"
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>
                    <div className="flex items-center gap-2 text-xs">
                      <label className="flex items-center gap-1">
                        <span className="text-muted-foreground">Bg</span>
                        <input
                          type="color"
                          value={values.env_banner_bg ?? "#b91c1c"}
                          onChange={(e) => set("env_banner_bg", e.target.value)}
                          disabled={!isSuperadmin || !values.env_banner_enabled}
                          className="h-7 w-10 rounded border bg-background"
                        />
                      </label>
                      <label className="flex items-center gap-1">
                        <span className="text-muted-foreground">Text</span>
                        <input
                          type="color"
                          value={values.env_banner_fg ?? "#ffffff"}
                          onChange={(e) => set("env_banner_fg", e.target.value)}
                          disabled={!isSuperadmin || !values.env_banner_enabled}
                          className="h-7 w-10 rounded border bg-background"
                        />
                      </label>
                    </div>
                    <div
                      className="w-72 rounded-md px-3 py-1 text-center text-xs font-semibold"
                      style={{
                        backgroundColor: values.env_banner_bg ?? "#b91c1c",
                        color: values.env_banner_fg ?? "#ffffff",
                      }}
                    >
                      {values.env_banner_text?.trim() || "Preview"}
                    </div>
                    {contrastRatio(
                      values.env_banner_bg ?? "#b91c1c",
                      values.env_banner_fg ?? "#ffffff",
                    ) < 4.5 && (
                      <div className="text-xs text-amber-600 dark:text-amber-400">
                        Low contrast — this may be hard to read.
                      </div>
                    )}
                  </div>
                </Field>
              </>
            )}

            {activeId === "dns" && (
              <>
                <Field
                  label="Default Zone TTL"
                  description="Default TTL (seconds) applied to new zones."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={60}
                      value={values.dns_default_ttl ?? 3600}
                      onChange={(e) =>
                        set("dns_default_ttl", Number(e.target.value))
                      }
                      disabled={!canEdit("dns_default_ttl")}
                      className={cn(inputCls, "w-28")}
                    />
                    <span className="text-xs text-muted-foreground">sec</span>
                  </div>
                </Field>
                <Field
                  label="Default Zone Type"
                  description="Pre-selected zone type when creating a new zone."
                >
                  <select
                    value={values.dns_default_zone_type ?? "primary"}
                    onChange={(e) =>
                      set("dns_default_zone_type", e.target.value)
                    }
                    disabled={!canEdit("dns_default_zone_type")}
                    className={inputCls}
                  >
                    <option value="primary">Primary</option>
                    <option value="secondary">Secondary</option>
                    <option value="stub">Stub</option>
                    <option value="forward">Forward</option>
                  </select>
                </Field>
                <Field
                  label="Default DNSSEC Validation"
                  description="Default DNSSEC validation mode for new server groups. A new group has no trust anchor, and BIND 9.20 will not load 'yes' without one, so 'yes' is set per group once it has an anchor."
                >
                  <select
                    value={values.dns_default_dnssec_validation ?? "auto"}
                    onChange={(e) =>
                      set("dns_default_dnssec_validation", e.target.value)
                    }
                    disabled={!canEdit("dns_default_dnssec_validation")}
                    className={inputCls}
                  >
                    <option value="auto">auto (recommended)</option>
                    {/* #3560: refused by the API; kept (disabled) so a
                        default stored before the refusal still displays. */}
                    <option value="yes" disabled>
                      yes — not available as a default (needs a trust anchor)
                    </option>
                    <option value="no">no — disabled</option>
                  </select>
                </Field>
                <Field
                  label="Recursive by Default"
                  description="Enable recursion when creating new server groups."
                >
                  <Toggle
                    checked={!!values.dns_recursive_by_default}
                    onChange={(v) => set("dns_recursive_by_default", v)}
                    disabled={!canEdit("dns_recursive_by_default")}
                  />
                </Field>
                <Field
                  label="DNS Agent Key"
                  description="Pre-shared key for DNS agent container auto-registration. Set DNS_AGENT_KEY env var on both the control plane and agent containers."
                >
                  <span className="rounded bg-muted px-2 py-1 text-xs font-mono text-muted-foreground">
                    configured via DNS_AGENT_KEY env var
                  </span>
                </Field>
              </>
            )}

            {activeId === "dns-auto-sync" && (
              <>
                <Field
                  label="Enable Auto-Sync"
                  description="Periodically reconcile IPAM-expected DNS records against what actually exists. Creates missing A/AAAA/PTR records and updates mismatched ones."
                >
                  <Toggle
                    checked={!!values.dns_auto_sync_enabled}
                    onChange={(v) => set("dns_auto_sync_enabled", v)}
                    disabled={!canEdit("dns_auto_sync_enabled")}
                  />
                </Field>
                <Field
                  label="Sync Interval"
                  description="How often the auto-sync job runs."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      value={values.dns_auto_sync_interval_minutes ?? 5}
                      onChange={(e) =>
                        set(
                          "dns_auto_sync_interval_minutes",
                          Number(e.target.value),
                        )
                      }
                      disabled={
                        !canEdit("dns_auto_sync_interval_minutes") ||
                        !values.dns_auto_sync_enabled
                      }
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">min</span>
                  </div>
                </Field>
                <Field
                  label="Delete Stale Records"
                  description="Also remove auto-generated DNS records whose IP has been deleted. Off by default — stale records are conservative to keep while you confirm the drift report."
                >
                  <Toggle
                    checked={!!values.dns_auto_sync_delete_stale}
                    onChange={(v) => set("dns_auto_sync_delete_stale", v)}
                    disabled={
                      !canEdit("dns_auto_sync_delete_stale") ||
                      !values.dns_auto_sync_enabled
                    }
                  />
                </Field>
                <Field
                  label="Last Run"
                  description="Timestamp of the most recent auto-sync pass."
                >
                  <span className="rounded bg-muted px-2 py-1 text-xs font-mono text-muted-foreground">
                    {values.dns_auto_sync_last_run_at
                      ? new Date(
                          values.dns_auto_sync_last_run_at,
                        ).toLocaleString()
                      : "never"}
                  </span>
                </Field>
              </>
            )}

            {activeId === "reverse-dns" && (
              <>
                <Field
                  label="Enable Reverse-DNS"
                  description="Periodically PTR-resolve IP rows with no hostname and fill the name from reverse DNS. Only allocated / reserved / static_dhcp / discovered rows are resolved; integration-owned rows (Docker / Kubernetes / Proxmox / Tailscale / UniFi / DHCP leases) are skipped since their name is authoritative upstream."
                >
                  <Toggle
                    checked={!!values.reverse_dns_enabled}
                    onChange={(v) => set("reverse_dns_enabled", v)}
                    disabled={!isSuperadmin}
                  />
                </Field>
                <Field
                  label="Sweep Interval"
                  description="How often the reverse-DNS sweep runs."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      value={values.reverse_dns_interval_minutes ?? 360}
                      onChange={(e) =>
                        set(
                          "reverse_dns_interval_minutes",
                          Number(e.target.value),
                        )
                      }
                      disabled={!isSuperadmin || !values.reverse_dns_enabled}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">min</span>
                  </div>
                </Field>
                <Field
                  label="Resolvers"
                  description="Comma-separated resolver IPs to query for PTR records. Leave blank to use the worker's system resolvers."
                >
                  <ListInput
                    value={values.reverse_dns_resolvers ?? []}
                    onChange={(list) => set("reverse_dns_resolvers", list)}
                    placeholder="10.0.0.53, 1.1.1.1 (blank = system)"
                    disabled={!isSuperadmin || !values.reverse_dns_enabled}
                    className={inputCls}
                  />
                </Field>
                <Field
                  label="Last Run"
                  description="Timestamp of the most recent reverse-DNS sweep."
                >
                  <div className="flex items-center gap-3">
                    <span className="rounded bg-muted px-2 py-1 text-xs font-mono text-muted-foreground">
                      {values.reverse_dns_last_run_at
                        ? new Date(
                            values.reverse_dns_last_run_at,
                          ).toLocaleString()
                        : "never"}
                    </span>
                    <button
                      type="button"
                      onClick={() => runReverseDns.mutate()}
                      // POST /settings/reverse-dns/run takes `write` on `settings`.
                      disabled={!canWrite || runReverseDns.isPending}
                      className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
                    >
                      {runReverseDns.isPending ? "Queuing…" : "Run now"}
                    </button>
                    {rdnsRun === "queued" && (
                      <span className="text-xs text-emerald-600 dark:text-emerald-400">
                        Sweep queued
                      </span>
                    )}
                    {rdnsRun === "error" && (
                      <span role="alert" className="text-xs text-destructive">
                        Could not queue — broker unreachable?
                      </span>
                    )}
                  </div>
                </Field>
              </>
            )}

            {activeId === "dns-delegation" && (
              <>
                <Field
                  label="Scheduled delegation checks"
                  description="Every six hours, compare each primary zone's delegation with its parent. A zone whose parent is in the same server group is compared against that group's records and its nameservers are probed; nothing leaves your install."
                >
                  <Toggle
                    checked={!!values.dns_delegation_check_enabled}
                    onChange={(v) => set("dns_delegation_check_enabled", v)}
                    disabled={!canEdit("dns_delegation_check_enabled")}
                  />
                </Field>
                <Field
                  label="Look up public parents in the public DNS"
                  description="For a zone with a public name and no parent in its group, ask a recursive resolver and then the parent's nameservers for the delegation. This sends the names of your public zones to the public DNS. Off by default; applies to the scheduled checks and to Check now."
                >
                  <Toggle
                    checked={!!values.dns_delegation_public_lookup_enabled}
                    onChange={(v) =>
                      set("dns_delegation_public_lookup_enabled", v)
                    }
                    disabled={!canEdit("dns_delegation_public_lookup_enabled")}
                  />
                </Field>
              </>
            )}

            {activeId === "dns-pull-from-server" && (
              <>
                <Field
                  label="Enable Server Sync"
                  description="Periodically reconcile each zone with its primary authoritative server in both directions. AXFR imports records on the wire but not in SpatiumDDI; any DB record not on the wire is pushed back (RFC 2136, or WinRM for a server with credentials). Additive only — never deletes on either side. Only fires against drivers that support AXFR pull (Windows DNS today)."
                >
                  <Toggle
                    checked={!!values.dns_pull_from_server_enabled}
                    onChange={(v) => set("dns_pull_from_server_enabled", v)}
                    disabled={!canEdit("dns_pull_from_server_enabled")}
                  />
                </Field>
                <Field
                  label="Sync Interval"
                  description="How often the sync job runs. Zone reads and record writes are heavier than a simple API poll — 30 minutes is a reasonable default for a lab; lower it if you expect frequent out-of-band edits in Windows DNS Manager."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      value={values.dns_pull_from_server_interval_minutes ?? 30}
                      onChange={(e) =>
                        set(
                          "dns_pull_from_server_interval_minutes",
                          Number(e.target.value),
                        )
                      }
                      disabled={
                        !canEdit("dns_pull_from_server_interval_minutes") ||
                        !values.dns_pull_from_server_enabled
                      }
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">min</span>
                  </div>
                </Field>
                <Field
                  label="Last Run"
                  description="Timestamp of the most recent pull pass."
                >
                  <span className="rounded bg-muted px-2 py-1 text-xs font-mono text-muted-foreground">
                    {values.dns_pull_from_server_last_run_at
                      ? new Date(
                          values.dns_pull_from_server_last_run_at,
                        ).toLocaleString()
                      : "never"}
                  </span>
                </Field>
              </>
            )}

            {activeId === "dhcp-lease-sync" && (
              <>
                <Field
                  label="Enable Lease Sync"
                  description="Periodically poll agentless DHCP servers (e.g. Windows DHCP, FortiGate) and upsert their active leases into SpatiumDDI. Each lease also mirrors into IPAM as an auto-from-lease row when the IP lives in a known subnet. Leases the server no longer lists are removed, and so are a Windows scope's pools and reservations that are not on the server, with a reservation's address and DNS records. Expiry is handled by the existing lease-cleanup sweep, not here."
                >
                  <Toggle
                    checked={!!values.dhcp_pull_leases_enabled}
                    onChange={(v) => set("dhcp_pull_leases_enabled", v)}
                    disabled={!canEdit("dhcp_pull_leases_enabled")}
                  />
                </Field>
                <Field
                  label="Poll Interval"
                  description="How often the sync job polls each agentless server, in seconds. Beat ticks every 10 s (the floor); 15 s is the default — near-real-time IPAM population without hammering the upstream server. Raise it (e.g. 60 / 300) if server/API latency matters more than freshness."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={10}
                      value={values.dhcp_pull_leases_interval_seconds ?? 15}
                      onChange={(e) =>
                        set(
                          "dhcp_pull_leases_interval_seconds",
                          Number(e.target.value),
                        )
                      }
                      disabled={
                        !canEdit("dhcp_pull_leases_interval_seconds") ||
                        !values.dhcp_pull_leases_enabled
                      }
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">sec</span>
                  </div>
                </Field>
                <Field
                  label="Health Check Interval"
                  description="How often agentless DHCP servers (Windows DHCP, FortiGate) are probed for reachability, in seconds (60 to 3600, default 60). Each probe is one WinRM or REST session per server. Agent-based servers (Kea) are unaffected: their status follows the agent heartbeat and is evaluated every minute."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={60}
                      max={3600}
                      value={values.dhcp_health_interval_seconds ?? 60}
                      onChange={(e) =>
                        set(
                          "dhcp_health_interval_seconds",
                          Number(e.target.value),
                        )
                      }
                      disabled={!canEdit("dhcp_health_interval_seconds")}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">sec</span>
                  </div>
                </Field>
                <Field
                  label="MAC Block Sync Interval"
                  description="How often each agentless server's MAC deny list is reconciled against the active MAC blocks, in seconds (60 to 3600, default 60). Servers with no applicable blocks and nothing previously pushed are skipped without a connection. Changing a block in the UI still pushes immediately."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={60}
                      max={3600}
                      value={values.dhcp_mac_blocks_sync_interval_seconds ?? 60}
                      onChange={(e) =>
                        set(
                          "dhcp_mac_blocks_sync_interval_seconds",
                          Number(e.target.value),
                        )
                      }
                      disabled={
                        !canEdit("dhcp_mac_blocks_sync_interval_seconds")
                      }
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">sec</span>
                  </div>
                </Field>
                <Field
                  label="Last Run"
                  description="Timestamp of the most recent poll pass."
                >
                  <span className="rounded bg-muted px-2 py-1 text-xs font-mono text-muted-foreground">
                    {values.dhcp_pull_leases_last_run_at
                      ? new Date(
                          values.dhcp_pull_leases_last_run_at,
                        ).toLocaleString()
                      : "never"}
                  </span>
                </Field>
              </>
            )}

            {activeId === "audit-forward" && (
              <AuditForwardTargets isSuperadmin={!!isSuperadmin} />
            )}

            {activeId === "icons" && <IconDefaultsSection />}

            {activeId === "dns-tld-registry" && (
              <TldRegistrySection isSuperadmin={!!isSuperadmin} />
            )}

            {activeId === "influxdb-export" && (
              <InfluxDBTargets isSuperadmin={!!isSuperadmin} />
            )}

            {activeId === "dhcp" && (
              <>
                <Field
                  label="Default DNS Servers"
                  description="Comma-separated IPs. Pre-filled as option 6 on new scopes."
                >
                  <ListInput
                    value={values.dhcp_default_dns_servers ?? []}
                    onChange={(list) => set("dhcp_default_dns_servers", list)}
                    placeholder="10.0.0.53, 10.0.0.54"
                    disabled={!isSuperadmin}
                    className={inputCls}
                  />
                </Field>
                <Field
                  label="Default Domain Name"
                  description="DHCP option 15 — the DNS domain clients should append."
                >
                  <input
                    type="text"
                    value={values.dhcp_default_domain_name ?? ""}
                    onChange={(e) =>
                      set("dhcp_default_domain_name", e.target.value)
                    }
                    placeholder="corp.example.com"
                    disabled={!canEdit("dhcp_default_domain_name")}
                    className={inputCls}
                  />
                </Field>
                <Field
                  label="Default Domain Search List"
                  description="DHCP option 119 — comma-separated search suffixes."
                >
                  <ListInput
                    value={values.dhcp_default_domain_search ?? []}
                    onChange={(list) => set("dhcp_default_domain_search", list)}
                    placeholder="corp.example.com, example.com"
                    disabled={!canEdit("dhcp_default_domain_search")}
                    className={inputCls}
                  />
                </Field>
                <Field
                  label="Default NTP Servers"
                  description="DHCP option 42 — comma-separated NTP server IPs."
                >
                  <ListInput
                    value={values.dhcp_default_ntp_servers ?? []}
                    onChange={(list) => set("dhcp_default_ntp_servers", list)}
                    placeholder="10.0.0.10, 10.0.0.11"
                    disabled={!isSuperadmin}
                    className={inputCls}
                  />
                </Field>
                <Field
                  label="Default Lease Time"
                  description="Initial lease time (seconds) for new scopes."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={60}
                      value={values.dhcp_default_lease_time ?? 86400}
                      onChange={(e) =>
                        set("dhcp_default_lease_time", Number(e.target.value))
                      }
                      disabled={!canEdit("dhcp_default_lease_time")}
                      className={cn(inputCls, "w-32")}
                    />
                    <span className="text-xs text-muted-foreground">sec</span>
                  </div>
                </Field>
              </>
            )}

            {activeId === "ip-allocation" && (
              <Field
                label="Allocation Strategy"
                description="Strategy used when auto-allocating the next IP."
              >
                <select
                  value={values.ip_allocation_strategy ?? "sequential"}
                  onChange={(e) =>
                    set("ip_allocation_strategy", e.target.value)
                  }
                  disabled={!canEdit("ip_allocation_strategy")}
                  className={inputCls}
                >
                  <option value="sequential">Sequential</option>
                  <option value="random">Random</option>
                </select>
              </Field>
            )}

            {activeId === "oui-lookup" && (
              <OUILookupSection
                values={values}
                set={set}
                isSuperadmin={isSuperadmin}
                canWrite={canWrite}
                inputCls={inputCls}
              />
            )}

            {activeId === "device-profiling" && (
              <DeviceProfilingSection
                values={values}
                set={set}
                isSuperadmin={isSuperadmin}
                inputCls={inputCls}
              />
            )}

            {activeId === "network-asn" && (
              <>
                <Field
                  label="ASN WHOIS / RDAP refresh interval"
                  description="How often each tracked ASN re-queries RDAP for registration data. Per-ASN gating on next_check_at — bumping this knob is the dial for the global cadence; one-off refresh is available from the per-row button on the ASNs page. 1–168 h range."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      max={168}
                      value={values.asn_whois_interval_hours ?? 24}
                      onChange={(e) =>
                        set("asn_whois_interval_hours", Number(e.target.value))
                      }
                      disabled={!isSuperadmin}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">hours</span>
                  </div>
                </Field>
                <Field
                  label="RPKI ROA source"
                  description="Source for the global RPKI ROA dump that feeds per-ASN ROA tracking. Cloudflare's mirror is the default — it caches well, refreshes every ~20 min, and ships JSON. RIPE NCC is the authoritative source if you'd rather skip the Cloudflare hop."
                >
                  <select
                    value={values.rpki_roa_source ?? "cloudflare"}
                    onChange={(e) => set("rpki_roa_source", e.target.value)}
                    disabled={!isSuperadmin}
                    className={inputCls}
                  >
                    <option value="cloudflare">Cloudflare (default)</option>
                    <option value="ripe">RIPE NCC</option>
                  </select>
                </Field>
                <Field
                  label="RPKI ROA refresh interval"
                  description="How often the global ROA dump is re-pulled and per-ASN rows are reconciled (INSERT / UPDATE / DELETE + state transitions). 1–168 h range."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      max={168}
                      value={values.rpki_roa_refresh_interval_hours ?? 4}
                      onChange={(e) =>
                        set(
                          "rpki_roa_refresh_interval_hours",
                          Number(e.target.value),
                        )
                      }
                      disabled={!isSuperadmin}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">hours</span>
                  </div>
                </Field>
              </>
            )}

            {activeId === "network-domains" && (
              <Field
                label="Domain WHOIS / RDAP refresh interval"
                description="How often each tracked domain re-queries its registry (RDAP, or port-43 WHOIS; a registry outside IANA's RDAP list is never asked more than daily, and .edu only by Refresh) for registrar / expiry / nameserver data. Per-domain gating on next_check_at; one-off refresh is on the per-row button. 1–168 h range."
              >
                <div className="flex items-center gap-2">
                  <input
                    type="number"
                    min={1}
                    max={168}
                    value={values.domain_whois_interval_hours ?? 24}
                    onChange={(e) =>
                      set("domain_whois_interval_hours", Number(e.target.value))
                    }
                    disabled={!isSuperadmin}
                    className={cn(inputCls, "w-24")}
                  />
                  <span className="text-xs text-muted-foreground">hours</span>
                </div>
              </Field>
            )}

            {activeId === "network-vrf" && (
              <Field
                label="Strict RD / RT validation"
                description="When ON, an ASN:N route distinguisher (or any ASN:N entry in import / export route-target lists) whose ASN portion does not match the VRF's linked ASN row returns 422 — the create / update is rejected outright. When OFF (default), the same mismatch is a non-blocking warning on the response and the row still saves. Flip ON for shops that want strict cross-cutting validation; leave OFF if you regularly carry partner / customer RDs that intentionally don't match your local AS."
              >
                <div className="flex items-center gap-3">
                  <Toggle
                    checked={!!values.vrf_strict_rd_validation}
                    onChange={(v) => set("vrf_strict_rd_validation", v)}
                    disabled={!canEdit("vrf_strict_rd_validation")}
                  />
                  <span className="text-sm text-muted-foreground">
                    {values.vrf_strict_rd_validation ? "Strict" : "Warn only"}
                  </span>
                </div>
              </Field>
            )}

            {activeId === "ai-digest" && (
              <Field
                label="Daily Operator Digest"
                description="Fires daily at 08:00 UTC. Picks the highest-priority enabled AI provider, summarises the last 24 h of activity, and dispatches the result as an info-severity `kind=digest` payload of resource type `ai.digest` to the enabled audit-forward targets whose own minimum severity and resource type filters accept it. A target set to warn and above, or one whose resource types leave out `ai.digest`, never receives the digest (filter on `resource_types: ['ai.digest']` on a target to route digests separately from alerts). Default OFF — turn ON once you have an AI provider and at least one such audit-forward target wired up."
              >
                <div className="flex items-center gap-3">
                  <Toggle
                    checked={!!values.ai_daily_digest_enabled}
                    onChange={(v) => set("ai_daily_digest_enabled", v)}
                    disabled={!isSuperadmin}
                  />
                  <span className="text-sm text-muted-foreground">
                    {values.ai_daily_digest_enabled ? "Enabled" : "Disabled"}
                  </span>
                </div>
              </Field>
            )}

            {activeId === "password-policy" && (
              <>
                <Field
                  label="Minimum length"
                  description="Between 6 and 72 characters. Passwords longer than 72 bytes are refused (bcrypt only hashes the first 72), so the minimum cannot go above 72."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={6}
                      max={72}
                      value={values.password_min_length ?? 12}
                      onChange={(e) =>
                        set("password_min_length", Number(e.target.value))
                      }
                      disabled={!isSuperadmin}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">chars</span>
                  </div>
                </Field>
                <Field
                  label="Require uppercase letter"
                  description="At least one A–Z."
                >
                  <Toggle
                    checked={!!values.password_require_uppercase}
                    onChange={(v) => set("password_require_uppercase", v)}
                    disabled={!isSuperadmin}
                  />
                </Field>
                <Field
                  label="Require lowercase letter"
                  description="At least one a–z."
                >
                  <Toggle
                    checked={!!values.password_require_lowercase}
                    onChange={(v) => set("password_require_lowercase", v)}
                    disabled={!isSuperadmin}
                  />
                </Field>
                <Field label="Require digit" description="At least one 0–9.">
                  <Toggle
                    checked={!!values.password_require_digit}
                    onChange={(v) => set("password_require_digit", v)}
                    disabled={!isSuperadmin}
                  />
                </Field>
                <Field
                  label="Require symbol"
                  description="At least one ASCII punctuation character (e.g. ! @ # $)."
                >
                  <Toggle
                    checked={!!values.password_require_symbol}
                    onChange={(v) => set("password_require_symbol", v)}
                    disabled={!isSuperadmin}
                  />
                </Field>
                <Field
                  label="Password history"
                  description="Block reuse of the last N passwords. 0 disables. Capped at 24."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={0}
                      max={24}
                      value={values.password_history_count ?? 5}
                      onChange={(e) =>
                        set("password_history_count", Number(e.target.value))
                      }
                      disabled={!isSuperadmin}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">
                      previous
                    </span>
                  </div>
                </Field>
                <Field
                  label="Maximum password age"
                  description="Force a password change on the next login after this many days. 0 disables. Applies to local-auth users only — external-IdP users carry their own rotation policy."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={0}
                      max={3650}
                      value={values.password_max_age_days ?? 0}
                      onChange={(e) =>
                        set("password_max_age_days", Number(e.target.value))
                      }
                      disabled={!isSuperadmin}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">days</span>
                  </div>
                </Field>
              </>
            )}

            {activeId === "account-lockout" && (
              <>
                <Field
                  label="Failure threshold"
                  description="Number of bad-password attempts inside the rolling window that triggers lockout. 0 disables the feature entirely."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={0}
                      max={100}
                      value={values.lockout_threshold ?? 0}
                      onChange={(e) =>
                        set("lockout_threshold", Number(e.target.value))
                      }
                      disabled={!isSuperadmin}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">
                      attempts
                    </span>
                  </div>
                </Field>
                <Field
                  label="Lockout duration"
                  description="How long the account stays locked once the threshold is hit. A superadmin can clear the lock manually from the Users page."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={values.lockout_duration_minutes ?? 15}
                      onChange={(e) =>
                        set("lockout_duration_minutes", Number(e.target.value))
                      }
                      disabled={!isSuperadmin}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">min</span>
                  </div>
                </Field>
                <Field
                  label="Failure reset window"
                  description="Failures older than this many minutes are forgiven before the next attempt. So a 5-failure threshold with a 15 min window doesn't lock anyone out for one fail every hour."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={values.lockout_reset_minutes ?? 15}
                      onChange={(e) =>
                        set("lockout_reset_minutes", Number(e.target.value))
                      }
                      disabled={!isSuperadmin}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">min</span>
                  </div>
                </Field>
              </>
            )}

            {activeId === "maintenance-mode" && (
              <>
                <Field
                  label="Maintenance mode"
                  description="When enabled, the platform goes read-only: all create / update / delete requests are rejected with HTTP 503 for non-superadmins. You can always turn it back off here as a superadmin."
                >
                  <Toggle
                    checked={!!values.maintenance_mode_enabled}
                    onChange={(v) => set("maintenance_mode_enabled", v)}
                    disabled={!isSuperadmin}
                  />
                </Field>
                <Field
                  label="Operator message"
                  description="Optional. Shown in the read-only banner across every page and in the 503 response body. Max 500 characters."
                >
                  <textarea
                    rows={3}
                    maxLength={500}
                    value={values.maintenance_message ?? ""}
                    onChange={(e) => set("maintenance_message", e.target.value)}
                    disabled={!isSuperadmin}
                    placeholder="e.g. Scheduled DB migration in progress — back at 02:00 UTC."
                    className={cn(inputCls, "w-96 max-w-full")}
                  />
                </Field>
                {values.maintenance_mode_enabled &&
                  values.maintenance_started_at && (
                    <Field
                      label="Active since"
                      description="When this maintenance window was started (server-stamped)."
                    >
                      <span className="text-sm text-muted-foreground">
                        {new Date(
                          values.maintenance_started_at,
                        ).toLocaleString()}
                      </span>
                    </Field>
                  )}
              </>
            )}

            {activeId === "data-retention" && (
              <DataRetentionSection
                values={values}
                set={set}
                isSuperadmin={isSuperadmin}
                inputCls={inputCls}
              />
            )}

            {activeId === "session" && (
              <>
                <Field
                  label="Session Timeout"
                  description="Minutes of inactivity before session expires (0 = disabled)."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={0}
                      value={values.session_timeout_minutes ?? 60}
                      onChange={(e) =>
                        set("session_timeout_minutes", Number(e.target.value))
                      }
                      disabled={!isSuperadmin}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">min</span>
                  </div>
                </Field>
                <Field
                  label="Auto-Logout Warning"
                  description="Minutes before expiry to show a logout warning (0 = disabled)."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={0}
                      value={values.auto_logout_minutes ?? 0}
                      onChange={(e) =>
                        set("auto_logout_minutes", Number(e.target.value))
                      }
                      disabled={!isSuperadmin}
                      className={cn(inputCls, "w-24")}
                    />
                    <span className="text-xs text-muted-foreground">min</span>
                  </div>
                </Field>
              </>
            )}

            {activeId === "agent-bootstrap-keys" && (
              <AgentBootstrapKeysSection />
            )}

            {activeId === "subnet-tree" && (
              <Field
                label="Default Expanded Depth"
                description="How many levels of the tree are expanded by default."
              >
                <input
                  type="number"
                  min={0}
                  max={10}
                  value={values.subnet_tree_default_expanded_depth ?? 2}
                  onChange={(e) =>
                    set(
                      "subnet_tree_default_expanded_depth",
                      Number(e.target.value),
                    )
                  }
                  disabled={!canEdit("subnet_tree_default_expanded_depth")}
                  className={cn(inputCls, "w-20")}
                />
              </Field>
            )}

            {activeId === "updates" && (
              <>
                {versionInfo && <UpdateCheckError info={versionInfo} />}
                <Field
                  label="Check for GitHub Releases"
                  description="Once a day, ask GitHub whether a newer SpatiumDDI release exists, so the UI can show an update pill."
                >
                  <Toggle
                    checked={!!values.github_release_check_enabled}
                    onChange={(v) => set("github_release_check_enabled", v)}
                    disabled={!isSuperadmin}
                  />
                </Field>
                {/* The privacy statement (docs/PRIVACY.md) names this as the
                    one connection that is on by default, so the screen that
                    turns it off has to say exactly what it sends — an
                    unlabelled switch is what makes a reader assume the worst. */}
                <p className="pb-2 text-xs leading-relaxed text-muted-foreground">
                  Unauthenticated <code>GET</code> to{" "}
                  <code>api.github.com</code> — no token, and nothing about this
                  install is sent: no version, no counts, no identifiers. GitHub
                  sees this server&rsquo;s IP address and an HTTP User-Agent,
                  and the SpatiumDDI project receives nothing (there is no
                  project-controlled endpoint). This is the only outbound
                  connection SpatiumDDI makes that you did not configure;
                  turning it off closes it entirely and nothing else changes.
                  See the{" "}
                  <a
                    className="underline hover:text-foreground"
                    href="https://www.spatiumddi.com/PRIVACY.html"
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    privacy statement
                  </a>{" "}
                  for every other connection the product can make.
                </p>
              </>
            )}

            {activeId === "utilization" && (
              <>
                <Field
                  label="Warning Threshold"
                  description="Utilization percentage to show amber warning."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={0}
                      max={100}
                      value={values.utilization_warn_threshold ?? 80}
                      onChange={(e) =>
                        set(
                          "utilization_warn_threshold",
                          Number(e.target.value),
                        )
                      }
                      disabled={!canEdit("utilization_warn_threshold")}
                      className={cn(inputCls, "w-20")}
                    />
                    <span className="text-xs text-muted-foreground">%</span>
                  </div>
                </Field>
                <Field
                  label="Critical Threshold"
                  description="Utilization percentage to show red critical indicator."
                >
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={0}
                      max={100}
                      value={values.utilization_critical_threshold ?? 95}
                      onChange={(e) =>
                        set(
                          "utilization_critical_threshold",
                          Number(e.target.value),
                        )
                      }
                      disabled={!canEdit("utilization_critical_threshold")}
                      className={cn(inputCls, "w-20")}
                    />
                    <span className="text-xs text-muted-foreground">%</span>
                  </div>
                </Field>
                <Field
                  label="IPv4 Max Prefix for Reporting"
                  description="Exclude subnets smaller than this from the dashboard heatmap, Top Subnets and alerts (the Dashboard's address totals still count every subnet). Default 29 excludes /30, /31, /32 (PTP links, single-host). Set to 32 to disable."
                >
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-muted-foreground">/</span>
                    <input
                      type="number"
                      min={0}
                      max={32}
                      value={values.utilization_max_prefix_ipv4 ?? 29}
                      onChange={(e) =>
                        set(
                          "utilization_max_prefix_ipv4",
                          Number(e.target.value),
                        )
                      }
                      disabled={!canEdit("utilization_max_prefix_ipv4")}
                      className={cn(inputCls, "w-20")}
                    />
                  </div>
                </Field>
                <Field
                  label="IPv6 Max Prefix for Reporting"
                  description="Exclude subnets smaller than this from the dashboard heatmap, Top Subnets and alerts (the Dashboard's address totals still count every subnet). Default 126 excludes /127 (RFC 6164 PTP) and /128. Set to 128 to disable."
                >
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-muted-foreground">/</span>
                    <input
                      type="number"
                      min={0}
                      max={128}
                      value={values.utilization_max_prefix_ipv6 ?? 126}
                      onChange={(e) =>
                        set(
                          "utilization_max_prefix_ipv6",
                          Number(e.target.value),
                        )
                      }
                      disabled={!canEdit("utilization_max_prefix_ipv6")}
                      className={cn(inputCls, "w-20")}
                    />
                  </div>
                </Field>
              </>
            )}
          </fieldset>
        </div>
      </main>
    </div>
  );
}
