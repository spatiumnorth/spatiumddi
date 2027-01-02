import { integrationsGridClasses } from "@/lib/integrationsGrid";
import {
  Children,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useDismissableMenu } from "@/hooks/useDismissableMenu";
import { useQuery, useQueries, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Ban,
  Boxes,
  CalendarClock,
  Check,
  ChevronDown,
  ClipboardCheck,
  Clock,
  Cloud,
  Container as ContainerIcon,
  Cpu,
  FileDown,
  FileText,
  Flame,
  Globe,
  Globe2,
  HardDrive,
  Hash,
  KeyRound,
  Layers,
  Lock,
  Network,
  Plug,
  Radio,
  RefreshCw,
  Route,
  Server,
  Bird,
  Database,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Waypoints,
  Wifi,
  X,
} from "lucide-react";
import {
  ipamApi,
  dnsApi,
  dhcpApi,
  natApi,
  auditApi,
  settingsApi,
  kubernetesApi,
  dockerApi,
  proxmoxApi,
  opnsenseApi,
  panosApi,
  fortinetApi,
  merakiApi,
  cloudApi,
  netbirdApi,
  vsphereApi,
  ddiMirrorApi,
  tailscaleApi,
  unifiApi,
  platformHealthApi,
  asnsApi,
  vrfsApi,
  domainsApi,
  alertsApi,
  conformityApi,
  dashboardsApi,
  dnsThreatApi,
  tlsCertsApi,
  newDeviceApi,
  lookingGlassApi,
  type IPSpace,
  type Subnet,
  type DNSServer,
  formatApiError,
  type DHCPServer,
  type DHCPServerGroup,
  type DNSServerGroup,
  type KubernetesCluster,
  type DockerHost,
  type ProxmoxNode,
  type OPNsenseRouter,
  type PANOSFirewall,
  type FortinetFirewall,
  type MerakiOrg,
  type CloudEndpoint,
  type NetbirdInstance,
  type VSphereTarget,
  type DDIMirrorTarget,
  type TailscaleTenant,
  type UnifiController,
  type PlatformHealthResponse,
  type PlatformHealthStatus,
  type ASNRead,
  type VRF,
  type Domain,
  type AlertEvent,
  type ConfigApplyStatus,
  type AlertRule,
  type ConformityResultPage,
  type ConformitySummary,
  type NetworkDashboardSummary,
  type IntegrationsDashboardSummary,
  type IntegrationsDashboardPanel,
  type SecurityDashboardSummary,
  aiWatchApi,
} from "@/lib/api";
import { registryAnswered } from "@/lib/domainWhois";
import { cn } from "@/lib/utils";
import { tabListProps, tabProps } from "@/components/ui/tabs";
import { countNoun } from "@/lib/count-noun";
import { includeInUtilization } from "@/lib/utilization";
import { useSessionState } from "@/lib/useSessionState";
import { safeLocalStorage } from "@/lib/safeStorage";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import { AgentVersionSummary } from "@/components/AgentVersionSummary";
import { usePermissions } from "@/hooks/usePermissions";
import { ListEmpty, ListReadError } from "@/components/ui/list-read-error";
import { isRefused, pollUnlessRefused } from "@/lib/refusal";
import { poolOccupancyTone } from "@/lib/pool-occupancy-tone";
import { useModuleOn } from "@/hooks/useModuleOn";
import {
  type UtilizationThresholds,
  useUtilizationThresholds,
  utilizationBand,
} from "@/hooks/useUtilizationThresholds";
import { DHCPTrafficCard, DNSQueryRateCard } from "@/components/MetricsCharts";
import { HA_V4_ONLY_NOTE } from "@/lib/dhcpHa";
import { activityTone } from "@/lib/activity-tone";
import { passRate, passRateText } from "@/lib/conformity";
import {
  isPartialApply,
  PARTIAL_APPLY_EXPLAIN,
  partialApplyDetail,
} from "@/lib/configApply";
import { WidgetErrorBoundary } from "@/components/WidgetErrorBoundary";
import { CredentialChip } from "@/components/CredentialChip";
import { cardTargets } from "@/lib/credential-chip";

/**
 * Dashboard — the home page.
 *
 * Layout:
 *   1. Title row with a live status strip (subnet count + aggregated
 *      health pill) and a "last updated" marker.
 *   2. Six KPI cards — IP Spaces, Subnets, Allocated IPs, Utilization %,
 *      DNS Zones, Servers (DNS + DHCP aggregate).
 *   3. Subnet Utilization Heatmap — every subnet as a colored cell.
 *      The hero element of the page; gives instant at-a-glance signal on
 *      where capacity pressure is.
 *   4. Two-column row — Top Subnets by Utilization (left) + Live
 *      Activity feed (right, audit-log-driven, auto-refreshing).
 *   5. Services panel — all DNS + DHCP servers with status dots.
 *
 * Two time-series cards under the activity row render DNS query rate
 * (BIND9 statistics-channels) and DHCP traffic (Kea statistic-get-all)
 * from the per-server `metric_sample` tables — empty when no agent
 * has reported yet.
 */

// ── Small building blocks ───────────────────────────────────────────────────

type Tone = "default" | "good" | "warn" | "bad" | "info";

const TONE_CLASS: Record<Tone, { value: string; accent: string }> = {
  default: { value: "text-foreground", accent: "bg-muted" },
  good: {
    value: "text-emerald-600 dark:text-emerald-400",
    accent: "bg-emerald-500",
  },
  warn: { value: "text-amber-600 dark:text-amber-400", accent: "bg-amber-500" },
  bad: { value: "text-red-600 dark:text-red-400", accent: "bg-red-500" },
  info: { value: "text-blue-600 dark:text-blue-400", accent: "bg-blue-500" },
};

/** What a read held back for want of a grant reports: the server's 403. */
const WITHHELD = Object.assign(new Error("Forbidden"), {
  response: { status: 403 },
});

/** The integrations rollup takes read on any one of these; mirrors
 *  `_INTEGRATION_RESOURCE_TYPES` in dashboards/integrations.py. */
const INTEGRATION_RESOURCE_TYPES = [
  "kubernetes_cluster",
  "docker_host",
  "proxmox_node",
  "tailscale_tenant",
  "unifi_controller",
  "cloud_endpoint",
  "opnsense_router",
  "netbird_instance",
  "panos_firewall",
  "fortinet_firewall",
  "meraki_org",
  "vsphere_target",
  "ddi_mirror_target",
];

/** Whether to send a dashboard read (#6365). ``may`` enables the query;
 *  ``error`` is what a held-back read shows in place of its data;
 *  ``checking`` is true while the permissions are still being read. A failed
 *  permissions read says nothing about the role, so the read is sent and the
 *  server answers it. */
function useReadGate() {
  const { can, hasAnyGrantFor, isLoading, isError } = usePermissions();
  const gate = (allowed: boolean) => {
    const may = isError || allowed;
    return {
      may,
      checking: !may && isLoading,
      error: may || isLoading ? null : WITHHELD,
    };
  };
  return {
    /** Read on any one of ``types``, not scoped to an instance. */
    read: (...types: string[]) => gate(types.some((t) => can("read", t))),
    /** For a list route that also answers a grant on a single instance. */
    readScoped: (type: string) => gate(hasAnyGrantFor("read", type)),
  };
}

function KpiCard({
  label,
  value,
  sub,
  icon: Icon,
  tone = "default",
  to,
}: {
  label: string;
  value: string | number;
  sub?: React.ReactNode;
  icon: React.ElementType;
  tone?: Tone;
  to?: string;
}) {
  const cls = TONE_CLASS[tone];
  const inner = (
    <div className="group relative rounded-lg border bg-card p-4 transition-colors hover:bg-accent/40">
      {/* Accent stripe */}
      <div
        className={cn(
          "absolute inset-y-0 left-0 w-0.5 rounded-l-lg",
          cls.accent,
        )}
      />
      <div className="flex items-center justify-between">
        <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
          {label}
        </p>
        <Icon className="h-3.5 w-3.5 text-muted-foreground" />
      </div>
      <p className={cn("mt-2 text-2xl font-bold tabular-nums", cls.value)}>
        {value}
      </p>
      {sub && <p className="mt-0.5 text-[11px] text-muted-foreground">{sub}</p>}
    </div>
  );
  return to ? <Link to={to}>{inner}</Link> : inner;
}

/**
 * The one definition of "needs attention" for a DNS / DHCP agent (#2755).
 * The KPI tile, the panel of the same name and the header all count from
 * this, so they cannot disagree about which agents are in the set.
 *
 * Unreachable or error; any config-apply verdict other than ok (a partial
 * apply, zones refused, included); or a daemon the agent reports as not
 * serving. NULL verdicts are UNKNOWN and are not failures.
 */
function agentNeedsAttention(s: {
  status?: string | null;
  config_apply_status?: string | null;
  daemon_not_serving?: boolean | null;
}): boolean {
  return (
    s.status === "unreachable" ||
    s.status === "error" ||
    (s.config_apply_status != null && s.config_apply_status !== "ok") ||
    s.daemon_not_serving === true
  );
}

function UtilColor(percent: number, t: UtilizationThresholds): string {
  // Amber and red sit at Settings' Warning / Critical Threshold (#3539), the
  // same lines the IPAM tree and the page's counts use; below the warning
  // line only the green shade steps with fill.
  if (percent >= t.critical) return "bg-red-500";
  if (percent >= t.warn) return "bg-amber-400";
  if (percent >= 50) return "bg-emerald-500";
  if (percent >= 25) return "bg-emerald-400";
  if (percent > 0) return "bg-emerald-300";
  return "bg-muted/60 dark:bg-muted/40";
}

/** The heatmap legend: each swatch labelled with the percentage its colour
 *  starts at, matching ``UtilColor``. A green step at or above the warning
 *  line, and an amber step when warning is not below critical, are never
 *  drawn, so they are left out rather than listed out of order (#3539). */
function heatmapLegend(
  t: UtilizationThresholds,
): { cls: string; label: string }[] {
  const entries: { cls: string; label: string }[] = [];
  if (t.warn > 0 && t.critical > 0) {
    entries.push({ cls: "bg-muted/60", label: "0%" });
    entries.push({ cls: "bg-emerald-300", label: ">0" });
  }
  for (const [start, cls] of [
    [25, "bg-emerald-400"],
    [50, "bg-emerald-500"],
  ] as const) {
    if (start < t.warn && start < t.critical) {
      entries.push({ cls, label: String(start) });
    }
  }
  if (t.warn < t.critical) {
    entries.push({ cls: "bg-amber-400", label: String(t.warn) });
  }
  entries.push({ cls: "bg-red-500", label: String(t.critical) });
  return entries;
}

/** One entry in the Overview inventory strip (#942) — a value, its unit,
 *  and the same click-through the KPI card it replaced had. */
function InventoryStat({
  value,
  label,
  singular,
  to,
  title,
  tone,
}: {
  value: string | number;
  label: string;
  /** Label for a value of exactly 1 (#4372); omit for non-count labels. */
  singular?: string;
  to: string;
  title?: string;
  tone?: "warn" | "bad";
}) {
  return (
    <Link
      to={to}
      title={title}
      className="inline-flex items-baseline gap-1.5 rounded px-2 py-0.5 transition-colors hover:bg-accent/60"
    >
      <span
        className={cn(
          "font-semibold tabular-nums",
          tone === "bad"
            ? "text-red-600 dark:text-red-400"
            : tone === "warn"
              ? "text-amber-600 dark:text-amber-400"
              : "text-foreground",
        )}
      >
        {value}
      </span>
      <span className="text-muted-foreground">
        {value === 1 && singular ? singular : label}
      </span>
    </Link>
  );
}

/** True for an IPv6 prefix, whose capacity numbers are not comparable
 *  to a v4 subnet's and must not be rendered as if they were. */
function isV6(network: string): boolean {
  return network.includes(":");
}

/**
 * Capacity label for one subnet row (#942).
 *
 * A v6 prefix's ``total_ips`` is astronomical: a /64 is 2^64, which
 * crosses `Number.MAX_SAFE_INTEGER` on the way through JSON and renders
 * as "9223372036854776000" — a number that is both wrong and wide
 * enough to wrap the row. The page already refuses to fold v6 into the
 * aggregate totals for exactly this reason (see the reportingV4 /
 * reportingV6 split); rows follow the same rule and show the allocation
 * count alone, which is the only half that means anything.
 */
function capacityLabel(subnet: {
  network: string;
  allocated_ips: number;
  total_ips: number;
}): string {
  if (isV6(subnet.network)) {
    return `${subnet.allocated_ips.toLocaleString()} alloc`;
  }
  return `${subnet.allocated_ips.toLocaleString()} / ${subnet.total_ips.toLocaleString()}`;
}

export function UtilizationBar({
  percent,
  network,
  tone,
}: {
  percent: number;
  /** When this is a v6 prefix the bar renders n/a: "0%" of a /64 is
   *  true, useless, and indistinguishable from an empty v4 subnet. */
  network?: string;
  /** Fill class for a bar that is not subnet utilization (a DHCP pool's
   *  occupancy), which Settings' IPAM thresholds do not govern. */
  tone?: string;
}) {
  const thresholds = useUtilizationThresholds();
  if (network && isV6(network)) {
    return (
      <div className="flex items-center gap-2">
        <div className="h-1.5 flex-1 rounded-full bg-muted/40" />
        <span
          className="w-10 text-right text-xs text-muted-foreground/50"
          title="Utilization is not meaningful for an IPv6 prefix"
        >
          n/a
        </span>
      </div>
    );
  }
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 flex-1 rounded-full bg-muted overflow-hidden">
        <div
          className={cn(
            "h-full rounded-full transition-all",
            tone ?? UtilColor(percent, thresholds),
          )}
          style={{ width: `${Math.min(percent, 100)}%` }}
        />
      </div>
      <span className="w-10 text-right text-xs tabular-nums text-muted-foreground">
        {percent.toFixed(0)}%
      </span>
    </div>
  );
}

/**
 * Utilisation heatmap. Every managed subnet is one cell; the cell color
 * is keyed to its `utilization_percent`. Hover fires a native tooltip
 * (title attr) so no portal machinery is needed. Clicking jumps to the
 * IPAM page — keeps the dashboard as a launcher rather than a dead
 * end. Cells stay square at every breakpoint via aspect-square +
 * grid-cols-autofill.
 */
export function SubnetHeatmap({
  subnets,
  unreadable = null,
}: {
  subnets: Subnet[];
  /** Set when the subnet read failed or was refused (#2754): the heatmap
   *  says so rather than "No subnets yet". */
  unreadable?: string | null;
}) {
  const thresholds = useUtilizationThresholds();
  if (unreadable) {
    return (
      <div className="rounded-lg border border-dashed p-8 text-center">
        <Network className="mx-auto mb-2 h-8 w-8 text-muted-foreground/30" />
        <p className="text-xs text-muted-foreground">
          Subnet utilization is not shown: {unreadable}.
        </p>
      </div>
    );
  }
  if (subnets.length === 0) {
    return (
      <div className="rounded-lg border border-dashed p-8 text-center">
        <Network className="mx-auto mb-2 h-8 w-8 text-muted-foreground/30" />
        <p className="text-xs text-muted-foreground">
          No subnets yet — create an IP space + subnet to light up the heatmap.
        </p>
      </div>
    );
  }
  const active = subnets.filter((s) => s.total_ips > 0);
  const avg =
    active.length > 0
      ? active.reduce((s, n) => s + n.utilization_percent, 0) / active.length
      : 0;
  const sorted = [...active]
    .map((s) => s.utilization_percent)
    .sort((a, b) => a - b);
  const p95Index = Math.max(0, Math.floor(sorted.length * 0.95) - 1);
  const p95 = sorted.length > 0 ? sorted[p95Index] : 0;
  const hot = active.filter(
    (s) => s.utilization_percent >= thresholds.critical,
  ).length;

  return (
    <div className="rounded-lg border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
        <div className="flex min-w-0 items-center gap-2">
          <span className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500" />
          <h3 className="text-xs font-semibold uppercase tracking-wider">
            Subnet Utilization
          </h3>
          <span className="text-[11px] text-muted-foreground">
            / {subnets.length} subnet{subnets.length === 1 ? "" : "s"}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11px]">
          {heatmapLegend(thresholds).map((e) => (
            <div key={e.cls} className="flex items-center gap-1">
              <span
                className={cn("inline-block h-2.5 w-2.5 rounded-sm", e.cls)}
              />
              <span className="text-muted-foreground">{e.label}</span>
            </div>
          ))}
        </div>
      </div>
      <div className="p-4">
        <div
          className="grid gap-1.5"
          style={{
            gridTemplateColumns: "repeat(auto-fill, minmax(28px, 1fr))",
          }}
        >
          {subnets.map((s) => (
            <Link
              key={s.id}
              to={`/ipam?subnet=${s.id}`}
              title={`${s.network}${s.name ? ` — ${s.name}` : ""}\n${
                isV6(s.network)
                  ? capacityLabel(s)
                  : `${s.utilization_percent.toFixed(1)}% · ${capacityLabel(s)}`
              }`}
              className={cn(
                "aspect-square rounded transition-all hover:scale-110 hover:ring-2 hover:ring-primary/40",
                UtilColor(s.utilization_percent, thresholds),
              )}
            />
          ))}
        </div>
        {active.length > 0 && (
          <div className="mt-4 flex items-center justify-between border-t pt-3 text-[11px] text-muted-foreground">
            <span>// hover a cell to inspect · click to open</span>
            <div className="flex gap-4 tabular-nums">
              <span>
                <span className="text-muted-foreground/70">AVG</span>{" "}
                <span className="font-semibold text-foreground">
                  {avg.toFixed(1)}%
                </span>
              </span>
              <span>
                <span className="text-muted-foreground/70">P95</span>{" "}
                <span className="font-semibold text-foreground">
                  {p95.toFixed(0)}%
                </span>
              </span>
              <span>
                <span className="text-muted-foreground/70">HOT</span>{" "}
                <span
                  className={cn(
                    "font-semibold",
                    hot > 0 ? "text-red-500" : "text-foreground",
                  )}
                >
                  {hot}
                </span>
              </span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * Audit-log-driven live activity feed. One row per audit entry, color-
 * coded by action family (create=green, update=blue, delete=red,
 * denied=amber, failed=red, login/logout=purple). Clickable rows link
 * to the audit log page where the user can filter more.
 */
function ActionBadge({ action, result }: { action: string; result: string }) {
  // Map both action and result to one of a few colour families.
  const { tone, label } = activityTone(action, result);

  const cls = TONE_CLASS[tone];
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        className={cn("inline-block h-1.5 w-1.5 rounded-full", cls.accent)}
      />
      <span className={cn("font-semibold tracking-wider", cls.value)}>
        {label}
      </span>
    </span>
  );
}

function humanTime(ts: string): string {
  const d = new Date(ts);
  const now = Date.now();
  const diff = Math.floor((now - d.getTime()) / 1000);
  if (diff < 10) return "just now";
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return d.toLocaleDateString();
}

// Future-facing companion to ``humanTime`` — ``humanTime`` is a
// past-only "N ago" formatter that collapses every future timestamp to
// "just now". Use this for expiry dates (e.g. RPKI ROA ``valid_to``)
// that are by definition in the future.
function futureTime(ts: string): string {
  const d = new Date(ts);
  const diff = Math.floor((d.getTime() - Date.now()) / 1000);
  if (diff <= 0) return "expired";
  if (diff < 3600) return `in ${Math.max(1, Math.floor(diff / 60))}m`;
  if (diff < 86400) return `in ${Math.floor(diff / 3600)}h`;
  const days = Math.floor(diff / 86400);
  if (days <= 90) return `in ${days}d`;
  return d.toLocaleDateString();
}

// ── Status chip ─────────────────────────────────────────────────────────────

function StatusChip({
  tone,
  label,
  title,
}: {
  tone: "green" | "amber" | "red" | "gray";
  label: string;
  title?: string;
}) {
  const cls =
    tone === "green"
      ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-400"
      : tone === "amber"
        ? "bg-amber-100 text-amber-700 dark:bg-amber-900/40 dark:text-amber-400"
        : tone === "red"
          ? "bg-red-100 text-red-700 dark:bg-red-900/40 dark:text-red-400"
          : "bg-muted text-muted-foreground";
  return (
    <span
      title={title}
      className={cn(
        "inline-flex items-center rounded-full px-2 py-0.5 text-[10px] font-semibold",
        cls,
        title && "cursor-help",
      )}
    >
      {label}
    </span>
  );
}

/**
 * Agents needing attention (#942).
 *
 * The KPI card above counts these; this names them. A card reading "4
 * agents needing attention" that navigates to a page which does not show
 * those four is the same defect as the old alerts pill, and here no
 * single link can be honest — the set spans DNS and DHCP servers across
 * different groups, and both pages restore their last-visited selection,
 * so a bare `/dns` lands on whatever zone the operator was reading last.
 *
 * Each row therefore deep-links to the group whose server list contains
 * that server: DNSPage restores from ``group`` (defaulting to its servers
 * tab) and DHCPPage from ``group``.
 */
function AttentionAgentsPanel({
  servers,
  dnsGroups,
  dhcpGroups,
  dhcpGroupsFailed = false,
}: {
  servers: {
    id: string;
    name: string;
    status: string;
    kind: "dns" | "dhcp";
    group_id?: string;
    server_group_id?: string | null;
    config_apply_status?: ConfigApplyStatus | null;
    config_apply_error?: string | null;
    daemon_status?: string | null;
    daemon_reason?: string | null;
    daemon_not_serving?: boolean | null;
  }[];
  dnsGroups: DNSServerGroup[];
  dhcpGroups: DHCPServerGroup[];
  /** The DHCP groups read failed (#5138): a server that names a group we
   *  could not read is unknown, not "ungrouped". */
  dhcpGroupsFailed?: boolean;
}) {
  function groupFor(s: (typeof servers)[number]): {
    id: string | null;
    name: string;
  } {
    if (s.kind === "dns") {
      const g = dnsGroups.find((x) => x.id === s.group_id);
      return { id: g?.id ?? null, name: g?.name ?? "ungrouped" };
    }
    const g = dhcpGroups.find((x) => x.id === s.server_group_id);
    if (!g && dhcpGroupsFailed && s.server_group_id)
      return { id: s.server_group_id, name: "—" };
    return { id: g?.id ?? null, name: g?.name ?? "ungrouped" };
  }

  return (
    <div className="rounded-lg border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Cpu className="h-3.5 w-3.5 text-red-500" />
          <h3 className="text-xs font-semibold uppercase tracking-wider">
            Agents needing attention ({servers.length})
          </h3>
          <span className="text-[11px] text-muted-foreground">
            paused and maintenance-mode servers excluded
          </span>
        </div>
      </div>
      <div className="overflow-x-auto">
        <div className="min-w-[520px] divide-y">
          {servers.map((s) => {
            const group = groupFor(s);
            const to =
              group.id === null
                ? s.kind === "dns"
                  ? "/dns"
                  : "/dhcp"
                : `/${s.kind}?group=${group.id}`;
            const unreachable =
              s.status === "unreachable" || s.status === "error";
            return (
              <Link
                key={`${s.kind}-${s.id}`}
                to={to}
                className="flex items-center gap-3 px-4 py-2 text-[11px] transition-colors hover:bg-accent/40"
              >
                <span className="inline-block h-1.5 w-1.5 flex-shrink-0 rounded-full bg-red-500" />
                <span
                  className="w-40 flex-shrink-0 truncate font-semibold"
                  title={s.name}
                >
                  {s.name}
                </span>
                <span className="w-12 flex-shrink-0 uppercase text-muted-foreground">
                  {s.kind}
                </span>
                <span
                  className="w-32 flex-shrink-0 truncate text-muted-foreground"
                  title={group.name}
                >
                  {group.name}
                </span>
                <span className="flex flex-1 flex-wrap items-center gap-1.5">
                  {unreachable && (
                    <StatusChip
                      tone="red"
                      label={s.status}
                      title="The health probe cannot reach this server."
                    />
                  )}
                  <ConfigApplyChip
                    status={s.config_apply_status ?? null}
                    error={s.config_apply_error}
                  />
                  <DaemonChip
                    notServing={s.daemon_not_serving ?? null}
                    status={s.daemon_status ?? null}
                    reason={s.daemon_reason}
                  />
                </span>
              </Link>
            );
          })}
        </div>
      </div>
    </div>
  );
}

/**
 * Open alerts rollup (#942).
 *
 * The alerts framework fires into `alert_event`, and until now the
 * dashboard surfaced none of it — the header pill did arithmetic of its
 * own and the Compliance tab showed a compliance-filtered slice. So the
 * home page could look calm while the alerting was lit up.
 *
 * Shares its query with the header pill (one key, one fetch); the events
 * arrive newest-first from the API.
 */
function OpenAlertsPanel({
  events,
  failed = false,
  error,
  truncated = false,
}: {
  events: AlertEvent[];
  /** The fetch failed. Distinct from "no open alerts" — see below. */
  failed?: boolean;
  /** The fetch's error, so a refusal reads as one rather than as an outage
   *  (#3456): the IPAM / DNS / DHCP Editor roles hold no `read alert`. */
  error?: unknown;
  /** The response came back at the fetch cap, so the count is a floor. */
  truncated?: boolean;
}) {
  const bySeverity = {
    critical: events.filter((e) => e.severity === "critical").length,
    warning: events.filter((e) => e.severity === "warning").length,
    info: events.filter((e) => e.severity === "info").length,
  };

  // A failed fetch renders as unknown, never as an all-clear. React Query
  // hands back the `[]` default on error, which would otherwise paint the
  // exact green "No open alerts" this panel exists to disprove.
  if (failed && isRefused(error)) {
    return (
      <div className="flex items-center gap-2 rounded-lg border bg-card px-4 py-2.5 text-xs">
        <span className="font-medium">Open alerts</span>
        <ListReadError error={error} what="alert events" />
      </div>
    );
  }
  if (failed) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-amber-200 bg-amber-50 px-4 py-2.5 text-xs text-amber-700 dark:border-amber-900/50 dark:bg-amber-950/30 dark:text-amber-400">
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
        <span className="font-medium">Could not load alerts</span>
        <span className="text-[11px]">
          This is not an all-clear — the alert state is unknown.
        </span>
        <Link
          to="/admin/alerts"
          className="ml-auto text-[11px] underline hover:no-underline"
        >
          Alerts page →
        </Link>
      </div>
    );
  }

  if (events.length === 0) {
    return (
      <div className="flex items-center gap-2 rounded-lg border bg-card px-4 py-2.5 text-xs">
        <span className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500" />
        <span className="font-medium">No open alerts</span>
        <Link
          to="/admin/alerts"
          className="ml-auto text-[11px] text-primary hover:underline"
        >
          Alert rules →
        </Link>
      </div>
    );
  }

  return (
    <div className="rounded-lg border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
        <div className="flex items-center gap-2">
          <AlertTriangle className="h-3.5 w-3.5 text-amber-500" />
          <h3 className="text-xs font-semibold uppercase tracking-wider">
            Open alerts ({events.length}
            {truncated ? "+" : ""})
          </h3>
          <span className="flex items-center gap-1.5 text-[11px]">
            {bySeverity.critical > 0 && (
              <StatusChip
                tone="red"
                label={`${bySeverity.critical} critical`}
              />
            )}
            {bySeverity.warning > 0 && (
              <StatusChip
                tone="amber"
                label={`${bySeverity.warning} warning`}
              />
            )}
            {bySeverity.info > 0 && (
              <StatusChip tone="gray" label={`${bySeverity.info} info`} />
            )}
          </span>
        </div>
        <Link
          to="/admin/alerts"
          className="text-[11px] text-primary hover:underline"
        >
          view all →
        </Link>
      </div>
      <div className="divide-y">
        {events.slice(0, 5).map((e) => (
          <Link
            key={e.id}
            to="/admin/alerts"
            className="flex items-center gap-3 px-4 py-2 text-[11px] transition-colors hover:bg-accent/40"
          >
            <span
              className={cn(
                "inline-block h-1.5 w-1.5 flex-shrink-0 rounded-full",
                e.severity === "critical"
                  ? "bg-red-500"
                  : e.severity === "warning"
                    ? "bg-amber-500"
                    : "bg-muted-foreground/40",
              )}
              title={e.severity}
            />
            <span
              className="w-40 flex-shrink-0 truncate font-semibold"
              title={e.subject_display}
            >
              {e.subject_display || e.subject_type}
            </span>
            <span
              className="flex-1 truncate text-muted-foreground"
              title={e.message}
            >
              {e.message}
            </span>
            <span className="w-20 flex-shrink-0 text-right text-muted-foreground">
              {humanTime(e.fired_at)}
            </span>
          </Link>
        ))}
      </div>
      {events.length > 5 && (
        <div className="border-t px-4 py-1.5 text-[11px] text-muted-foreground">
          + {events.length - 5} more
        </div>
      )}
    </div>
  );
}

// ── ASN Summary card ─────────────────────────────────────────────────────────

export function AsnSummaryCard() {
  // The page behind "Add one" gates its create button on this (#4314).
  const canAdd = usePermissions().can("write", "manage_asns");
  const { enabled, ready } = useFeatureModules();
  // Gate on ``ready`` so the query waits for the real module state (``enabled``
  // is optimistically true while loading → a one-shot 404 on hard load).
  const moduleOn = ready && enabled("network.asn");
  const gate = useReadGate().read("manage_asns");
  const query = useQuery({
    queryKey: ["asns-summary"],
    queryFn: () => asnsApi.list({ limit: 200 }),
    staleTime: 30_000,
    enabled: moduleOn && gate.may,
  });
  const { data } = query;
  const error = query.error ?? gate.error;
  const isError = !!error;
  const isLoading = query.isLoading || gate.checking;

  // When the ASN module is off the gated endpoint 404s — render
  // nothing (the 4-up grid just collapses) instead of a red error card.
  if (!moduleOn) return null;

  const inner = (() => {
    if (isLoading) {
      return (
        <div className="mt-3 space-y-2">
          {[1, 2, 3].map((i) => (
            <div
              key={i}
              className="h-4 animate-pulse rounded bg-muted"
              style={{ width: `${60 + i * 10}%` }}
            />
          ))}
        </div>
      );
    }
    if (isError) {
      return (
        <p className="mt-3 text-xs">
          <ListReadError error={error} what="ASNs" />
        </p>
      );
    }
    const asns: ASNRead[] = data?.items ?? [];
    if (asns.length === 0) {
      return (
        <div className="mt-3 flex-1 flex flex-col justify-between">
          <p className="text-xs text-muted-foreground">No ASNs configured.</p>
          {canAdd && (
            <Link
              to="/network/asns"
              className="mt-2 text-[11px] text-primary hover:underline"
            >
              Add one →
            </Link>
          )}
        </div>
      );
    }
    const publicCount = asns.filter((a) => a.kind === "public").length;
    const privateCount = asns.filter((a) => a.kind === "private").length;
    const whoisOk = asns.filter((a) => a.whois_state === "ok").length;
    const whoisUnreachable = asns.filter(
      (a) => a.whois_state === "unreachable",
    ).length;

    // RPKI ROAs — the field is optional (may not exist in all deployments)
    const allRoas: { state: string }[] = asns.flatMap(
      (a) =>
        (a as ASNRead & { rpki_roas?: { state: string }[] }).rpki_roas ?? [],
    );
    const roasExpiring = allRoas.filter((r) => r.state === "expiring").length;
    const roasExpired = allRoas.filter((r) => r.state === "expired").length;

    return (
      <div className="mt-3 flex-1 flex flex-col justify-between gap-2">
        <div className="space-y-1.5">
          <p className="text-xs text-muted-foreground">
            <span className="font-medium text-foreground">{publicCount}</span>{" "}
            public,{" "}
            <span className="font-medium text-foreground">{privateCount}</span>{" "}
            private
          </p>
          <div className="flex flex-wrap items-center gap-1.5">
            {whoisOk > 0 && (
              <span className="flex items-center gap-1 text-[11px]">
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500" />
                <span className="text-emerald-700 dark:text-emerald-400">
                  {whoisOk} ok
                </span>
              </span>
            )}
            {whoisUnreachable > 0 && (
              <span className="flex items-center gap-1 text-[11px]">
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-red-500" />
                <span className="text-red-600 dark:text-red-400">
                  {whoisUnreachable} unreachable
                </span>
              </span>
            )}
          </div>
          {(roasExpiring > 0 || roasExpired > 0) && (
            <div className="flex flex-wrap gap-1">
              {roasExpiring > 0 && (
                <StatusChip
                  tone="amber"
                  label={`${roasExpiring} ROA${roasExpiring === 1 ? "" : "s"} expiring`}
                />
              )}
              {roasExpired > 0 && (
                <StatusChip
                  tone="red"
                  label={`${roasExpired} ROA${roasExpired === 1 ? "" : "s"} expired`}
                />
              )}
            </div>
          )}
        </div>
        <Link
          to="/network/asns"
          className="text-[11px] text-muted-foreground hover:text-foreground"
        >
          View all →
        </Link>
      </div>
    );
  })();

  return (
    <div className="rounded-lg border bg-card p-4 flex flex-col">
      <div className="flex items-center justify-between">
        <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
          ASNs
        </p>
        <Hash className="h-3.5 w-3.5 text-muted-foreground" />
      </div>
      {!isLoading && !isError && (data?.items?.length ?? 0) > 0 && (
        <p className="mt-1.5 text-2xl font-bold tabular-nums">
          {data?.total ?? data?.items?.length ?? 0}
        </p>
      )}
      {inner}
    </div>
  );
}

// ── VRF Summary card ─────────────────────────────────────────────────────────

export function VrfSummaryCard() {
  // The page behind "Add one" gates its create button on this (#4314).
  const canAdd = usePermissions().can("write", "vrf");
  const { enabled, ready } = useFeatureModules();
  const moduleOn = ready && enabled("network.vrf");
  const gate = useReadGate().read("vrf");
  const query = useQuery<VRF[]>({
    queryKey: ["vrfs-summary"],
    queryFn: () => vrfsApi.list(),
    staleTime: 30_000,
    enabled: moduleOn && gate.may,
  });
  const vrfs = query.data ?? [];
  const error = query.error ?? gate.error;
  const isError = !!error;
  const isLoading = query.isLoading || gate.checking;

  // When the VRF module is off the gated endpoint 404s — render
  // nothing (the 4-up grid just collapses) instead of a red error card.
  if (!moduleOn) return null;

  const inner = (() => {
    if (isLoading) {
      return (
        <div className="mt-3 space-y-2">
          {[1, 2].map((i) => (
            <div
              key={i}
              className="h-4 animate-pulse rounded bg-muted"
              style={{ width: `${55 + i * 15}%` }}
            />
          ))}
        </div>
      );
    }
    if (isError) {
      return (
        <p className="mt-3 text-xs">
          <ListReadError error={error} what="VRFs" />
        </p>
      );
    }
    if (vrfs.length === 0) {
      return (
        <div className="mt-3 flex-1 flex flex-col justify-between">
          <p className="text-xs text-muted-foreground">No VRFs configured.</p>
          {canAdd && (
            <Link
              to="/network/vrfs"
              className="mt-2 text-[11px] text-primary hover:underline"
            >
              Add one →
            </Link>
          )}
        </div>
      );
    }
    const missingRd = vrfs.filter(
      (v) => !v.route_distinguisher || v.route_distinguisher.trim() === "",
    ).length;
    const unlinked = vrfs.filter((v) => v.asn_id === null).length;

    return (
      <div className="mt-3 flex-1 flex flex-col justify-between gap-2">
        <div className="flex flex-wrap gap-1">
          {missingRd > 0 && (
            <StatusChip tone="amber" label={`${missingRd} missing RD`} />
          )}
          {unlinked > 0 && (
            <StatusChip tone="gray" label={`${unlinked} unlinked (no ASN)`} />
          )}
          {missingRd === 0 && unlinked === 0 && (
            <StatusChip tone="green" label="all linked" />
          )}
        </div>
        <Link
          to="/network/vrfs"
          className="text-[11px] text-muted-foreground hover:text-foreground"
        >
          View all →
        </Link>
      </div>
    );
  })();

  return (
    <div className="rounded-lg border bg-card p-4 flex flex-col">
      <div className="flex items-center justify-between">
        <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
          VRFs
        </p>
        <Route className="h-3.5 w-3.5 text-muted-foreground" />
      </div>
      {!isLoading && !isError && vrfs.length > 0 && (
        <p className="mt-1.5 text-2xl font-bold tabular-nums">{vrfs.length}</p>
      )}
      {inner}
    </div>
  );
}

// ── Domains Summary card ──────────────────────────────────────────────────────

export function DomainsSummaryCard() {
  // The page behind "Add one" gates its create button on this (#4314).
  const canAdd = usePermissions().can("write", "manage_domains");
  const { enabled, ready } = useFeatureModules();
  // Wait for the real module state: ``enabled`` is optimistically true while
  // loading, which would fire one 404 on a hard load with the module off.
  const moduleOn = ready && enabled("network.domains");
  const gate = useReadGate().read("manage_domains");
  const query = useQuery({
    queryKey: ["domains-summary"],
    queryFn: () => domainsApi.list({ page_size: 200 }),
    staleTime: 30_000,
    enabled: moduleOn && gate.may,
  });
  const { data } = query;
  const error = query.error ?? gate.error;
  const isError = !!error;
  const isLoading = query.isLoading || gate.checking;
  if (!moduleOn) return null;

  const inner = (() => {
    if (isLoading) {
      return (
        <div className="mt-3 space-y-2">
          {[1, 2, 3].map((i) => (
            <div
              key={i}
              className="h-4 animate-pulse rounded bg-muted"
              style={{ width: `${50 + i * 12}%` }}
            />
          ))}
        </div>
      );
    }
    if (isError) {
      return (
        <p className="mt-3 text-xs">
          <ListReadError error={error} what="domains" />
        </p>
      );
    }
    const domains: Domain[] = data?.items ?? [];
    if (domains.length === 0) {
      return (
        <div className="mt-3 flex-1 flex flex-col justify-between">
          <p className="text-xs text-muted-foreground">
            No domains configured.
          </p>
          {canAdd && (
            <Link
              to="/admin/domains"
              className="mt-2 text-[11px] text-primary hover:underline"
            >
              Add one →
            </Link>
          )}
        </div>
      );
    }

    const now = Date.now();
    const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
    const expired = domains.filter(
      (d) => d.expires_at && new Date(d.expires_at).getTime() < now,
    ).length;
    const expiringSoon = domains.filter((d) => {
      if (!d.expires_at) return false;
      const exp = new Date(d.expires_at).getTime();
      return exp >= now && exp - now < thirtyDaysMs;
    }).length;
    // #6255 — a domain no registry has answered for is not "healthy".
    const notChecked = domains.filter((d) => !registryAnswered(d)).length;
    const healthy = domains.length - expired - expiringSoon - notChecked;
    const driftCount = domains.filter((d) => d.nameserver_drift).length;

    return (
      <div className="mt-3 flex-1 flex flex-col justify-between gap-2">
        <div className="space-y-1.5">
          <div className="flex flex-wrap gap-1">
            {expired > 0 && (
              <StatusChip tone="red" label={`${expired} expired`} />
            )}
            {expiringSoon > 0 && (
              <StatusChip
                tone="amber"
                label={`${expiringSoon} expiring soon`}
              />
            )}
            {healthy > 0 && (
              <StatusChip tone="green" label={`${healthy} healthy`} />
            )}
            {notChecked > 0 && (
              <StatusChip tone="gray" label={`${notChecked} not checked`} />
            )}
          </div>
          {driftCount > 0 && (
            <div>
              <StatusChip
                tone="amber"
                label={`${driftCount} NS drift detected`}
              />
            </div>
          )}
        </div>
        <Link
          to="/admin/domains"
          className="text-[11px] text-muted-foreground hover:text-foreground"
        >
          View all →
        </Link>
      </div>
    );
  })();

  return (
    <div className="rounded-lg border bg-card p-4 flex flex-col">
      <div className="flex items-center justify-between">
        <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
          Domains
        </p>
        <Globe className="h-3.5 w-3.5 text-muted-foreground" />
      </div>
      {!isLoading && !isError && (data?.items?.length ?? 0) > 0 && (
        <p className="mt-1.5 text-2xl font-bold tabular-nums">
          {data?.total ?? data?.items?.length ?? 0}
        </p>
      )}
      {inner}
    </div>
  );
}

/**
 * Decom-date awareness (issue #46). Counts subnets whose planned
 * ``decom_date`` is past-due vs. within 30 days, mirroring the
 * DomainsSummaryCard shape. Always-on IPAM widget — self-fetches the
 * subnet list so it works on any dashboard tab that renders it.
 */
function SubnetDecomCard() {
  const gate = useReadGate().readScoped("subnet");
  const query = useQuery<Subnet[]>({
    queryKey: ["subnets"],
    queryFn: () => ipamApi.listSubnets(),
    staleTime: 30_000,
    enabled: gate.may,
  });
  const { data } = query;
  const error = query.error ?? gate.error;
  const isError = !!error;
  const isLoading = query.isLoading || gate.checking;

  const inner = (() => {
    if (isLoading) {
      return (
        <div className="mt-3 space-y-2">
          {[1, 2, 3].map((i) => (
            <div
              key={i}
              className="h-4 animate-pulse rounded bg-muted"
              style={{ width: `${50 + i * 12}%` }}
            />
          ))}
        </div>
      );
    }
    if (isError) {
      return (
        <p className="mt-3 text-xs">
          <ListReadError error={error} what="subnet data" />
        </p>
      );
    }
    const subnets: Subnet[] = data ?? [];
    const scheduled = subnets.filter((s) => !!s.decom_date);
    if (scheduled.length === 0) {
      return (
        <div className="mt-3 flex-1 flex flex-col justify-between">
          <p className="text-xs text-muted-foreground">
            No subnets scheduled for decommission.
          </p>
          <Link
            to="/ipam"
            className="mt-2 text-[11px] text-primary hover:underline"
          >
            Manage subnets →
          </Link>
        </div>
      );
    }

    // Compare on the calendar day in local time. decom_date is a plain
    // ISO date (YYYY-MM-DD) with no time component.
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
    let pastDue = 0;
    let withinThirty = 0;
    let later = 0;
    for (const s of scheduled) {
      const d = new Date(`${s.decom_date}T00:00:00`).getTime();
      if (Number.isNaN(d)) continue;
      const delta = d - today.getTime();
      if (delta < 0) pastDue += 1;
      else if (delta <= thirtyDaysMs) withinThirty += 1;
      else later += 1;
    }

    return (
      <div className="mt-3 flex-1 flex flex-col justify-between gap-2">
        <div className="flex flex-wrap gap-1">
          {pastDue > 0 && (
            <StatusChip tone="red" label={`${pastDue} past-due`} />
          )}
          {withinThirty > 0 && (
            <StatusChip tone="amber" label={`${withinThirty} within 30 d`} />
          )}
          {pastDue === 0 && withinThirty === 0 && (
            <StatusChip tone="green" label={`${later} scheduled`} />
          )}
        </div>
        <Link
          to="/ipam"
          className="text-[11px] text-muted-foreground hover:text-foreground"
        >
          View all →
        </Link>
      </div>
    );
  })();

  const scheduledCount = (data ?? []).filter((s) => !!s.decom_date).length;

  return (
    <div className="rounded-lg border bg-card p-4 flex flex-col">
      <div className="flex items-center justify-between">
        <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
          Decommissions
        </p>
        <CalendarClock className="h-3.5 w-3.5 text-muted-foreground" />
      </div>
      {!isLoading && !isError && scheduledCount > 0 && (
        <p className="mt-1.5 text-2xl font-bold tabular-nums">
          {scheduledCount}
        </p>
      )}
      {inner}
    </div>
  );
}

// ── Looking Glass health card ────────────────────────────────────────────────

function LookingGlassHealthCard() {
  const { enabled, ready } = useFeatureModules();
  const moduleOn = ready && enabled("network.looking_glass");
  // Add Peer on the Looking Glass page is a write on bgp_lg_peer (#4116).
  const canConfigure = usePermissions().can("write", "bgp_lg_peer");
  const gate = useReadGate().read("bgp_lg_peer");
  const query = useQuery({
    queryKey: ["lg-dashboard-summary"],
    queryFn: () => lookingGlassApi.getDashboardSummary(),
    staleTime: 30_000,
    refetchInterval: pollUnlessRefused(30_000),
    enabled: moduleOn && gate.may,
  });
  const { data } = query;
  const error = query.error ?? gate.error;
  const isError = !!error;
  const isLoading = query.isLoading || gate.checking;

  // When the module is off the gated endpoint 404s — render nothing (the
  // grid just collapses) instead of a red error card, matching the other
  // module-gated summary cards on this tab.
  if (!moduleOn) return null;

  const inner = (() => {
    if (isLoading) {
      return (
        <div className="mt-3 space-y-2">
          {[1, 2, 3].map((i) => (
            <div
              key={i}
              className="h-4 animate-pulse rounded bg-muted"
              style={{ width: `${60 + i * 10}%` }}
            />
          ))}
        </div>
      );
    }
    if (isError) {
      // A refusal is said to be one, not "Failed to load" (#3149).
      return (
        <p className="mt-3 text-xs">
          <ListReadError error={error} what="Looking Glass data" />
        </p>
      );
    }
    if (!data || data.peers_total === 0) {
      return (
        <div className="mt-3 flex-1 flex flex-col justify-between">
          <p className="text-xs text-muted-foreground">
            No Looking Glass peers configured.
          </p>
          {canConfigure && (
            <Link
              to="/network/looking-glass"
              className="mt-2 text-[11px] text-primary hover:underline"
            >
              Configure a peer →
            </Link>
          )}
        </div>
      );
    }
    return (
      <div className="mt-3 flex-1 flex flex-col justify-between gap-2">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {data.peers_established > 0 && (
              <span className="flex items-center gap-1 text-[11px]">
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500" />
                <span className="text-emerald-700 dark:text-emerald-400">
                  {data.peers_established} established
                </span>
              </span>
            )}
            {data.peers_down > 0 && (
              <span className="flex items-center gap-1 text-[11px]">
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-red-500" />
                <span className="text-red-600 dark:text-red-400">
                  {data.peers_down} down
                </span>
              </span>
            )}
          </div>
          {(data.routes_rpki_invalid > 0 || data.routes_flapping > 0) && (
            <div className="flex flex-wrap gap-1">
              {data.routes_rpki_invalid > 0 && (
                <StatusChip
                  tone="red"
                  label={`${data.routes_rpki_invalid} RPKI-invalid`}
                />
              )}
              {data.routes_flapping > 0 && (
                <StatusChip
                  tone="amber"
                  label={`${data.routes_flapping} flapping`}
                />
              )}
            </div>
          )}
        </div>
        <Link
          to="/network/looking-glass"
          className="text-[11px] text-muted-foreground hover:text-foreground"
        >
          View all →
        </Link>
      </div>
    );
  })();

  return (
    <div className="rounded-lg border bg-card p-4 flex flex-col">
      <div className="flex items-center justify-between">
        <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
          Looking Glass
        </p>
        <Radio className="h-3.5 w-3.5 text-muted-foreground" />
      </div>
      {!isLoading && !isError && data && data.peers_total > 0 && (
        <p className="mt-1.5 text-2xl font-bold tabular-nums">
          {data.peers_total}
        </p>
      )}
      {inner}
    </div>
  );
}

// ── Page ────────────────────────────────────────────────────────────────────

type DashboardTab =
  | "overview"
  | "ipam"
  | "dns"
  | "dhcp"
  | "compliance"
  | "conformity"
  | "network"
  | "integrations"
  | "security";

const _PERSISTED_TABS: ReadonlySet<DashboardTab> = new Set([
  "ipam",
  "dns",
  "dhcp",
  "compliance",
  "conformity",
  "network",
  "integrations",
  "security",
]);

export function DashboardPage() {
  const qc = useQueryClient();
  const { enabled, ready } = useFeatureModules();

  // Per-tab feature-module gate — keep in lock-step with the tab-bar
  // array's ``module`` fields below. A tab whose module is off is hidden
  // and must never be the active tab (its panel would 404).
  const _TAB_MODULES: Partial<Record<DashboardTab, string>> = {
    conformity: "compliance.conformity",
    // #1068 — an install that does not run DNS / DHCP hides the tab, and
    // the effect below moves an operator parked on it back to Overview.
    dns: "core.dns",
    dhcp: "core.dhcp",
  };
  const tabVisible = (key: DashboardTab): boolean => {
    const mod = _TAB_MODULES[key];
    return !mod || enabled(mod);
  };

  const [tab, setTab] = useState<DashboardTab>(() => {
    const saved = safeLocalStorage.getItem("dashboard-tab");
    if (saved && _PERSISTED_TABS.has(saved as DashboardTab)) {
      return saved as DashboardTab;
    }
    return "overview";
  });
  function selectTab(next: DashboardTab) {
    setTab(next);
    safeLocalStorage.setItem("dashboard-tab", next);
  }

  // If the persisted tab points at a now-hidden (module-disabled) tab,
  // fall back to Overview so we don't render a panel against a 404'd
  // endpoint.
  useEffect(() => {
    // ``ready``: before the module set loads ``enabled`` answers true, so
    // a persisted ``dhcp`` tab is neither reset nor — see the panel guards
    // below — mounted against a module that may turn out to be off (#2130).
    if (ready && !tabVisible(tab)) {
      setTab("overview");
      safeLocalStorage.setItem("dashboard-tab", "overview");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, enabled, ready]);

  // Each read below is sent only when the role may make it (#6365): a
  // refusal writes a `denied` audit row. A read held back reports what the
  // refusal would have, so nothing draws it as an empty estate.
  const { read, readScoped } = useReadGate();

  // IPAM. A grant scoped to one space or subnet lists its own rows.
  const spacesGate = readScoped("ip_space");
  const { data: spaces, error: spacesFailure } = useQuery({
    queryKey: ["spaces"],
    queryFn: ipamApi.listSpaces,
    enabled: spacesGate.may,
  });
  const spacesError = spacesFailure ?? spacesGate.error;
  const subnetsGate = readScoped("subnet");
  const { data: subnets, error: subnetsFailure } = useQuery({
    queryKey: ["subnets"],
    queryFn: () => ipamApi.listSubnets(),
    enabled: subnetsGate.may,
  });
  const subnetsError = subnetsFailure ?? subnetsGate.error;

  // NAT mapping count — cheap (single page=1, per_page=1 just for total).
  // Behind the ``ipam.nat`` module (#2100): the route 404s while it is off,
  // and the card below goes with it.
  const natOn = useModuleOn("ipam.nat");
  const { data: natTotal } = useQuery({
    queryKey: ["nat-mappings", "count"],
    queryFn: () => natApi.list({ page: 1, per_page: 1 }).then((r) => r.total),
    staleTime: 60_000,
    enabled: natOn && read("nat_mapping").may,
  });

  // Platform settings drive the utilization filter (excludes /30, /31,
  // /127 etc.) — once loaded, derived stats below use `reportSubnets`
  // instead of the raw list.
  const { data: settings } = useQuery({
    queryKey: ["settings"],
    queryFn: settingsApi.get,
    staleTime: 60_000,
  });
  const reportSubnets = subnets?.filter((s) =>
    includeInUtilization(s, settings),
  );
  // Settings' Warning / Critical Thresholds (#3327) band the capacity
  // figures below, as they do the IPAM tree's bars and dots.
  const utilThresholds = useUtilizationThresholds();

  // DNS
  //
  // #1068 — every /dns and /dhcp read below is gated on ``ready &&
  // enabled(...)``. ``enabled`` answers true while the module set is still
  // loading so the sidebar does not blink, so without ``ready`` each of
  // these would fire once on a hard reload and 404 before the real state
  // is known. The dependent per-group queries need no gate of their own:
  // their list comes from a query that stays empty.
  const dnsOn = ready && enabled("core.dns");
  const dhcpOn = ready && enabled("core.dhcp");
  const dnsGroupsGate = read("dns_group");
  const zonesGate = read("dns_zone");
  const { data: dnsGroups = [], error: dnsGroupsFailure } = useQuery({
    queryKey: ["dns-groups"],
    queryFn: dnsApi.listGroups,
    staleTime: 30_000,
    enabled: dnsOn && dnsGroupsGate.may,
  });
  const dnsGroupsError =
    dnsGroupsFailure ?? (dnsOn ? dnsGroupsGate.error : null);
  const zoneQueries = useQueries({
    queries: dnsGroups.map((g) => ({
      queryKey: ["dns-zones", g.id],
      queryFn: () => dnsApi.listZones(g.id),
      staleTime: 30_000,
      enabled: zonesGate.may,
    })),
  });
  // A per-group read that failed with nothing cached has no rows to count:
  // its group's zones / servers are unknown, not none (#4887).
  const zoneReadError =
    zoneQueries.find((q) => q.error && !q.data)?.error ??
    (dnsGroups.length ? zonesGate.error : null);
  const totalZones = zoneQueries.reduce(
    (sum, q) => sum + (q.data?.length ?? 0),
    0,
  );
  const serverQueries = useQueries({
    queries: dnsGroups.map((g) => ({
      queryKey: ["dns-servers", g.id],
      queryFn: () => dnsApi.listServers(g.id),
      refetchInterval: pollUnlessRefused(30_000),
    })),
  });
  const allDnsServers: DNSServer[] = serverQueries.flatMap((q) => q.data ?? []);
  const dnsServerReadError = serverQueries.find(
    (q) => q.error && !q.data,
  )?.error;

  // DHCP. The server and server-group routes both take `dhcp_server`.
  const dhcpGate = read("dhcp_server");
  const { data: dhcpServers = [], error: dhcpServersFailure } = useQuery<
    DHCPServer[]
  >({
    queryKey: ["dhcp-servers"],
    queryFn: () => dhcpApi.listServers(),
    // A deleted server is no part of the fleet while its rows go (#6977).
    select: (servers) => servers.filter((s) => !s.removing),
    refetchInterval: pollUnlessRefused(30_000),
    enabled: dhcpOn && dhcpGate.may,
  });
  const dhcpServersError =
    dhcpServersFailure ?? (dhcpOn ? dhcpGate.error : null);
  // Single groups fetch — drives both the DHCP server-row group-name
  // lookup and the HA panel (groups with >= 2 Kea members).
  const { data: dhcpGroups = [], error: dhcpGroupsFailure } = useQuery({
    queryKey: ["dhcp-groups"],
    queryFn: dhcpApi.listGroups,
    refetchInterval: pollUnlessRefused(30_000),
    enabled: dhcpOn && dhcpGate.may,
  });
  const dhcpGroupsError = dhcpGroupsFailure ?? (dhcpOn ? dhcpGate.error : null);
  const haGroups = dhcpGroups.filter((g) => g.kea_member_count >= 2);

  // Audit
  // The route takes read on `audit_log`: a user without it is not asked at
  // all (each refusal writes a `denied` audit row), and the card says so
  // rather than "No recent activity" (#2702). A refusal also ends the poll.
  const {
    can: canRead,
    isLoading: permsLoading,
    isError: permsFailed,
  } = usePermissions();
  const canReadAudit = canRead("read", "audit_log");
  const { data: recent, error: recentError } = useQuery({
    queryKey: ["audit", "recent"],
    queryFn: () => auditApi.list({ limit: 15, offset: 0 }),
    staleTime: 10_000,
    refetchInterval: pollUnlessRefused(15_000),
    enabled: canReadAudit,
  });

  // Integrations — only fetched when the corresponding toggle is on,
  // so default deployments don't pay for the queries.
  const kubernetesEnabled = settings?.integration_kubernetes_enabled ?? false;
  const dockerEnabled = settings?.integration_docker_enabled ?? false;
  const proxmoxEnabled = settings?.integration_proxmox_enabled ?? false;
  const opnsenseEnabled = settings?.integration_opnsense_enabled ?? false;
  const panosEnabled = settings?.integration_panos_enabled ?? false;
  const fortinetEnabled = settings?.integration_fortinet_enabled ?? false;
  const merakiEnabled = settings?.integration_meraki_enabled ?? false;
  const cloudEnabled = settings?.integration_cloud_enabled ?? false;
  const tailscaleEnabled = settings?.integration_tailscale_enabled ?? false;
  const unifiEnabled = settings?.integration_unifi_enabled ?? false;
  const netbirdEnabled = settings?.integration_netbird_enabled ?? false;
  const vsphereEnabled = settings?.integration_vsphere_enabled ?? false;
  // #4729 — migration tooling, so its switch is the feature module, not an
  // ``integration_*_enabled`` settings flag.
  const ddiMirrorEnabled = useModuleOn("migration.ddi_mirror");
  const { data: k8sClusters = [], error: k8sClustersError } = useQuery<
    KubernetesCluster[]
  >({
    queryKey: ["kubernetes-clusters"],
    queryFn: kubernetesApi.listClusters,
    enabled: kubernetesEnabled && read("kubernetes_cluster").may,
    refetchInterval: pollUnlessRefused(30_000),
  });
  const { data: dockerHosts = [], error: dockerHostsError } = useQuery<
    DockerHost[]
  >({
    queryKey: ["docker-hosts"],
    queryFn: dockerApi.listHosts,
    enabled: dockerEnabled && read("docker_host").may,
    refetchInterval: pollUnlessRefused(30_000),
  });
  const { data: tailscaleTenants = [], error: tailscaleTenantsError } =
    useQuery<TailscaleTenant[]>({
      queryKey: ["tailscale-tenants"],
      queryFn: tailscaleApi.listTenants,
      enabled: tailscaleEnabled && read("tailscale_tenant").may,
    });
  const { data: ddiMirrorTargets = [], error: ddiMirrorTargetsError } =
    useQuery<DDIMirrorTarget[]>({
      queryKey: ["ddi-mirror-targets"],
      queryFn: ddiMirrorApi.list,
      enabled: ddiMirrorEnabled && read("ddi_mirror_target").may,
      refetchInterval: pollUnlessRefused(30_000),
    });
  const { data: netbirdInstances = [], error: netbirdInstancesError } =
    useQuery<NetbirdInstance[]>({
      queryKey: ["netbird-instances"],
      queryFn: netbirdApi.listInstances,
      enabled: netbirdEnabled && read("netbird_instance").may,
    });

  const { data: vsphereTargets = [], error: vsphereTargetsError } = useQuery<
    VSphereTarget[]
  >({
    queryKey: ["vsphere-targets"],
    queryFn: vsphereApi.listTargets,
    enabled: vsphereEnabled && read("vsphere_target").may,
    refetchInterval: pollUnlessRefused(30_000),
  });

  const { data: proxmoxNodes = [], error: proxmoxNodesError } = useQuery<
    ProxmoxNode[]
  >({
    queryKey: ["proxmox-nodes"],
    queryFn: proxmoxApi.listNodes,
    enabled: proxmoxEnabled && read("proxmox_node").may,
    refetchInterval: pollUnlessRefused(30_000),
  });

  const { data: opnsenseRouters = [], error: opnsenseRoutersError } = useQuery<
    OPNsenseRouter[]
  >({
    queryKey: ["opnsense-routers"],
    queryFn: opnsenseApi.listRouters,
    enabled: opnsenseEnabled && read("opnsense_router").may,
    refetchInterval: pollUnlessRefused(30_000),
  });

  const { data: panosFirewalls = [], error: panosFirewallsError } = useQuery<
    PANOSFirewall[]
  >({
    queryKey: ["panos-firewalls"],
    queryFn: panosApi.list,
    enabled: panosEnabled && read("panos_firewall").may,
    refetchInterval: pollUnlessRefused(30_000),
  });

  const { data: fortinetFirewalls = [], error: fortinetFirewallsError } =
    useQuery<FortinetFirewall[]>({
      queryKey: ["fortinet-firewalls"],
      queryFn: fortinetApi.list,
      enabled: fortinetEnabled && read("fortinet_firewall").may,
      refetchInterval: pollUnlessRefused(30_000),
    });

  const { data: merakiOrgs = [], error: merakiOrgsError } = useQuery<
    MerakiOrg[]
  >({
    queryKey: ["meraki-orgs"],
    queryFn: merakiApi.list,
    enabled: merakiEnabled && read("meraki_org").may,
    refetchInterval: pollUnlessRefused(30_000),
  });

  const { data: cloudEndpoints = [], error: cloudEndpointsError } = useQuery<
    CloudEndpoint[]
  >({
    queryKey: ["cloud-endpoints"],
    queryFn: cloudApi.listEndpoints,
    enabled: cloudEnabled && read("cloud_endpoint").may,
    refetchInterval: pollUnlessRefused(30_000),
  });

  const { data: unifiControllers = [], error: unifiControllersError } =
    useQuery<UnifiController[]>({
      queryKey: ["unifi-controllers"],
      queryFn: unifiApi.listControllers,
      enabled: unifiEnabled && read("unifi_controller").may,
      refetchInterval: pollUnlessRefused(30_000),
    });

  // Platform health — covers api / postgres / redis / celery workers /
  // celery beat. Unlike DNS/DHCP server health (which is user-managed),
  // these are the pieces *we* ship, so surfacing their liveness makes
  // the dashboard a one-stop check for "is the control plane healthy".
  const { data: platformHealth } = useQuery<PlatformHealthResponse>({
    queryKey: ["platform-health"],
    queryFn: platformHealthApi.get,
    refetchInterval: pollUnlessRefused(30_000),
  });

  // Open alert events (#942). Drives BOTH the header pill and the
  // Overview "Open alerts" panel — one query key, one fetch. The pill
  // used to render `critical + warning + unhealthyServers` computed on
  // this page and link to /ipam: a count the alerts page could not
  // corroborate, pointing at a page unrelated to most of what it
  // counted. Capacity + server health still drive the health LABEL
  // next to the title, which is what they actually describe.
  // ``limit`` is the API's own maximum. It is still a cap, and the count
  // this drives is presented as authoritative — the RPKI misfire this same
  // issue fixed had 928 events open at once, so the ceiling is reachable in
  // practice. When the response comes back exactly full the total is
  // rendered as "N+" rather than as a number we know is wrong.
  const OPEN_ALERT_FETCH_LIMIT = 1000;
  const alertsGate = read("alert");
  const {
    data: openAlerts = [],
    isError: openAlertsReadFailed,
    error: openAlertsFailure,
  } = useQuery({
    queryKey: ["alert-events", { open: true }],
    queryFn: () =>
      alertsApi.listEvents({
        open_only: true,
        limit: OPEN_ALERT_FETCH_LIMIT,
      }),
    refetchInterval: pollUnlessRefused(60_000),
    enabled: alertsGate.may,
  });
  const openAlertsFailed = openAlertsReadFailed || !!alertsGate.error;
  const openAlertsError = openAlertsFailure ?? alertsGate.error;
  const openAlertsTruncated = openAlerts.length >= OPEN_ALERT_FETCH_LIMIT;

  // IPAM-tab IP-space filter (issue #115). Multi-select dropdown above
  // the IPAM-tab cards scopes every subnet-derived stat to the chosen
  // spaces. Empty list = "All spaces" (no filter). Persisted per-session
  // so a refresh / drawer toggle keeps the selection.
  const [ipamSpaceFilter, setIpamSpaceFilter] = useSessionState<string[]>(
    "spatium.dashboard.ipam.space_filter",
    [],
  );
  const ipamFilterActive = tab === "ipam" && ipamSpaceFilter.length > 0;
  const filterSpaces = (rows: Subnet[] | undefined) =>
    ipamFilterActive
      ? (rows ?? []).filter((s) => ipamSpaceFilter.includes(s.space_id))
      : (rows ?? []);

  // Derived stats — the heatmap, Top Subnets and threshold counters read
  // from `reportSubnets` so small PTP / loopback subnets don't skew them;
  // the address totals and inventory counts read the unfiltered list. Both feed through `filterSpaces`
  // so the IPAM-tab filter, when active, scopes every downstream number.
  const reporting = filterSpaces(reportSubnets);
  const subnetsScoped = filterSpaces(subnets);
  // IPv6 subnets (typically /64) carry 2^64 hosts each — counting them in
  // "free addresses" or overall utilization makes the headline numbers
  // meaningless (a single /64 swamps every IPv4 subnet combined). Restrict
  // the top-line counters to IPv4. The heatmap + per-subnet stats keep
  // IPv6 since per-subnet utilization_percent is still meaningful.
  // The totals count EVERY subnet's addresses (#3785): the
  // utilization_max_prefix_* cut is for the heatmap, Top Subnets and alerts,
  // and a total that left a /30's addresses out beside a Subnets card that
  // counts the /30 told two stories.
  const reportingV4 = subnetsScoped.filter((s) => !s.network.includes(":"));
  const reportingV6 = subnetsScoped.filter((s) => s.network.includes(":"));
  const totalIPs = reportingV4.reduce((s, n) => s + n.total_ips, 0);
  const allocatedIPs = reportingV4.reduce((s, n) => s + n.allocated_ips, 0);
  // Summed per subnet and never below zero: a subnet can count more than its
  // usable size (a lease or an import on its network or broadcast address),
  // and that must not eat another subnet's free addresses (#6427).
  const freeIPs = reportingV4.reduce(
    (s, n) => s + Math.max(0, n.total_ips - n.allocated_ips),
    0,
  );
  const overallUtil = totalIPs > 0 ? (allocatedIPs / totalIPs) * 100 : 0;
  // IPv6 allocation count is meaningful per-subnet but the totals don't
  // make sense (a /64 has 2^64 hosts); track subnet count + alloc count
  // separately so the IPv4 vs IPv6 split panel can show both dimensions.
  const v6SubnetCount = reportingV6.length;
  const v6AllocCount = reportingV6.reduce((s, n) => s + n.allocated_ips, 0);
  const v4SubnetCount = reportingV4.length;
  const sortedSubnets = [...reporting]
    .filter((s) => s.total_ips > 0)
    .sort((a, b) => b.utilization_percent - a.utilization_percent);
  const topSubnets = sortedSubnets.slice(0, 6);
  const ipamTopSubnets = sortedSubnets.slice(0, 20);
  const critical = reporting.filter(
    (s) =>
      utilizationBand(s.utilization_percent, utilThresholds) === "critical",
  ).length;
  const warning = reporting.filter(
    (s) => utilizationBand(s.utilization_percent, utilThresholds) === "warn",
  ).length;

  const allServers = [
    ...allDnsServers.map((s) => ({ ...s, kind: "dns" as const })),
    ...dhcpServers.map((s) => ({ ...s, kind: "dhcp" as const })),
  ];
  // A server the operator has deliberately paused or put into
  // maintenance is not a fault, and counting one as unhealthy pins the
  // whole dashboard to "degraded" for as long as it stays parked
  // (#942). Maintenance mode is the load-bearing half: #182 already
  // suppresses the heartbeat-stale ALERT server-side for those, so
  // counting them here contradicted our own alerting. ``is_enabled``
  // is DNS-only — DHCP servers have no pause switch — hence the kind
  // narrowing rather than a bare property read.
  const supervisedServers = allServers.filter(
    (s) => !s.maintenance_mode && (s.kind !== "dns" || s.is_enabled !== false),
  );
  const unhealthyServers = supervisedServers.filter(
    (s) => s.status === "unreachable" || s.status === "error",
  ).length;
  const activeServers = supervisedServers.filter(
    (s) => s.status === "active",
  ).length;
  // #882 — an agent that failed to apply its config keeps serving and
  // keeps heartbeating, so ``status``, the health check and
  // ``last_seen_at`` all read normal while the saved zone or scope is
  // live nowhere. That is exactly the silent failure the dashboard
  // should catch, so a failing verdict degrades the header even when
  // the server is otherwise healthy. NULL is UNKNOWN, never ok — an
  // agent too old to report is where a silent revert would hide, so it
  // is deliberately not counted as a failure either.
  const configFailedServers = supervisedServers.filter(
    (s) =>
      s.config_apply_status != null &&
      s.config_apply_status !== "ok" &&
      !isPartialApply(s.config_apply_status, s.config_apply_error),
  ).length;
  // A partial apply (#1280) still needs attention, but nothing failed to
  // apply as a whole, so it is counted apart from "config failed".
  const zonesRefusedServers = supervisedServers.filter((s) =>
    isPartialApply(s.config_apply_status, s.config_apply_error),
  ).length;
  // #1067 — an agent whose daemon is not serving keeps heartbeating too, so
  // ``status`` and the last-seen stamp read normal while it answers nothing
  // (a DNS agent waiting for a bundle that never comes). The agent says so
  // on every heartbeat; that report degrades the header. Read from the
  // server's ``daemon_not_serving``, not ``daemon_status``: a ``degraded``
  // that echoes a failed apply is already counted above as a config
  // failure, and NULL is UNKNOWN — never ok, and not a failure either.
  const daemonDegradedServers = supervisedServers.filter(
    (s) => s.daemon_not_serving === true,
  ).length;
  // The actual offenders, not just how many. "4 agents needing attention"
  // that navigates to a page which does not name those four is the same
  // defect as the old alerts pill — and here no single link can be
  // honest, because the set spans DNS and DHCP servers across different
  // groups. So the Overview names them and each row deep-links to the
  // group whose server list contains it.
  const attentionServers = supervisedServers.filter(agentNeedsAttention);
  // The tile's "healthy" line is everything the panel does NOT list, not
  // everything whose status reads "active" (#2755).
  const healthyServers = supervisedServers.length - attentionServers.length;

  // A read the server refused (or that failed) is not an empty estate
  // (#2754): the header, tiles, strip and heatmap say they cannot be read
  // instead of counting zero and calling it healthy.
  const ipamUnreadable = !!spacesError || !!subnetsError;
  const fleetUnreadable = !!dnsGroupsError || !!dhcpServersError;
  const unreadableWhy = (err: unknown) =>
    isRefused(err) ? "you may not read this" : "couldn't load this";
  // The same for the faces that count one read's rows (#3234): the value is
  // a dash and the sub-line says why, never a zero.
  const subnetsWhy = subnetsError ? unreadableWhy(subnetsError) : undefined;
  const zonesReadError = dnsGroupsError ?? zoneReadError;
  const zonesWhy = zonesReadError ? unreadableWhy(zonesReadError) : undefined;
  const serversWhy =
    dnsGroupsError || dhcpServersError
      ? unreadableWhy(dnsGroupsError ?? dhcpServersError)
      : undefined;

  const degraded =
    unhealthyServers > 0 ||
    configFailedServers > 0 ||
    zonesRefusedServers > 0 ||
    daemonDegradedServers > 0 ||
    critical > 0;
  const healthUnknown = ipamUnreadable || fleetUnreadable;
  const healthTone: Tone = degraded
    ? "bad"
    : warning > 0
      ? "warn"
      : healthUnknown
        ? "default"
        : "good";
  const healthLabel = degraded
    ? "degraded"
    : warning > 0
      ? "near capacity"
      : healthUnknown
        ? "status unknown"
        : "healthy";
  // The label is a rollup of five unrelated things; without this the
  // operator sees "degraded" and has no idea which one to chase. Every
  // input to ``degraded`` above needs its line here, or the header can read
  // "degraded" beside "No … problems detected".
  const healthDetail =
    [
      critical > 0
        ? `${critical} subnet${critical === 1 ? "" : "s"} ≥${utilThresholds.critical}% full`
        : null,
      warning > 0
        ? `${warning} subnet${warning === 1 ? "" : "s"} ≥${utilThresholds.warn}% full`
        : null,
      unhealthyServers > 0
        ? `${unhealthyServers} server${unhealthyServers === 1 ? "" : "s"} unreachable`
        : null,
      configFailedServers > 0
        ? `${configFailedServers} agent${configFailedServers === 1 ? "" : "s"} failed to apply config`
        : null,
      zonesRefusedServers > 0
        ? `${zonesRefusedServers} agent${zonesRefusedServers === 1 ? "" : "s"} with zones refused`
        : null,
      daemonDegradedServers > 0
        ? `${daemonDegradedServers} daemon${daemonDegradedServers === 1 ? "" : "s"} not serving`
        : null,
      healthUnknown
        ? `${[ipamUnreadable ? "subnets" : null, fleetUnreadable ? "servers" : null].filter(Boolean).join(" and ")} could not be read (${unreadableWhy(subnetsError ?? spacesError ?? dnsGroupsError ?? dhcpServersError)}), so health is unknown`
        : null,
    ]
      .filter(Boolean)
      .join(" · ") || "No capacity or server-health problems detected";

  return (
    <div className="h-full overflow-auto p-6">
      <div className="mx-auto max-w-[1400px] space-y-5">
        {/* ── Title + status pill ────────────────────────────────────── */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold tracking-tight">Dashboard</h1>
            <p className="mt-1 flex items-center gap-3 text-xs text-muted-foreground">
              <span className="font-mono">//</span>
              <span
                title={spacesError ? unreadableWhy(spacesError) : undefined}
              >
                {spacesError ? "—" : (spaces?.length ?? 0)} space
                {!spacesError && spaces?.length === 1 ? "" : "s"}
              </span>
              <span>·</span>
              <span
                title={subnetsError ? unreadableWhy(subnetsError) : undefined}
              >
                {subnetsError ? "—" : (subnets?.length ?? 0)} subnet
                {!subnetsError && subnets?.length === 1 ? "" : "s"}
              </span>
              <span>·</span>
              <span
                className="inline-flex cursor-help items-center gap-1.5"
                title={healthDetail}
              >
                <span
                  className={cn(
                    "inline-block h-1.5 w-1.5 rounded-full",
                    TONE_CLASS[healthTone].accent,
                  )}
                />
                <span className={TONE_CLASS[healthTone].value}>
                  {healthLabel}
                </span>
              </span>
            </p>
          </div>
          <div className="flex items-center gap-2">
            {tab === "ipam" && (
              <IpamSpaceFilter
                spaces={spaces ?? []}
                selected={ipamSpaceFilter}
                onChange={setIpamSpaceFilter}
              />
            )}
            {openAlerts.length > 0 && (
              <Link
                to="/admin/alerts"
                title={
                  openAlertsTruncated
                    ? `At least ${openAlerts.length} unresolved alert events — more than this page fetches. Open the Alerts page to triage.`
                    : `${openAlerts.length} unresolved alert event${
                        openAlerts.length === 1 ? "" : "s"
                      } — open the Alerts page to triage`
                }
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium",
                  openAlerts.some((e) => e.severity === "critical")
                    ? "border-red-200 bg-red-50 text-red-700 dark:border-red-900/50 dark:bg-red-950/30 dark:text-red-400 hover:bg-red-100 dark:hover:bg-red-950/50"
                    : "border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-900/50 dark:bg-amber-950/30 dark:text-amber-400 hover:bg-amber-100 dark:hover:bg-amber-950/50",
                )}
              >
                <AlertTriangle className="h-3.5 w-3.5" />
                {openAlerts.length}
                {openAlertsTruncated ? "+" : ""} alert
                {openAlerts.length === 1 ? "" : "s"} open
              </Link>
            )}
            {/* Blanket invalidate, deliberately (#942). This used to
                enumerate twelve query keys, which covered the Overview and
                missed every panel on the Network / Integrations /
                Compliance / Conformity / Security tabs plus most of the
                Overview summary cards — pressing Refresh on five of the
                nine tabs did nothing at all. An allowlist on a button whose
                whole contract is "reload everything on this page" can only
                drift as panels are added; the correct scope is the page,
                and React Query only refetches what is mounted. */}
            <button
              type="button"
              onClick={() => void qc.invalidateQueries()}
              title="Reload every panel on the dashboard."
              className="inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium hover:bg-accent"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          </div>
        </div>

        {/* ── Tab bar ─────────────────────────────────────────────────
            Sub-tabs scope the dashboard to one subsystem at a time.
            Overview keeps the headline KPI grid + heatmap + activity
            feed + platform health; the per-subsystem tabs surface the
            subsystem-scoped panels (charts, server lists, integration
            status) without overcrowding the home view. */}
        <div className="border-b overflow-x-auto">
          <div
            className="flex gap-1 min-w-max whitespace-nowrap"
            {...tabListProps("Dashboard sections")}
          >
            {(
              [
                { key: "overview", label: "Overview", Icon: Activity },
                { key: "ipam", label: "IPAM", Icon: Network },
                { key: "dns", label: "DNS", Icon: Globe2, module: "core.dns" },
                {
                  key: "dhcp",
                  label: "DHCP",
                  Icon: Server,
                  module: "core.dhcp",
                },
                { key: "network", label: "Network", Icon: Waypoints },
                { key: "integrations", label: "Integrations", Icon: Plug },
                { key: "compliance", label: "Compliance", Icon: ShieldCheck },
                {
                  key: "conformity",
                  label: "Conformity",
                  Icon: ClipboardCheck,
                  module: "compliance.conformity",
                },
                { key: "security", label: "Security", Icon: Lock },
              ] as const
            )
              .filter((t) => !("module" in t) || enabled(t.module))
              .map(({ key, label, Icon }) => (
                <button
                  key={key}
                  type="button"
                  {...tabProps("dashboard", key, tab === key)}
                  onClick={() => selectTab(key)}
                  className={cn(
                    "inline-flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2 text-sm font-medium -mb-px transition-colors",
                    tab === key
                      ? "border-primary text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {label}
                </button>
              ))}
          </div>
        </div>

        {/* ── Overview: what needs attention (#942) ──────────────────────
              Overview used to open with the same six inventory counters
              the IPAM / DNS / DHCP tabs repeat verbatim. Space and zone
              counts do not change between visits, so the home page led
              with the least informative thing on it while unhealthy
              agents, capacity pressure and expiring certificates were
              scattered across other tabs or absent. The counters are
              still here — demoted to one line below — and the top of the
              page now answers "what should I look at today". */}
        {tab === "overview" && (
          <div className="grid gap-3 grid-cols-1 sm:grid-cols-2 lg:grid-cols-3">
            <KpiCard
              label="Agents needing attention"
              value={
                fleetUnreadable && attentionServers.length === 0
                  ? "—"
                  : attentionServers.length
              }
              sub={
                attentionServers.length > 0 ? (
                  <span className="text-red-600 dark:text-red-400">
                    {unhealthyServers} unreachable
                    {configFailedServers > 0 &&
                      ` · ${configFailedServers} config failed`}
                    {zonesRefusedServers > 0 &&
                      ` · ${zonesRefusedServers} with zones refused`}
                    {daemonDegradedServers > 0 &&
                      ` · ${daemonDegradedServers} daemon not serving`}
                  </span>
                ) : fleetUnreadable ? (
                  `${unreadableWhy(dnsGroupsError ?? dhcpServersError)} (servers)`
                ) : (
                  `${healthyServers} healthy · paused and maintenance excluded`
                )
              }
              icon={Cpu}
              tone={
                attentionServers.length > 0
                  ? "bad"
                  : fleetUnreadable
                    ? "default"
                    : "good"
              }
            />
            <KpiCard
              label="Capacity pressure"
              value={ipamUnreadable ? "—" : critical + warning}
              sub={
                ipamUnreadable ? (
                  `${unreadableWhy(subnetsError ?? spacesError)} (subnets)`
                ) : critical + warning > 0 ? (
                  <span
                    className={
                      critical > 0
                        ? "text-red-600 dark:text-red-400"
                        : "text-amber-600 dark:text-amber-400"
                    }
                  >
                    {critical} at ≥{utilThresholds.critical}% · {warning} at ≥
                    {utilThresholds.warn}%
                  </span>
                ) : (
                  `no subnet above ${utilThresholds.warn}%`
                )
              }
              icon={Network}
              tone={
                ipamUnreadable
                  ? "default"
                  : critical > 0
                    ? "bad"
                    : warning > 0
                      ? "warn"
                      : "good"
              }
              to="/ipam"
            />
            <WidgetErrorBoundary title="Certificates expiring">
              <CertsExpiringKpi />
            </WidgetErrorBoundary>
          </div>
        )}

        {/* ── KPI grid (IPAM / DNS / DHCP — same data, different lens.
              Overview gets the compact inventory strip instead, and the
              focused tabs own their own headline KPIs). ─────────────── */}
        {(tab === "ipam" || tab === "dns" || tab === "dhcp") && (
          <div className="grid gap-3 grid-cols-2 md:grid-cols-3 lg:grid-cols-6">
            <KpiCard
              label="IP Spaces"
              value={spaces?.length ?? "—"}
              sub={spaces?.[0]?.name?.toUpperCase()}
              icon={Layers}
              to="/ipam"
            />
            <KpiCard
              label="Subnets"
              value={subnetsWhy ? "—" : subnetsScoped.length}
              sub={
                subnetsWhy ? (
                  subnetsWhy
                ) : (
                  <>
                    <span className="text-emerald-600 dark:text-emerald-400">
                      {subnetsScoped.length - critical - warning} healthy
                    </span>
                    {(critical > 0 || warning > 0) && (
                      <>
                        {" · "}
                        <span className="text-red-600 dark:text-red-400">
                          {critical + warning} alert
                          {critical + warning === 1 ? "" : "s"}
                        </span>
                      </>
                    )}
                  </>
                )
              }
              icon={Network}
              tone={
                subnetsWhy
                  ? "default"
                  : critical > 0
                    ? "bad"
                    : warning > 0
                      ? "warn"
                      : "good"
              }
              to="/ipam"
            />
            <KpiCard
              label="Allocated IPs (IPv4)"
              value={subnetsWhy ? "—" : allocatedIPs.toLocaleString()}
              sub={subnetsWhy ?? `${freeIPs.toLocaleString()} free`}
              icon={Activity}
              to="/ipam"
            />
            <KpiCard
              label="Utilization (IPv4)"
              value={subnetsWhy ? "—" : `${overallUtil.toFixed(1)}%`}
              sub={
                subnetsWhy ??
                `${allocatedIPs.toLocaleString()} / ${totalIPs.toLocaleString()}`
              }
              icon={Server}
              tone={
                subnetsWhy
                  ? "default"
                  : overallUtil >= utilThresholds.critical
                    ? "bad"
                    : overallUtil >= utilThresholds.warn
                      ? "warn"
                      : "default"
              }
            />
            {dnsOn && (
              <KpiCard
                label="DNS Zones"
                value={zonesWhy ? "—" : totalZones}
                sub={
                  zonesWhy
                    ? zonesWhy
                    : dnsGroups.length > 0
                      ? `${dnsGroups.length} group${dnsGroups.length === 1 ? "" : "s"}`
                      : "no groups"
                }
                icon={Globe2}
                to="/dns"
              />
            )}
            <KpiCard
              label="Servers"
              value={serversWhy ? "—" : allServers.length}
              sub={
                serversWhy ? (
                  serversWhy
                ) : unhealthyServers > 0 ? (
                  <span className="text-red-600 dark:text-red-400">
                    {activeServers} active · {unhealthyServers} unhealthy
                  </span>
                ) : allServers.length > 0 ? (
                  `${activeServers} active`
                ) : (
                  "none registered"
                )
              }
              icon={Cpu}
              tone={!serversWhy && unhealthyServers > 0 ? "bad" : "default"}
            />
          </div>
        )}

        {tab === "overview" && attentionServers.length > 0 && (
          <WidgetErrorBoundary title="Agents needing attention">
            <AttentionAgentsPanel
              servers={attentionServers}
              dnsGroups={dnsGroups}
              dhcpGroups={dhcpGroups}
              dhcpGroupsFailed={!!dhcpGroupsError}
            />
          </WidgetErrorBoundary>
        )}

        {tab === "overview" && (
          <WidgetErrorBoundary title="Open alerts">
            <OpenAlertsPanel
              events={openAlerts}
              failed={openAlertsFailed}
              error={openAlertsError}
              truncated={openAlertsTruncated}
            />
          </WidgetErrorBoundary>
        )}

        {/* ── Platform health (Overview only) ───────────────────────── */}
        {/* /health/platform gives a caller it treats as anonymous the
            ``{status}`` body only, no ``components`` (#2935). An expired
            token is a 401 now, so the client refreshes and retries (#5352);
            a reply without components (a disabled account, one that must
            change its password) has nothing to draw, so the card is left
            out rather than throwing. The reset keys let a panel that did
            trip retry when the next poll brings new data. */}
        {tab === "overview" && Array.isArray(platformHealth?.components) && (
          <WidgetErrorBoundary
            title="Platform health"
            resetKeys={[platformHealth]}
          >
            <PlatformHealthCard
              health={platformHealth!}
              footer={
                <AgentVersionSummary
                  dnsServers={dnsOn ? allDnsServers : []}
                  dhcpServers={dhcpServers}
                  className="border-t px-4 py-2"
                />
              }
            />
          </WidgetErrorBoundary>
        )}

        {/* ── Inventory strip (#942) — the demoted six KPI cards. Still
              one click from everything they linked to, in a twelfth of
              the vertical space, because "how many zones do we have" is
              a reference lookup rather than a thing to monitor. ─────── */}
        {tab === "overview" && (
          <div className="flex flex-wrap items-center gap-x-1 gap-y-2 rounded-lg border bg-card px-4 py-2.5 text-xs">
            {!spacesError && (
              <InventoryStat
                value={spaces?.length ?? 0}
                label="spaces"
                singular="space"
                to="/ipam"
              />
            )}
            {!subnetsError && (
              <InventoryStat
                value={subnetsScoped.length}
                label="subnets"
                singular="subnet"
                to="/ipam"
              />
            )}
            {!ipamUnreadable && (
              <InventoryStat
                value={allocatedIPs.toLocaleString()}
                label="allocated IPv4"
                title={`${freeIPs.toLocaleString()} free of ${totalIPs.toLocaleString()}`}
                to="/ipam"
              />
            )}
            {!ipamUnreadable && (
              <InventoryStat
                value={`${overallUtil.toFixed(1)}%`}
                label="utilization"
                tone={
                  overallUtil >= utilThresholds.critical
                    ? "bad"
                    : overallUtil >= utilThresholds.warn
                      ? "warn"
                      : undefined
                }
                title={`${allocatedIPs.toLocaleString()} / ${totalIPs.toLocaleString()} IPv4 addresses`}
                to="/ipam"
              />
            )}
            {!zonesReadError && (
              <InventoryStat
                value={totalZones}
                label="DNS zones"
                singular="DNS zone"
                title={`across ${dnsGroups.length} group${dnsGroups.length === 1 ? "" : "s"}`}
                to="/dns"
              />
            )}
            {!fleetUnreadable && (
              <InventoryStat
                value={allServers.length}
                label="servers"
                singular="server"
                title={`${activeServers} active`}
                to="/dns"
              />
            )}
          </div>
        )}

        {/* ── Network overview cards (Overview tab) ───────────────────
              ``items-start`` is the fix for the whitespace, not styling
              (#942): the grid's default stretch made every card as tall
              as the tallest in its row, so a card whose whole content is
              "No subnets scheduled for decommission" rendered as a
              full-height panel of nothing. Each card is now its natural
              height, which self-compacts the empty ones without five
              components needing an empty-state variant. */}
        {tab === "overview" && (
          <div className="grid items-start gap-3 grid-cols-1 sm:grid-cols-2 lg:grid-cols-4">
            <WidgetErrorBoundary title="ASN summary">
              <AsnSummaryCard />
            </WidgetErrorBoundary>
            <WidgetErrorBoundary title="VRF summary">
              <VrfSummaryCard />
            </WidgetErrorBoundary>
            <WidgetErrorBoundary title="Domain summary">
              <DomainsSummaryCard />
            </WidgetErrorBoundary>
            <WidgetErrorBoundary title="Subnet decommissioning">
              <SubnetDecomCard />
            </WidgetErrorBoundary>
            <WidgetErrorBoundary title="Looking Glass health">
              <LookingGlassHealthCard />
            </WidgetErrorBoundary>
          </div>
        )}

        {/* ── DNS query rate (DNS tab only) ──────────────────────────── */}
        {tab === "dns" && dnsOn && (
          <WidgetErrorBoundary title="DNS query rate">
            <DNSQueryRateCard dnsServers={allDnsServers} />
          </WidgetErrorBoundary>
        )}

        {/* ── DHCP pools + traffic (DHCP tab only) ───────────────────── */}
        {tab === "dhcp" && dhcpOn && (
          <WidgetErrorBoundary title="DHCP pools">
            <DhcpPoolPressure dhcpOn={dhcpOn} />
          </WidgetErrorBoundary>
        )}
        {tab === "dhcp" && dhcpOn && (
          <WidgetErrorBoundary title="DHCP traffic">
            <DHCPTrafficCard dhcpServers={dhcpServers} />
          </WidgetErrorBoundary>
        )}

        {/* ── Heatmap (Overview + IPAM) ──────────────────────────────── */}
        {(tab === "overview" || tab === "ipam") && (
          <WidgetErrorBoundary title="Subnet heatmap">
            <SubnetHeatmap
              subnets={reporting}
              unreadable={
                ipamUnreadable
                  ? unreadableWhy(subnetsError ?? spacesError)
                  : null
              }
            />
          </WidgetErrorBoundary>
        )}

        {/* ── IPAM-specific summary cards ───────────────────────────── */}
        {tab === "ipam" && (
          <div className="grid gap-3 grid-cols-2 md:grid-cols-3">
            {/* IPv4 vs IPv6 split — counts only; v6 host counts are
                meaningless. */}
            <div className="rounded-lg border bg-card p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs uppercase tracking-wide text-muted-foreground">
                  IPv4 / IPv6 split
                </span>
                <Layers className="h-4 w-4 text-muted-foreground" />
              </div>
              <div className="mt-3 space-y-2">
                <div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono">IPv4</span>
                    <span className="text-muted-foreground">
                      {subnetsWhy
                        ? subnetsWhy
                        : `${v4SubnetCount} subnet${v4SubnetCount === 1 ? "" : "s"} · ${allocatedIPs.toLocaleString()} alloc`}
                    </span>
                  </div>
                  <div className="mt-1 h-2 overflow-hidden rounded-full bg-muted">
                    <div
                      className="h-full bg-blue-500"
                      style={{
                        width: `${
                          v4SubnetCount + v6SubnetCount === 0
                            ? 0
                            : (v4SubnetCount /
                                (v4SubnetCount + v6SubnetCount)) *
                              100
                        }%`,
                      }}
                    />
                  </div>
                </div>
                <div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono">IPv6</span>
                    <span className="text-muted-foreground">
                      {subnetsWhy
                        ? subnetsWhy
                        : `${v6SubnetCount} subnet${v6SubnetCount === 1 ? "" : "s"} · ${v6AllocCount.toLocaleString()} alloc`}
                    </span>
                  </div>
                  <div className="mt-1 h-2 overflow-hidden rounded-full bg-muted">
                    <div
                      className="h-full bg-purple-500"
                      style={{
                        width: `${
                          v4SubnetCount + v6SubnetCount === 0
                            ? 0
                            : (v6SubnetCount /
                                (v4SubnetCount + v6SubnetCount)) *
                              100
                        }%`,
                      }}
                    />
                  </div>
                </div>
              </div>
            </div>

            {natOn && (
              <KpiCard
                label="NAT mappings"
                value={natTotal ?? "—"}
                sub={natTotal === 0 ? "none configured" : "operator-curated"}
                icon={Plug}
                to="/ipam/nat"
              />
            )}

            <KpiCard
              label="Capacity headroom"
              value={subnetsWhy ? "—" : `${(100 - overallUtil).toFixed(1)}%`}
              sub={subnetsWhy ?? `${freeIPs.toLocaleString()} IPv4 free`}
              icon={HardDrive}
              tone={
                subnetsWhy
                  ? "default"
                  : overallUtil >= utilThresholds.critical
                    ? "bad"
                    : overallUtil >= utilThresholds.warn
                      ? "warn"
                      : "good"
              }
            />

            {/* New-device watch (#459) — renders nothing when the
                security.new_device_watch module is off. */}
            <NewDevicesKpi />
          </div>
        )}

        {/* ── Overview: Top subnets (compact) + Live activity ─────────── */}
        {tab === "overview" && (
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            {/* Top Subnets */}
            <div className="rounded-lg border bg-card">
              <div className="flex items-center justify-between border-b px-4 py-2.5">
                <div className="flex items-center gap-2">
                  <span className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500" />
                  <h3 className="text-xs font-semibold uppercase tracking-wider">
                    Top Subnets by Utilization
                  </h3>
                </div>
                <span className="text-[11px] text-muted-foreground">
                  {subnetsError
                    ? "—"
                    : `Showing ${topSubnets.length} of ${subnets?.length ?? 0}`}
                </span>
              </div>
              <div className="overflow-x-auto">
                <div className="min-w-[480px] divide-y">
                  {topSubnets.length === 0 ? (
                    <div className="px-4 py-8 text-center text-xs text-muted-foreground">
                      <ListEmpty error={subnetsError} what="subnets">
                        No subnets have allocated IPs yet.
                      </ListEmpty>
                    </div>
                  ) : (
                    topSubnets.map((subnet) => (
                      <Link
                        key={subnet.id}
                        to={`/ipam?subnet=${subnet.id}`}
                        className="flex items-center gap-4 px-4 py-2.5 transition-colors hover:bg-accent/40"
                      >
                        <span className="w-32 flex-shrink-0 font-mono text-xs">
                          {subnet.network}
                        </span>
                        <span className="w-32 truncate text-xs text-muted-foreground">
                          {subnet.name || (
                            <span className="text-muted-foreground/40">—</span>
                          )}
                        </span>
                        <div className="flex-1">
                          <UtilizationBar
                            percent={subnet.utilization_percent}
                            network={subnet.network}
                          />
                        </div>
                        <span className="w-24 shrink-0 whitespace-nowrap text-right text-[11px] tabular-nums text-muted-foreground">
                          {capacityLabel(subnet)}
                        </span>
                      </Link>
                    ))
                  )}
                </div>
              </div>
            </div>

            {/* Live activity */}
            <div className="rounded-lg border bg-card">
              <div className="flex items-center justify-between border-b px-4 py-2.5">
                <div className="flex items-center gap-2">
                  <span className="relative inline-flex h-1.5 w-1.5">
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                    <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-emerald-500" />
                  </span>
                  <h3 className="text-xs font-semibold uppercase tracking-wider">
                    Live Activity
                  </h3>
                </div>
                <Link
                  to="/admin/audit"
                  className="text-[11px] text-muted-foreground hover:text-foreground"
                >
                  view all →
                </Link>
              </div>
              <div className="overflow-x-auto">
                <div className="min-w-[440px] divide-y">
                  {recentError || (!canReadAudit && !permsLoading) ? (
                    <div className="px-4 py-8 text-center text-xs text-muted-foreground">
                      {recentError ? (
                        <ListReadError
                          error={recentError}
                          what="the audit log"
                        />
                      ) : permsFailed ? (
                        // A failed permissions read is not a missing grant
                        // (#3541): ``can`` is false for everyone then.
                        "Your permissions could not be read, so the audit log was not requested. Reload to try again."
                      ) : (
                        "You don't have permission to see the audit log."
                      )}
                    </div>
                  ) : !recent || recent.items.length === 0 ? (
                    <div className="px-4 py-8 text-center text-xs text-muted-foreground">
                      No recent activity.
                      {(canRead("write", "subnet") ||
                        canRead("write", "dns_record")) &&
                        " Try creating a subnet or a DNS record."}
                    </div>
                  ) : (
                    recent.items.slice(0, 12).map((entry) => (
                      <div
                        key={entry.id}
                        className="flex items-center gap-2.5 px-4 py-2 text-[11px]"
                      >
                        <span className="w-14 flex-shrink-0 tabular-nums text-muted-foreground">
                          {humanTime(entry.timestamp)}
                        </span>
                        {/* The badge used to reserve 144 px for names that
                            are usually six characters, so the two columns
                            that identify WHAT changed and WHO changed it
                            were squeezed into what was left and truncated
                            to "Administr…". It now takes what it needs and
                            truncates itself, with the full text on hover
                            everywhere (#942). */}
                        <span
                          className="min-w-0 max-w-[9rem] flex-shrink-0 truncate"
                          title={`${entry.action}${entry.resource_type ? ` · ${entry.resource_type.replace(/_/g, " ")}` : ""}`}
                        >
                          <ActionBadge
                            action={entry.action}
                            result={entry.result}
                          />
                        </span>
                        <span
                          className="flex-1 truncate font-mono"
                          title={entry.resource_display}
                        >
                          {entry.resource_display}
                        </span>
                        <span
                          className="w-24 flex-shrink-0 truncate text-right text-muted-foreground"
                          title={entry.user_display_name}
                        >
                          {entry.user_display_name}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ── IPAM tab: Top Subnets (extended list) ──────────────────── */}
        {tab === "ipam" && (
          <div className="rounded-lg border bg-card">
            <div className="flex items-center justify-between border-b px-4 py-2.5">
              <div className="flex items-center gap-2">
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500" />
                <h3 className="text-xs font-semibold uppercase tracking-wider">
                  Top Subnets by Utilization
                </h3>
              </div>
              <span className="text-[11px] text-muted-foreground">
                {subnetsError
                  ? "—"
                  : `Showing ${ipamTopSubnets.length} of ${subnetsScoped.length}`}
              </span>
            </div>
            <div className="divide-y">
              {ipamTopSubnets.length === 0 ? (
                <div className="px-4 py-8 text-center text-xs text-muted-foreground">
                  <ListEmpty error={subnetsError} what="subnets">
                    No subnets have allocated IPs yet.
                  </ListEmpty>
                </div>
              ) : (
                ipamTopSubnets.map((subnet) => (
                  <Link
                    key={subnet.id}
                    to={`/ipam?subnet=${subnet.id}`}
                    className="flex items-center gap-4 px-4 py-2.5 transition-colors hover:bg-accent/40"
                  >
                    <span className="w-32 flex-shrink-0 font-mono text-xs">
                      {subnet.network}
                    </span>
                    <span className="w-40 truncate text-xs text-muted-foreground">
                      {subnet.name || (
                        <span className="text-muted-foreground/40">—</span>
                      )}
                    </span>
                    <div className="flex-1">
                      <UtilizationBar
                        percent={subnet.utilization_percent}
                        network={subnet.network}
                      />
                    </div>
                    <span className="w-28 shrink-0 whitespace-nowrap text-right text-[11px] tabular-nums text-muted-foreground">
                      {capacityLabel(subnet)}
                    </span>
                  </Link>
                ))
              )}
            </div>
          </div>
        )}

        {/* ── DNS tab: Server list ──────────────────────────────────── */}
        {tab === "dns" && dnsOn && allDnsServers.length > 0 && (
          <div className="rounded-lg border bg-card">
            <div className="flex items-center justify-between border-b px-4 py-2.5">
              <div className="flex items-center gap-2">
                <Globe2 className="h-3.5 w-3.5 text-muted-foreground" />
                <h3 className="text-xs font-semibold uppercase tracking-wider">
                  DNS Servers ({allDnsServers.length})
                </h3>
                <span className="text-[11px] text-muted-foreground">
                  {zonesWhy
                    ? "zones unavailable"
                    : `${totalZones} zone${totalZones === 1 ? "" : "s"}`}{" "}
                  · {dnsGroups.length} group{dnsGroups.length === 1 ? "" : "s"}
                </span>
              </div>
            </div>
            <div className="overflow-x-auto">
              <div className="min-w-[520px] divide-y">
                {allDnsServers.map((s) => {
                  const group = dnsGroups.find((g) => g.id === s.group_id);
                  return (
                    <ServerRow
                      key={s.id}
                      name={s.name}
                      host={`${s.host}:${s.port}`}
                      driver={s.driver}
                      status={s.status}
                      groupName={group?.name ?? "—"}
                      lastSeen={s.last_health_check_at}
                      isEnabled={s.is_enabled !== false}
                      maintenance={s.maintenance_mode}
                      configApplyStatus={s.config_apply_status}
                      configApplyError={s.config_apply_error}
                      daemonStatus={s.daemon_status}
                      daemonReason={s.daemon_reason}
                      daemonNotServing={s.daemon_not_serving}
                    />
                  );
                })}
              </div>
            </div>
          </div>
        )}
        {tab === "dns" && dnsOn && allDnsServers.length === 0 && (
          <div className="rounded-lg border border-dashed p-10 text-center">
            <Globe2 className="mx-auto mb-3 h-10 w-10 text-muted-foreground/30" />
            {dnsGroupsError || dnsServerReadError ? (
              <p className="text-sm text-muted-foreground">
                <ListReadError
                  error={dnsGroupsError ?? dnsServerReadError}
                  what="DNS servers"
                />
              </p>
            ) : (
              <>
                <p className="text-sm font-medium">No DNS servers registered</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  Register a DNS server to see query rates, zones, and health
                  here.
                </p>
              </>
            )}
          </div>
        )}

        {/* ── DHCP tab: Server list + HA pairs ──────────────────────── */}
        {tab === "dhcp" && dhcpServers.length > 0 && (
          <div className="rounded-lg border bg-card">
            <div className="flex items-center justify-between border-b px-4 py-2.5">
              <div className="flex items-center gap-2">
                <Server className="h-3.5 w-3.5 text-muted-foreground" />
                <h3 className="text-xs font-semibold uppercase tracking-wider">
                  DHCP Servers ({dhcpServers.length})
                </h3>
                <span className="text-[11px] text-muted-foreground">
                  {dhcpGroupsError ? (
                    "groups unavailable"
                  ) : (
                    <>
                      {dhcpGroups.length} group
                      {dhcpGroups.length === 1 ? "" : "s"}
                      {haGroups.length > 0 &&
                        ` · ${haGroups.length} HA pair${haGroups.length === 1 ? "" : "s"}`}
                    </>
                  )}
                </span>
              </div>
            </div>
            {dhcpGroupsError && (
              <div
                role="alert"
                className="border-b px-4 py-2 text-xs"
                data-testid="dhcp-groups-error"
              >
                <ListReadError error={dhcpGroupsError} what="DHCP groups" />
              </div>
            )}
            <div className="overflow-x-auto">
              <div className="min-w-[520px] divide-y">
                {dhcpServers.map((s) => {
                  const group = dhcpGroups.find(
                    (g) => g.id === s.server_group_id,
                  );
                  return (
                    <ServerRow
                      key={s.id}
                      name={s.name}
                      host={`${s.host}:${s.port}`}
                      driver={s.driver}
                      status={
                        !s.agent_approved ? "pending" : (s.status ?? "unknown")
                      }
                      groupName={
                        group?.name ??
                        (dhcpGroupsError && s.server_group_id
                          ? "—"
                          : "ungrouped")
                      }
                      lastSeen={s.last_health_check_at}
                      maintenance={s.maintenance_mode}
                      configApplyStatus={s.config_apply_status}
                      configApplyError={s.config_apply_error}
                      daemonStatus={s.daemon_status}
                      daemonReason={s.daemon_reason}
                      daemonNotServing={s.daemon_not_serving}
                    />
                  );
                })}
              </div>
            </div>
            {haGroups.length > 0 && (
              <>
                <div
                  className="flex items-center gap-1.5 border-t bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground"
                  title={HA_V4_ONLY_NOTE}
                >
                  <Shield className="h-3 w-3" />
                  HA Pairs · DHCPv4 ({haGroups.length})
                </div>
                <div className="divide-y">
                  {haGroups.map((g) => (
                    <FailoverRow key={g.id} group={g} />
                  ))}
                </div>
              </>
            )}
          </div>
        )}
        {tab === "dhcp" && dhcpOn && dhcpServers.length === 0 && (
          <div className="rounded-lg border border-dashed p-10 text-center">
            <Server className="mx-auto mb-3 h-10 w-10 text-muted-foreground/30" />
            {dhcpServersError ? (
              <p className="text-sm text-muted-foreground">
                <ListReadError error={dhcpServersError} what="DHCP servers" />
              </p>
            ) : (
              <>
                <p className="text-sm font-medium">
                  No DHCP servers registered
                </p>
                <p className="mt-1 text-xs text-muted-foreground">
                  Register a DHCP server to see lease activity, scopes, and HA
                  state here.
                </p>
              </>
            )}
          </div>
        )}

        {/* ── Integrations panel (IPAM tab — they populate IPAM) ────── */}
        {tab === "ipam" &&
          (kubernetesEnabled ||
            dockerEnabled ||
            proxmoxEnabled ||
            opnsenseEnabled ||
            panosEnabled ||
            fortinetEnabled ||
            merakiEnabled ||
            cloudEnabled ||
            tailscaleEnabled ||
            unifiEnabled ||
            netbirdEnabled ||
            vsphereEnabled ||
            ddiMirrorEnabled) && (
            <div className="space-y-1.5">
              {ipamFilterActive && (
                <p className="px-1 text-[10px] uppercase tracking-wide text-muted-foreground">
                  Integrations are not space-scoped — the filter doesn't apply
                  here.
                </p>
              )}
              <IntegrationsPanel
                kubernetesEnabled={kubernetesEnabled}
                dockerEnabled={dockerEnabled}
                proxmoxEnabled={proxmoxEnabled}
                opnsenseEnabled={opnsenseEnabled}
                panosEnabled={panosEnabled}
                fortinetEnabled={fortinetEnabled}
                merakiEnabled={merakiEnabled}
                cloudEnabled={cloudEnabled}
                tailscaleEnabled={tailscaleEnabled}
                unifiEnabled={unifiEnabled}
                clusters={k8sClusters}
                hosts={dockerHosts}
                proxmoxNodes={proxmoxNodes}
                opnsenseRouters={opnsenseRouters}
                panosFirewalls={panosFirewalls}
                fortinetFirewalls={fortinetFirewalls}
                merakiOrgs={merakiOrgs}
                cloudEndpoints={cloudEndpoints}
                tailscaleTenants={tailscaleTenants}
                unifiControllers={unifiControllers}
                netbirdEnabled={netbirdEnabled}
                netbirdInstances={netbirdInstances}
                vsphereEnabled={vsphereEnabled}
                vsphereTargets={vsphereTargets}
                ddiMirrorEnabled={ddiMirrorEnabled}
                ddiMirrorTargets={ddiMirrorTargets}
                // A failed refetch over rows already read keeps the rows.
                errors={{
                  k8s: k8sClusters.length
                    ? null
                    : (k8sClustersError ?? read("kubernetes_cluster").error),
                  docker: dockerHosts.length
                    ? null
                    : (dockerHostsError ?? read("docker_host").error),
                  tailscale: tailscaleTenants.length
                    ? null
                    : (tailscaleTenantsError ?? read("tailscale_tenant").error),
                  netbird: netbirdInstances.length
                    ? null
                    : (netbirdInstancesError ?? read("netbird_instance").error),
                  proxmox: proxmoxNodes.length
                    ? null
                    : (proxmoxNodesError ?? read("proxmox_node").error),
                  opnsense: opnsenseRouters.length
                    ? null
                    : (opnsenseRoutersError ?? read("opnsense_router").error),
                  panos: panosFirewalls.length
                    ? null
                    : (panosFirewallsError ?? read("panos_firewall").error),
                  fortinet: fortinetFirewalls.length
                    ? null
                    : (fortinetFirewallsError ??
                      read("fortinet_firewall").error),
                  meraki: merakiOrgs.length
                    ? null
                    : (merakiOrgsError ?? read("meraki_org").error),
                  cloud: cloudEndpoints.length
                    ? null
                    : (cloudEndpointsError ?? read("cloud_endpoint").error),
                  unifi: unifiControllers.length
                    ? null
                    : (unifiControllersError ?? read("unifi_controller").error),
                  vsphere: vsphereTargets.length
                    ? null
                    : (vsphereTargetsError ?? read("vsphere_target").error),
                  ddiMirror: ddiMirrorTargets.length
                    ? null
                    : (ddiMirrorTargetsError ??
                      read("ddi_mirror_target").error),
                }}
              />
            </div>
          )}

        {/* ── Network tab ───────────────────────────────────────────── */}
        {tab === "network" && <NetworkPanel />}

        {tab === "integrations" && <IntegrationsDashboardTabPanel />}

        {tab === "security" && <SecurityPanel />}

        {tab === "compliance" && (
          <CompliancePanel
            subnets={subnets ?? []}
            subnetsError={subnetsError}
          />
        )}

        {/* ── Conformity tab ────────────────────────────────────────── */}
        {tab === "conformity" && <ConformityPanel />}

        {/* ── Empty state (Overview only) ───────────────────────────── */}
        {tab === "overview" &&
          subnets?.length === 0 &&
          spaces?.length === 0 && (
            <div className="rounded-lg border border-dashed p-10 text-center">
              <FileText className="mx-auto mb-3 h-10 w-10 text-muted-foreground/30" />
              <p className="text-sm font-medium">Welcome to SpatiumDDI</p>
              <p className="mt-1 text-xs text-muted-foreground">
                Head to{" "}
                <Link
                  to="/ipam"
                  className="text-primary underline underline-offset-2"
                >
                  IPAM
                </Link>{" "}
                to create your first IP space + subnet.
              </p>
            </div>
          )}
      </div>
    </div>
  );
}

/**
 * Multi-select IP-space filter pill (issue #115). Default "All spaces";
 * selecting a subset narrows every IPAM-tab card. Renders nothing when
 * fewer than two spaces exist — there's nothing to filter against.
 */
export function IpamSpaceFilter({
  spaces,
  selected,
  onChange,
}: {
  spaces: IPSpace[];
  selected: string[];
  onChange: (next: string[]) => void;
}) {
  const [open, setOpen] = useState(false);
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  // Esc / outside press / focus leaving close the picker (#3159).
  const closePicker = useCallback(() => setOpen(false), []);
  const { onBlur } = useDismissableMenu({
    open,
    onClose: closePicker,
    containerRef: wrapperRef,
    triggerRef,
  });

  const sortedSpaces = useMemo(
    () => [...spaces].sort((a, b) => a.name.localeCompare(b.name)),
    [spaces],
  );

  if (sortedSpaces.length < 2) return null;

  const allSelected = selected.length === 0;
  const label = allSelected
    ? "Spaces: All"
    : `Spaces: ${selected.length} selected`;

  function toggle(id: string) {
    if (selected.includes(id)) {
      onChange(selected.filter((x) => x !== id));
    } else {
      onChange([...selected, id]);
    }
  }

  return (
    <div className="relative" ref={wrapperRef} onBlur={onBlur}>
      <button
        ref={triggerRef}
        type="button"
        aria-haspopup="true"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        title="Scope IPAM-tab cards to one or more IP spaces"
        className={cn(
          "inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium hover:bg-accent",
          !allSelected &&
            "border-primary/40 bg-primary/5 text-primary dark:bg-primary/10",
        )}
      >
        <Layers className="h-3.5 w-3.5" />
        {label}
        <ChevronDown className="h-3 w-3 opacity-60" />
      </button>

      {open && (
        <div className="absolute right-0 top-full z-30 mt-1 w-[260px] rounded-md border bg-popover shadow-lg">
          <div className="flex items-center justify-between border-b px-3 py-2 text-[11px] text-muted-foreground">
            <span className="font-medium uppercase tracking-wide">
              IP Spaces
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onChange([])}
                className="hover:text-foreground"
                title="Show all spaces"
              >
                All
              </button>
              <span className="opacity-40">·</span>
              <button
                type="button"
                onClick={() => onChange(sortedSpaces.map((s) => s.id))}
                className="hover:text-foreground"
                title="Select every space (effectively the same as All — kept for symmetry)"
              >
                None
              </button>
            </div>
          </div>
          <div className="max-h-[280px] overflow-auto py-1">
            {sortedSpaces.map((s) => {
              const checked = !allSelected && selected.includes(s.id);
              return (
                <label
                  key={s.id}
                  className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-xs hover:bg-accent"
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggle(s.id)}
                    className="h-3.5 w-3.5"
                  />
                  <span className="truncate">{s.name}</span>
                  {s.is_default && (
                    <span className="ml-auto rounded bg-muted px-1.5 py-0 text-[10px] uppercase text-muted-foreground">
                      Default
                    </span>
                  )}
                </label>
              );
            })}
          </div>
          {!allSelected && (
            <div className="border-t px-3 py-2">
              <button
                type="button"
                onClick={() => {
                  onChange([]);
                  // The button is drawn only while a filter is set, so it
                  // removes itself: close the list and hand focus to the
                  // trigger, as Esc does, rather than the page body (#4222).
                  setOpen(false);
                  triggerRef.current?.focus();
                }}
                className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground"
              >
                <X className="h-3 w-3" />
                Clear filter
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/**
 * Config-apply verdict chip (#882, surfaced here by #942).
 *
 * The failure this makes visible is silent by construction: an agent
 * that could not apply its config keeps serving the PREVIOUS one and
 * keeps heartbeating, so `status`, the health probe and `last_seen_at`
 * all read normal while the zone or scope the operator saved is live
 * nowhere.
 *
 * NULL renders nothing rather than "ok" — an agent too old to report a
 * verdict is exactly where a silent revert would hide, and painting
 * that green would be the same lie in a different colour.
 */
function ConfigApplyChip({
  status,
  error,
}: {
  status: ConfigApplyStatus | null;
  error?: string | null;
}) {
  if (status == null || status === "ok") return null;
  // A partial apply reports `reverted`, but nothing rolled back (#1280).
  if (isPartialApply(status, error)) {
    return (
      <StatusChip
        tone="amber"
        label="zones held back"
        title={`${PARTIAL_APPLY_EXPLAIN}\n\n${partialApplyDetail(error)}`}
      />
    );
  }
  // `reverted` means a known-good config is still serving; the other two
  // mean the running state is wrong or unknown.
  const tone = status === "reverted" ? "amber" : "red";
  const label = status === "reverted" ? "config reverted" : `config ${status}`;
  return (
    <StatusChip
      tone={tone}
      label={label.replace(/_/g, " ")}
      title={
        error ||
        (status === "reverted"
          ? "The saved config failed to apply; the agent rolled back and is serving the previous one."
          : "The saved config failed to apply and the rollback did not succeed. Running state is unknown.")
      }
    />
  );
}

/**
 * #1067 — the daemon state the agent itself reports. A DNS agent whose
 * `named` never started (no bundle yet) heartbeats every 30 s with
 * `daemon.status = degraded`; before #1067 the control plane dropped the
 * field and the row read healthy. Renders only on the server's
 * `daemon_not_serving` — never on `ok`, never on null (never reported: a
 * pre-#1061 agent or an agentless driver — unknown, not healthy, and not a
 * failure either, the same posture as the config chip), and never on a
 * `degraded` that echoes a failed apply, which `ConfigApplyChip` beside it
 * already shows at #882's severity.
 */
function DaemonChip({
  notServing,
  status,
  reason,
}: {
  notServing: boolean | null;
  status: string | null;
  reason?: string | null;
}) {
  if (notServing !== true || status == null) return null;
  return (
    <StatusChip
      tone="red"
      label={`daemon ${status}`.replace(/_/g, " ")}
      title={
        reason ||
        "The agent is heartbeating but reports that its daemon is not serving."
      }
    />
  );
}

function ServerRow({
  name,
  host,
  driver,
  status,
  groupName,
  lastSeen,
  isEnabled = true,
  maintenance = false,
  configApplyStatus = null,
  configApplyError = null,
  daemonStatus = null,
  daemonReason = null,
  daemonNotServing = null,
}: {
  name: string;
  host: string;
  driver: string;
  status: string;
  groupName: string;
  lastSeen?: string | null;
  isEnabled?: boolean;
  maintenance?: boolean;
  configApplyStatus?: ConfigApplyStatus | null;
  configApplyError?: string | null;
  daemonStatus?: string | null;
  daemonReason?: string | null;
  daemonNotServing?: boolean | null;
}) {
  const dotCls =
    status === "active"
      ? "bg-emerald-500"
      : status === "syncing"
        ? "bg-blue-500"
        : status === "pending"
          ? "bg-amber-500"
          : status === "unreachable" || status === "error"
            ? "bg-red-500"
            : "bg-muted-foreground/40";
  const StatusIcon =
    status === "active"
      ? Check
      : status === "unreachable" || status === "error"
        ? Ban
        : Activity;
  return (
    <div className="flex items-center gap-3 px-4 py-2 text-[11px]">
      <span className="relative inline-flex h-2 w-2 flex-shrink-0">
        {status === "active" && isEnabled && (
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-60" />
        )}
        <span
          className={cn(
            "relative inline-flex h-2 w-2 rounded-full",
            isEnabled ? dotCls : "bg-muted-foreground/40",
          )}
          title={isEnabled ? status : "disabled"}
        />
      </span>
      <span className="w-28 truncate font-semibold" title={name}>
        {name}
      </span>
      <span
        className="w-36 truncate font-mono text-muted-foreground"
        title={host}
      >
        {host}
      </span>
      <span className="w-20 truncate text-muted-foreground" title={driver}>
        {driver}
      </span>
      <span className="w-24 truncate text-muted-foreground" title={groupName}>
        {groupName}
      </span>
      <div className="ml-auto flex flex-shrink-0 items-center gap-1.5">
        {maintenance && (
          <StatusChip
            tone="amber"
            label="maintenance"
            title="Operator-set maintenance mode — health alerts are suppressed for this server."
          />
        )}
        <ConfigApplyChip status={configApplyStatus} error={configApplyError} />
        <DaemonChip
          notServing={daemonNotServing}
          status={daemonStatus}
          reason={daemonReason}
        />
        <StatusIcon className="h-3 w-3 text-muted-foreground/50" />
      </div>
      <span className="w-20 flex-shrink-0 text-right text-muted-foreground">
        {!isEnabled
          ? "disabled"
          : lastSeen
            ? `checked ${humanTime(lastSeen)}`
            : "never"}
      </span>
    </div>
  );
}

/**
 * DHCP pool pressure (#942, over the #913 occupancy computation).
 *
 * The DHCP tab used to show an empty traffic chart and a server list —
 * nothing about leases or pools, despite "can a client still get an
 * address" being the flagship DHCP question and the arithmetic having
 * existed since #339. This answers it fleet-wide in one call.
 *
 * Dynamic pools only, matching the endpoint, the per-scope endpoint and
 * the `dhcp_pool_exhaustion` alert evaluator: an excluded range is never
 * offered to a client and a reserved one is *supposed* to fill up, so
 * either would render as a red exhaustion bar for behaving correctly.
 */
export function DhcpPoolPressure({ dhcpOn }: { dhcpOn: boolean }) {
  // Add Pool on a scope is a write on dhcp_pool (#4314).
  const canAddPool = usePermissions().can("write", "dhcp_pool");
  const gate = useReadGate().read("dhcp_pool");
  const query = useQuery({
    queryKey: ["dhcp-pool-occupancy", "fleet"],
    queryFn: () => dhcpApi.fleetPoolOccupancy(8),
    refetchInterval: pollUnlessRefused(60_000),
    // Belt and braces with the caller's ``dhcpOn`` guard (#2130).
    enabled: dhcpOn && gate.may,
  });
  const { data } = query;
  const error = query.error ?? gate.error;
  const isError = !!error;
  const isLoading = query.isLoading || gate.checking;

  // A failed fetch must not render as "no pools configured" — that is the
  // same false-calm this panel exists to prevent, and an error boundary
  // does not catch a rejected query. A refusal is neither: the role may
  // not read pools, so say that rather than "could not load" (#3456).
  if (isError && isRefused(error)) {
    return (
      <div className="rounded-lg border bg-card px-4 py-3 text-xs">
        <ListReadError error={error} what="DHCP pool occupancy" />
      </div>
    );
  }
  if (isError) {
    return (
      <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-900/50 dark:bg-red-950/30 dark:text-red-400">
        Could not load pool occupancy — allocation pressure is unknown, not
        clear: {formatApiError(error, "the request failed")}
      </div>
    );
  }
  if (isLoading) {
    return (
      <div className="rounded-lg border bg-card px-4 py-3 text-xs text-muted-foreground">
        Loading pool occupancy…
      </div>
    );
  }
  if (!data || data.pool_count === 0) {
    return (
      <div className="rounded-lg border bg-card px-4 py-3 text-xs text-muted-foreground">
        No dynamic DHCP pools configured.
        {canAddPool &&
          " Add a pool to a scope to see allocation pressure here."}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="grid gap-3 grid-cols-2 lg:grid-cols-4">
        <KpiCard
          label="Active leases"
          value={data.active_lease_count.toLocaleString()}
          sub="distinct addresses"
          icon={Activity}
          to="/dhcp"
        />
        <KpiCard
          label="Dynamic pools"
          value={data.pool_count}
          sub="fleet-wide"
          icon={Layers}
          to="/dhcp"
        />
        <KpiCard
          label="Pools ≥ 80%"
          value={data.pools_warning}
          tone={data.pools_warning > 0 ? "warn" : "good"}
          sub="nearing exhaustion"
          icon={AlertTriangle}
          to="/dhcp"
        />
        <KpiCard
          label="Pools ≥ 95%"
          value={data.pools_critical}
          tone={data.pools_critical > 0 ? "bad" : "good"}
          sub="effectively full"
          icon={AlertTriangle}
          to="/dhcp"
        />
      </div>

      <div className="rounded-lg border bg-card">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
          <div className="flex items-center gap-2">
            <Server className="h-3.5 w-3.5 text-muted-foreground" />
            <h3 className="text-xs font-semibold uppercase tracking-wider">
              Pools nearest exhaustion
            </h3>
            <span className="text-[11px] text-muted-foreground">
              showing {data.pools.length} of {data.pool_count}
            </span>
          </div>
          <span
            className="text-[11px] text-muted-foreground"
            title="Occupancy is derived from mirrored lease rows, so its freshness follows the last lease pull — not the moment this page rendered."
          >
            as of {humanTime(data.computed_at)}
          </span>
        </div>
        <div className="overflow-x-auto">
          <div className="min-w-[620px] divide-y">
            {data.pools.map((p) => (
              <Link
                key={p.pool_id}
                // DHCPPage restores from ``group`` / ``server`` only —
                // a ``scope`` param is silently dropped and the click
                // lands on whatever was last selected. Deep-link to the
                // owning group, whose panel lists this scope.
                to={`/dhcp?group=${p.group_id}`}
                className="flex items-center gap-4 px-4 py-2.5 transition-colors hover:bg-accent/40"
              >
                <span
                  className="w-52 shrink-0 truncate font-mono text-xs"
                  title={`${p.start_ip} – ${p.end_ip}`}
                >
                  {p.start_ip}–{p.end_ip}
                </span>
                <span className="w-36 truncate text-xs text-muted-foreground">
                  {p.scope_name || p.subnet_network || (
                    <span className="text-muted-foreground/40">—</span>
                  )}
                </span>
                <span className="w-24 truncate text-[11px] text-muted-foreground">
                  {p.group_name}
                </span>
                {/* A scope the operator deactivated is not handing out
                    addresses, so its number is real but not urgent. Flagged
                    rather than hidden — the exhaustion alert still fires on
                    these, and a panel that silently disagreed with the
                    alerting is how a wrong all-clear gets reported. */}
                {!p.scope_is_active && (
                  <StatusChip
                    tone="gray"
                    label="inactive"
                    title="The parent scope is deactivated — it is not currently serving addresses."
                  />
                )}
                <div className="flex-1">
                  <UtilizationBar
                    percent={p.percent}
                    tone={poolOccupancyTone(p.percent)}
                  />
                </div>
                <span className="w-28 shrink-0 whitespace-nowrap text-right text-[11px] tabular-nums text-muted-foreground">
                  {p.assigned.toLocaleString()} / {p.total.toLocaleString()}
                </span>
              </Link>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Failover channel row ───────────────────────────────────────────────────
// Kea HA states: normal / hot-standby / load-balancing / ready → green;
// waiting / syncing / communications-interrupted → amber;
// partner-down / terminated → red; null/unknown → muted.
function haStateDotCls(state: string | null | undefined): string {
  if (!state) return "bg-muted-foreground/40";
  if (
    state === "normal" ||
    state === "hot-standby" ||
    state === "load-balancing" ||
    state === "ready"
  )
    return "bg-emerald-500";
  if (state === "partner-down" || state === "terminated") return "bg-red-500";
  return "bg-amber-500";
}

function FailoverRow({ group }: { group: DHCPServerGroup }) {
  // Only Kea members participate in HA. Sort by name for stable display.
  const kea = [...(group.servers ?? [])]
    .filter((s) => s.driver === "kea")
    .sort((a, b) => a.name.localeCompare(b.name));
  return (
    <Link
      to="/dhcp"
      className="flex items-center gap-3 px-4 py-2 text-[11px] hover:bg-muted/30"
    >
      <Shield className="h-3 w-3 flex-shrink-0 text-muted-foreground/60" />
      <span className="w-28 truncate font-semibold" title={group.name}>
        {group.name}
      </span>
      <span className="w-24 truncate text-muted-foreground" title={group.mode}>
        {group.mode}
      </span>
      <span className="ml-auto flex items-center gap-3">
        {kea.map((s) => (
          <span key={s.id} className="flex items-center gap-1">
            <span
              className={cn(
                "inline-block h-2 w-2 rounded-full",
                haStateDotCls(s.ha_state),
              )}
              title={`${s.name}: ${s.ha_state ?? "unknown"}. ${HA_V4_ONLY_NOTE}`}
            />
            <span className="text-muted-foreground">
              {s.name}
              <span className="text-muted-foreground/60">
                {" · "}
                {s.ha_state ?? "unknown"}
              </span>
            </span>
          </span>
        ))}
      </span>
    </Link>
  );
}

// ── Platform health card ────────────────────────────────────────────────
// One row per control-plane component (api / postgres / redis / celery
// workers / celery beat). Each comes back from /health/platform with a
// green/amber/red status — we render them as a compact inline strip so
// the whole card fits in roughly the height of a single KPI row.
function platformStatusDotCls(status: PlatformHealthStatus): string {
  return status === "ok"
    ? "bg-emerald-500"
    : status === "warn"
      ? "bg-amber-500"
      : "bg-red-500";
}

function prettyComponentName(name: string): string {
  const map: Record<string, string> = {
    api: "API",
    postgres: "PostgreSQL",
    redis: "Redis",
    "celery-workers": "Workers",
    "celery-beat": "Beat",
  };
  return map[name] ?? name;
}

function PlatformHealthCard({
  health,
  footer,
}: {
  health: PlatformHealthResponse;
  footer?: React.ReactNode;
}) {
  const headlineTone = health.status === "ok" ? "bg-emerald-500" : "bg-red-500";
  return (
    <div className="rounded-lg border bg-card">
      <div className="flex items-center justify-between border-b px-4 py-2.5">
        <div className="flex items-center gap-2">
          <span className={cn("h-1.5 w-1.5 rounded-full", headlineTone)} />
          <h3 className="text-xs font-semibold uppercase tracking-wider">
            Platform Health
          </h3>
          <span className="text-[11px] text-muted-foreground">
            {health.status === "ok" ? "all good" : "degraded"}
          </span>
        </div>
      </div>
      <div className="divide-y sm:grid sm:grid-cols-2 sm:divide-y-0 sm:divide-x lg:grid-cols-5">
        {health.components.map((c) => (
          <div
            key={c.name}
            className="flex min-w-0 items-center gap-2 px-4 py-2.5"
            title={
              c.workers && c.workers.length > 0
                ? `${c.detail}\n${c.workers.join("\n")}`
                : c.detail
            }
          >
            <span
              className={cn(
                "h-1.5 w-1.5 flex-shrink-0 rounded-full",
                platformStatusDotCls(c.status),
              )}
            />
            <div className="min-w-0 flex-1">
              <div className="truncate text-xs font-medium">
                {prettyComponentName(c.name)}
              </div>
              <div className="truncate text-[10px] text-muted-foreground">
                {c.detail}
              </div>
            </div>
          </div>
        ))}
      </div>
      {footer}
    </div>
  );
}

// ── Integrations panel ─────────────────────────────────────────────────────
// One section per enabled integration — each row shows name, endpoint
// hint, sync age, mirrored counts, and a status dot that folds
// last_sync_error + staleness into a single green/amber/red signal.
function integrationDotCls(
  lastSyncedAt: string | null,
  lastSyncError: string | null,
  intervalSeconds: number,
  lastSyncWarning?: string | null,
): string {
  if (lastSyncError) return "bg-red-500";
  if (!lastSyncedAt) return "bg-muted-foreground/40";
  // #797 — a pass can be on time and error-free and still mirror nothing
  // (no DHCP backend on the firmware, credentials refused by one backend).
  // Amber rather than green, or the dashboard vouches for an integration
  // that has never produced a row.
  if (lastSyncWarning) return "bg-amber-500";
  const age = (Date.now() - new Date(lastSyncedAt).getTime()) / 1000;
  // Amber when the last sync is older than ~3 intervals — implies the
  // reconcile beat sweep is stalled or the target is unreachable.
  return age > intervalSeconds * 3 ? "bg-amber-500" : "bg-emerald-500";
}

function IntegrationsPanel({
  kubernetesEnabled,
  dockerEnabled,
  proxmoxEnabled,
  opnsenseEnabled,
  panosEnabled,
  fortinetEnabled,
  merakiEnabled,
  cloudEnabled,
  tailscaleEnabled,
  unifiEnabled,
  clusters,
  hosts,
  proxmoxNodes,
  opnsenseRouters,
  panosFirewalls,
  fortinetFirewalls,
  merakiOrgs,
  cloudEndpoints,
  tailscaleTenants,
  unifiControllers,
  netbirdEnabled,
  netbirdInstances,
  vsphereEnabled,
  vsphereTargets,
  ddiMirrorEnabled,
  ddiMirrorTargets,
  errors = {},
}: {
  kubernetesEnabled: boolean;
  dockerEnabled: boolean;
  proxmoxEnabled: boolean;
  opnsenseEnabled: boolean;
  panosEnabled: boolean;
  fortinetEnabled: boolean;
  merakiEnabled: boolean;
  cloudEnabled: boolean;
  tailscaleEnabled: boolean;
  unifiEnabled: boolean;
  clusters: KubernetesCluster[];
  hosts: DockerHost[];
  proxmoxNodes: ProxmoxNode[];
  opnsenseRouters: OPNsenseRouter[];
  panosFirewalls: PANOSFirewall[];
  fortinetFirewalls: FortinetFirewall[];
  merakiOrgs: MerakiOrg[];
  cloudEndpoints: CloudEndpoint[];
  tailscaleTenants: TailscaleTenant[];
  unifiControllers: UnifiController[];
  netbirdEnabled: boolean;
  netbirdInstances: NetbirdInstance[];
  vsphereEnabled: boolean;
  vsphereTargets: VSphereTarget[];
  ddiMirrorEnabled: boolean;
  ddiMirrorTargets: DDIMirrorTarget[];
  /** Each list read's error, by column: a refused list is not an empty one (#4855). */
  errors?: Record<string, unknown>;
}) {
  const hasK8s = kubernetesEnabled;
  const hasDocker = dockerEnabled;
  const hasProxmox = proxmoxEnabled;
  const hasOpnsense = opnsenseEnabled;
  const hasPanos = panosEnabled;
  const hasFortinet = fortinetEnabled;
  const hasMeraki = merakiEnabled;
  const hasCloud = cloudEnabled;
  const hasTailscale = tailscaleEnabled;
  const hasUnifi = unifiEnabled;
  const hasNetbird = netbirdEnabled;
  const hasVsphere = vsphereEnabled;
  const hasDdiMirror = ddiMirrorEnabled;
  const cols = [
    hasK8s,
    hasDocker,
    hasProxmox,
    hasOpnsense,
    hasPanos,
    hasFortinet,
    hasMeraki,
    hasCloud,
    hasTailscale,
    hasUnifi,
    hasNetbird,
    hasVsphere,
    hasDdiMirror,
  ].filter(Boolean).length;
  const totalTargets =
    clusters.length +
    hosts.length +
    proxmoxNodes.length +
    opnsenseRouters.length +
    panosFirewalls.length +
    fortinetFirewalls.length +
    merakiOrgs.length +
    cloudEndpoints.length +
    tailscaleTenants.length +
    unifiControllers.length +
    netbirdInstances.length +
    vsphereTargets.length +
    ddiMirrorTargets.length;
  return (
    <div className="overflow-hidden rounded-lg border bg-card">
      <div className="flex items-center justify-between border-b px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Plug className="h-3.5 w-3.5 text-muted-foreground" />
          <h3 className="text-xs font-semibold uppercase tracking-wider">
            Integrations
          </h3>
          <span className="text-[11px] text-muted-foreground">
            {Object.values(errors).some(Boolean)
              ? "some could not be read"
              : `${totalTargets} target${totalTargets === 1 ? "" : "s"}`}
          </span>
        </div>
      </div>
      <div className={integrationsGridClasses(cols)}>
        {hasK8s && (
          <div className="min-w-0">
            <Link
              to="/kubernetes"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <Boxes className="h-3 w-3" />
              Kubernetes ({errors.k8s ? "–" : clusters.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {clusters.length === 0 || errors.k8s ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.k8s} what="clusters">
                  No clusters registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {clusters.map((c) => (
                    <IntegrationRow
                      key={c.id}
                      to={`/kubernetes`}
                      name={c.name}
                      subtitle={c.api_server_url}
                      meta={
                        c.node_count != null
                          ? countNoun(c.node_count, "node")
                          : "—"
                      }
                      lastSyncedAt={c.last_synced_at}
                      lastSyncError={c.last_sync_error}
                      intervalSeconds={c.sync_interval_seconds}
                      enabled={c.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasDocker && (
          <div className="min-w-0">
            <Link
              to="/docker"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <ContainerIcon className="h-3 w-3" />
              Docker ({errors.docker ? "–" : hosts.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {hosts.length === 0 || errors.docker ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.docker} what="hosts">
                  No hosts registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {hosts.map((h) => (
                    <IntegrationRow
                      key={h.id}
                      to={`/docker`}
                      name={h.name}
                      subtitle={h.endpoint}
                      meta={
                        h.container_count != null
                          ? countNoun(h.container_count, "container")
                          : "—"
                      }
                      lastSyncedAt={h.last_synced_at}
                      lastSyncError={h.last_sync_error}
                      intervalSeconds={h.sync_interval_seconds}
                      enabled={h.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasProxmox && (
          <div className="min-w-0">
            <Link
              to="/proxmox"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <HardDrive className="h-3 w-3" />
              Proxmox ({errors.proxmox ? "–" : proxmoxNodes.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {proxmoxNodes.length === 0 || errors.proxmox ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.proxmox} what="endpoints">
                  No endpoints registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {proxmoxNodes.map((p) => (
                    <IntegrationRow
                      key={p.id}
                      to={`/proxmox`}
                      name={p.name}
                      subtitle={`${p.host}:${p.port}`}
                      meta={
                        p.cluster_name
                          ? `${p.cluster_name} (${p.node_count ?? "?"})`
                          : p.node_count != null
                            ? `${p.node_count} node${p.node_count === 1 ? "" : "s"}`
                            : "—"
                      }
                      lastSyncedAt={p.last_synced_at}
                      lastSyncError={p.last_sync_error}
                      intervalSeconds={p.sync_interval_seconds}
                      enabled={p.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasOpnsense && (
          <div className="min-w-0">
            <Link
              to="/opnsense"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <Shield className="h-3 w-3" />
              OPNsense ({errors.opnsense ? "–" : opnsenseRouters.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {opnsenseRouters.length === 0 || errors.opnsense ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.opnsense} what="firewalls">
                  No firewalls registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {opnsenseRouters.map((r) => (
                    <IntegrationRow
                      key={r.id}
                      to={`/opnsense`}
                      name={r.name}
                      subtitle={`${r.host}:${r.port}`}
                      meta={
                        r.interface_count != null
                          ? `${r.interface_count} iface${r.interface_count === 1 ? "" : "s"}` +
                            (r.lease_count != null
                              ? ` · ${r.lease_count} lease${r.lease_count === 1 ? "" : "s"}`
                              : "")
                          : "—"
                      }
                      lastSyncedAt={r.last_synced_at}
                      lastSyncError={r.last_sync_error}
                      lastSyncWarning={r.last_sync_warning}
                      intervalSeconds={r.sync_interval_seconds}
                      enabled={r.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasPanos && (
          <div className="min-w-0">
            <Link
              to="/paloalto"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <ShieldAlert className="h-3 w-3" />
              Palo Alto ({errors.panos ? "–" : panosFirewalls.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {panosFirewalls.length === 0 || errors.panos ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.panos} what="firewalls">
                  No firewalls registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {panosFirewalls.map((f) => (
                    <IntegrationRow
                      key={f.id}
                      to={`/paloalto`}
                      name={f.name}
                      subtitle={`${f.host}:${f.port}`}
                      meta={
                        f.object_count != null
                          ? `${f.object_count} obj${f.object_count === 1 ? "" : "s"}` +
                            (f.nat_rule_count != null
                              ? ` · ${f.nat_rule_count} NAT`
                              : "")
                          : f.is_panorama
                            ? "Panorama"
                            : "—"
                      }
                      lastSyncedAt={f.last_synced_at}
                      lastSyncError={f.last_sync_error}
                      intervalSeconds={f.sync_interval_seconds}
                      enabled={f.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasFortinet && (
          <div className="min-w-0">
            <Link
              to="/fortinet"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <Flame className="h-3 w-3" />
              Fortinet ({errors.fortinet ? "–" : fortinetFirewalls.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {fortinetFirewalls.length === 0 || errors.fortinet ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.fortinet} what="firewalls">
                  No firewalls registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {fortinetFirewalls.map((f) => (
                    <IntegrationRow
                      key={f.id}
                      to={`/fortinet`}
                      name={f.name}
                      subtitle={`${f.host}:${f.port}`}
                      meta={
                        f.object_count != null
                          ? `${f.object_count} obj${f.object_count === 1 ? "" : "s"}` +
                            (f.nat_rule_count != null
                              ? ` · ${f.nat_rule_count} NAT`
                              : "")
                          : "—"
                      }
                      lastSyncedAt={f.last_synced_at}
                      lastSyncError={f.last_sync_error}
                      intervalSeconds={f.sync_interval_seconds}
                      enabled={f.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasMeraki && (
          <div className="min-w-0">
            <Link
              to="/meraki"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <Network className="h-3 w-3" />
              Meraki ({errors.meraki ? "–" : merakiOrgs.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {merakiOrgs.length === 0 || errors.meraki ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.meraki} what="organizations">
                  No organizations registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {merakiOrgs.map((o) => (
                    <IntegrationRow
                      key={o.id}
                      to={`/meraki`}
                      name={o.name}
                      subtitle={`org ${o.org_id}`}
                      meta={
                        o.network_count != null
                          ? `${o.network_count} net${o.network_count === 1 ? "" : "s"}` +
                            (o.object_count != null
                              ? ` · ${o.object_count} obj`
                              : "")
                          : "—"
                      }
                      lastSyncedAt={o.last_synced_at}
                      lastSyncError={o.last_sync_error}
                      intervalSeconds={o.sync_interval_seconds}
                      enabled={o.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasCloud && (
          <div className="min-w-0">
            <Link
              to="/cloud"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <Cloud className="h-3 w-3" />
              Cloud ({errors.cloud ? "–" : cloudEndpoints.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {cloudEndpoints.length === 0 || errors.cloud ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.cloud} what="accounts">
                  No accounts registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {cloudEndpoints.map((ep) => (
                    <IntegrationRow
                      key={ep.id}
                      to={`/cloud`}
                      name={ep.name}
                      subtitle={
                        ep.provider_account_id
                          ? `${ep.provider} · ${ep.provider_account_id}`
                          : ep.provider
                      }
                      meta={
                        ep.network_count != null || ep.instance_count != null
                          ? `${ep.network_count ?? 0} net${
                              ep.network_count === 1 ? "" : "s"
                            } · ${ep.instance_count ?? 0} inst`
                          : "—"
                      }
                      lastSyncedAt={ep.last_synced_at}
                      lastSyncError={ep.last_sync_error}
                      intervalSeconds={ep.sync_interval_seconds}
                      enabled={ep.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasTailscale && (
          <div className="min-w-0">
            <Link
              to="/tailscale"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <Waypoints className="h-3 w-3" />
              Tailscale ({errors.tailscale ? "–" : tailscaleTenants.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {tailscaleTenants.length === 0 || errors.tailscale ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.tailscale} what="tenants">
                  No tenants registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {cardTargets(tailscaleTenants, tailscaleTenants.length, {
                    maxProblems: tailscaleTenants.length,
                  }).shown.map((t) => (
                    <IntegrationRow
                      key={t.id}
                      to={`/tailscale`}
                      name={t.name}
                      subtitle={t.tailnet_domain ?? `tailnet ${t.tailnet}`}
                      meta={
                        t.device_count != null
                          ? `${t.device_count} device${t.device_count === 1 ? "" : "s"}`
                          : "—"
                      }
                      lastSyncedAt={t.last_synced_at}
                      lastSyncError={t.last_sync_error}
                      intervalSeconds={t.sync_interval_seconds}
                      enabled={t.enabled}
                      badge={
                        t.enabled ? (
                          <CredentialChip
                            state={t.credential_state}
                            daysLeft={t.credential_days_left}
                            expiresAt={t.api_key_expires_at}
                          />
                        ) : null
                      }
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasUnifi && (
          <div className="min-w-0">
            <Link
              to="/unifi"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <Wifi className="h-3 w-3" />
              UniFi ({errors.unifi ? "–" : unifiControllers.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {unifiControllers.length === 0 || errors.unifi ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.unifi} what="controllers">
                  No controllers registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {unifiControllers.map((c) => (
                    <IntegrationRow
                      key={c.id}
                      to={`/unifi/${c.id}`}
                      name={c.name}
                      subtitle={
                        c.mode === "cloud"
                          ? `cloud · ${c.cloud_host_id ? c.cloud_host_id.slice(0, 8) + "…" : "?"}`
                          : `${c.host ?? "?"}:${c.port}`
                      }
                      meta={
                        c.site_count != null
                          ? `${c.site_count} site${c.site_count === 1 ? "" : "s"}` +
                            (c.network_count != null
                              ? ` · ${c.network_count} net${c.network_count === 1 ? "" : "s"}`
                              : "")
                          : "—"
                      }
                      lastSyncedAt={c.last_synced_at}
                      lastSyncError={c.last_sync_error}
                      intervalSeconds={c.sync_interval_seconds}
                      enabled={c.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasNetbird && (
          <div className="min-w-0">
            <Link
              to="/netbird"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <Bird className="h-3 w-3" />
              NetBird ({errors.netbird ? "–" : netbirdInstances.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {netbirdInstances.length === 0 || errors.netbird ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.netbird} what="instances">
                  No instances registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {netbirdInstances.map((t) => (
                    <IntegrationRow
                      key={t.id}
                      to={`/netbird`}
                      name={t.name}
                      subtitle={t.dns_domain ?? t.api_url}
                      meta={
                        t.peer_count != null
                          ? `${t.peer_count} peer${t.peer_count === 1 ? "" : "s"}`
                          : "—"
                      }
                      lastSyncedAt={t.last_synced_at}
                      lastSyncError={t.last_sync_error}
                      intervalSeconds={t.sync_interval_seconds}
                      enabled={t.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasVsphere && (
          <div className="min-w-0">
            <Link
              to="/vsphere"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <Boxes className="h-3 w-3" />
              vSphere ({errors.vsphere ? "–" : vsphereTargets.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {vsphereTargets.length === 0 || errors.vsphere ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.vsphere} what="vCenters">
                  No vCenters registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {vsphereTargets.map((t) => (
                    <IntegrationRow
                      key={t.id}
                      to={`/vsphere`}
                      name={t.name}
                      subtitle={t.host}
                      meta={
                        t.vm_count != null ? countNoun(t.vm_count, "VM") : "—"
                      }
                      lastSyncedAt={t.last_synced_at}
                      lastSyncError={t.last_sync_error}
                      intervalSeconds={t.sync_interval_seconds}
                      enabled={t.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
        {hasDdiMirror && (
          <div className="min-w-0">
            <Link
              to="/admin/ddi-mirror"
              className="flex items-center gap-1.5 bg-muted/30 px-4 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground hover:bg-muted/50"
            >
              <Database className="h-3 w-3" />
              DDI mirror ({errors.ddiMirror ? "–" : ddiMirrorTargets.length})
              <span className="ml-auto text-[10px] text-muted-foreground/70">
                view all →
              </span>
            </Link>
            {ddiMirrorTargets.length === 0 || errors.ddiMirror ? (
              <p className="px-4 py-3 text-[11px] italic text-muted-foreground">
                <ListEmpty error={errors.ddiMirror} what="mirror sources">
                  No sources registered.
                </ListEmpty>
              </p>
            ) : (
              <div className="overflow-x-auto">
                <div className="min-w-[520px] divide-y">
                  {ddiMirrorTargets.map((t) => (
                    <IntegrationRow
                      key={t.id}
                      to={`/admin/ddi-mirror`}
                      name={t.name}
                      subtitle={t.base_url}
                      meta={
                        t.object_count != null
                          ? countNoun(t.object_count, "object")
                          : "—"
                      }
                      lastSyncedAt={t.last_synced_at}
                      lastSyncError={t.last_sync_error}
                      lastSyncWarning={t.last_sync_warning}
                      intervalSeconds={t.sync_interval_seconds}
                      enabled={t.enabled}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function IntegrationRow({
  to,
  name,
  subtitle,
  meta,
  lastSyncedAt,
  lastSyncError,
  lastSyncWarning,
  intervalSeconds,
  enabled,
  badge,
}: {
  to: string;
  name: string;
  subtitle: string;
  meta: string;
  // #2138 — e.g. a credential-expiry chip; rendered after the name.
  badge?: React.ReactNode;
  lastSyncedAt: string | null;
  lastSyncError: string | null;
  // Optional — only integrations that compute non-fatal findings pass it.
  lastSyncWarning?: string | null;
  intervalSeconds: number;
  enabled: boolean;
}) {
  const dotCls = !enabled
    ? "bg-muted-foreground/40"
    : integrationDotCls(
        lastSyncedAt,
        lastSyncError,
        intervalSeconds,
        lastSyncWarning,
      );
  return (
    <Link
      to={to}
      className="flex items-center gap-3 px-4 py-2 text-[11px] hover:bg-muted/30"
      title={lastSyncError ?? lastSyncWarning ?? undefined}
    >
      <span className={cn("h-1.5 w-1.5 flex-shrink-0 rounded-full", dotCls)} />
      <span className="w-28 truncate font-semibold" title={name}>
        {name}
      </span>
      {badge}
      <span
        className="w-48 truncate font-mono text-muted-foreground"
        title={subtitle}
      >
        {subtitle}
      </span>
      <span className="w-28 truncate text-muted-foreground" title={meta}>
        {meta}
      </span>
      <span className="ml-auto w-20 flex-shrink-0 text-right text-muted-foreground">
        {!enabled
          ? "disabled"
          : lastSyncedAt
            ? humanTime(lastSyncedAt)
            : "never"}
      </span>
    </Link>
  );
}

// ── Compliance dashboard tab (issue #105 + classification roll-up) ──
//
// Static + reactive view of compliance state:
//
//   - Three KPI cards for the classification flag counts (PCI / HIPAA /
//     internet-facing), click-through to the filtered IPAM list.
//   - Compliance-change rule status — the three seed rules + their
//     enabled / disabled state. Click-through to /admin/alerts.
//   - Recent compliance-change events table — last 20 firings keyed
//     off the ``audit:`` subject_type prefix the evaluator emits.
//
// Conformity (proactive policy evaluation) gets its own tab next to
// this one — different audience question. This tab answers "is
// anything *changing* in scope?", the conformity tab answers "is
// scope still in policy *right now*?".
function CompliancePanel({
  subnets,
  subnetsError,
}: {
  subnets: Subnet[];
  subnetsError?: unknown;
}) {
  const pciCount = subnets.filter((s) => s.pci_scope).length;
  const hipaaCount = subnets.filter((s) => s.hipaa_scope).length;
  const internetCount = subnets.filter((s) => s.internet_facing).length;

  // Both reads need `read alert`, which the IPAM / DNS / DHCP Editor roles
  // lack: a refusal is shown as one, not as an empty list, and is asked once
  // (#3456).
  const gate = useReadGate().read("alert");
  const { data: rules = [], error: rulesFailure } = useQuery<AlertRule[]>({
    queryKey: ["alert-rules"],
    queryFn: () => alertsApi.listRules(),
    staleTime: 30_000,
    enabled: gate.may,
  });
  const rulesError = rulesFailure ?? gate.error;
  const complianceRules = rules.filter(
    (r) => r.rule_type === "compliance_change",
  );

  // Open + recently-resolved compliance-change events. ``subject_type``
  // for these is ``audit:<resource_type>`` (see services/alerts.py).
  // Asked for by rule: the newest alerts of every kind would leave these out
  // once enough newer ones exist (#6811).
  const ruleIds = complianceRules.map((r) => r.id);
  const { data: events = [], error: eventsFailure } = useQuery<AlertEvent[]>({
    queryKey: ["alert-events", { compliance: ruleIds }],
    queryFn: async () =>
      (
        await Promise.all(
          ruleIds.map((id) => alertsApi.listEvents({ rule_id: id, limit: 20 })),
        )
      ).flat(),
    refetchInterval: pollUnlessRefused(30_000),
    enabled: gate.may && ruleIds.length > 0,
  });
  const eventsError = eventsFailure ?? rulesError;
  const complianceEvents = [...events]
    .sort((a, b) => Date.parse(b.fired_at) - Date.parse(a.fired_at))
    .slice(0, 20);

  return (
    <div className="space-y-5">
      {/* Headline KPIs */}
      <div className="grid gap-3 grid-cols-1 md:grid-cols-2 xl:grid-cols-4">
        <ComplianceKpi
          label="PCI scope"
          count={pciCount}
          total={subnets.length}
          error={subnetsError}
          to="/admin/compliance"
          tone="bad"
        />
        <ComplianceKpi
          label="HIPAA scope"
          count={hipaaCount}
          total={subnets.length}
          error={subnetsError}
          to="/admin/compliance"
          tone="warn"
        />
        <ComplianceKpi
          label="Internet-facing"
          count={internetCount}
          total={subnets.length}
          error={subnetsError}
          to="/admin/compliance"
          tone="warn"
        />
        <CertsExpiringKpi />
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Rule coverage card */}
        <div className="rounded-lg border bg-card">
          <div className="flex items-center justify-between border-b px-4 py-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider">
              Compliance-change rule coverage
            </h3>
            <Link
              to="/admin/alerts"
              className="text-[11px] text-primary hover:underline"
            >
              Manage rules →
            </Link>
          </div>
          {rulesError ? (
            <div className="px-4 py-6 text-center text-xs">
              <ListReadError error={rulesError} what="alert rules" />
            </div>
          ) : complianceRules.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs text-muted-foreground">
              No <code>compliance_change</code> rules yet. Three disabled seed
              rules ship at first boot — toggle one on in{" "}
              <Link to="/admin/alerts" className="text-primary hover:underline">
                /admin/alerts
              </Link>
              .
            </div>
          ) : (
            <ul className="divide-y">
              {complianceRules.map((r) => (
                <li
                  key={r.id}
                  className="flex items-center gap-3 px-4 py-2.5 text-xs"
                >
                  <span
                    className={cn(
                      "inline-block h-1.5 w-1.5 rounded-full",
                      r.enabled ? "bg-emerald-500" : "bg-muted-foreground/40",
                    )}
                  />
                  <span className="flex-1 truncate font-medium">{r.name}</span>
                  <span className="font-mono text-[10px] text-muted-foreground">
                    {r.classification ?? "—"}
                  </span>
                  <span className="font-mono text-[10px] text-muted-foreground">
                    {r.change_scope ?? "—"}
                  </span>
                  <span
                    className={cn(
                      "rounded px-1.5 py-0.5 text-[10px] uppercase tracking-wider",
                      r.enabled
                        ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/30 dark:text-emerald-300"
                        : "bg-muted text-muted-foreground",
                    )}
                  >
                    {r.enabled ? "active" : "off"}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Recent events card */}
        <div className="rounded-lg border bg-card">
          <div className="flex items-center justify-between border-b px-4 py-2.5">
            <div className="flex items-center gap-2">
              <span className="relative inline-flex h-1.5 w-1.5">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-amber-400 opacity-50" />
                <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-amber-500" />
              </span>
              <h3 className="text-xs font-semibold uppercase tracking-wider">
                Recent compliance changes
              </h3>
            </div>
            <Link
              to="/admin/alerts"
              className="text-[11px] text-primary hover:underline"
            >
              View all →
            </Link>
          </div>
          {eventsError ? (
            <div className="px-4 py-6 text-center text-xs">
              <ListReadError error={eventsError} what="alert events" />
            </div>
          ) : complianceEvents.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs text-muted-foreground">
              No compliance-change events. Either no rules are enabled or
              nothing scoped has been mutated yet.
            </div>
          ) : (
            <ul className="divide-y max-h-96 overflow-auto">
              {complianceEvents.map((e) => (
                <li key={e.id} className="px-4 py-2 text-xs">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="truncate font-medium">
                      {e.subject_display}
                    </span>
                    <span className="shrink-0 text-[10px] tabular-nums text-muted-foreground">
                      {humanTime(e.fired_at)}
                    </span>
                  </div>
                  <p
                    className="mt-0.5 truncate text-[11px] text-muted-foreground"
                    title={e.message}
                  >
                    {e.message}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      <p className="text-[11px] text-muted-foreground">
        Static classification + reactive change view. The companion{" "}
        <span className="font-medium">Conformity</span> tab (next to this one)
        covers proactive evaluation against PCI / HIPAA / SOC2 policies +
        auditor-facing PDF export.
      </p>
    </div>
  );
}

// TLS certs expiring within 30 days (#118). Self-contained + gated on
// the ``security.tls_certs`` feature module so it renders nothing when
// the operator has the module turned off.
function CertsExpiringKpi() {
  const { enabled, ready } = useFeatureModules();
  const moduleOn = enabled("security.tls_certs");

  // The route takes read on `tls_cert`; a user without it is not asked, and
  // the card says it is withheld rather than "0 of 0 monitored" (#2702).
  const {
    can,
    isLoading: permsLoading,
    isError: permsFailed,
  } = usePermissions();
  const canReadCerts = can("read", "tls_cert");
  const { data, error } = useQuery({
    queryKey: ["tls-certs", "kpi"],
    queryFn: () => tlsCertsApi.list({ limit: 500 }),
    enabled: ready && moduleOn && canReadCerts,
    staleTime: 60_000,
  });

  if (ready && !moduleOn) return null;
  const withheld = (!canReadCerts && !permsLoading) || !!error;

  const items = data?.items ?? [];
  const expiring = items.filter(
    (t) => t.days_remaining !== null && t.days_remaining <= 30,
  ).length;
  const cls = TONE_CLASS[expiring > 0 ? "bad" : "good"];

  return (
    <Link
      to="/network/certificates"
      className="rounded-lg border bg-card p-4 transition-colors hover:bg-accent/40"
    >
      <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
        Certs expiring ≤30d
      </p>
      <p
        className={cn(
          "mt-2 text-3xl font-bold tabular-nums",
          withheld ? "text-muted-foreground" : cls.value,
        )}
      >
        {withheld ? "—" : expiring}
      </p>
      <p className="text-[11px] text-muted-foreground">
        {withheld
          ? error && !isRefused(error)
            ? "couldn't load certificates"
            : !error && permsFailed
              ? "couldn't read your permissions"
              : "you may not read certificates"
          : `of ${items.length} monitored · click to review`}
      </p>
    </Link>
  );
}

// New devices seen in the last 24h (#459). Self-contained + gated on the
// (default-off) ``security.new_device_watch`` feature module so it renders
// nothing — and fires no query — when the module is turned off.
function NewDevicesKpi() {
  const { enabled, ready } = useFeatureModules();
  const moduleOn = enabled("security.new_device_watch");

  const gate = useReadGate().read("ip_address");
  const query = useQuery({
    queryKey: ["new-devices", "summary", "kpi"],
    queryFn: () => newDeviceApi.summary(),
    enabled: ready && moduleOn && gate.may,
    staleTime: 30_000,
  });
  const { data } = query;
  const error = query.error ?? gate.error;

  if (ready && !moduleOn) return null;

  const last24h = data?.new_last_24h ?? 0;
  const cls = TONE_CLASS[last24h > 0 ? "bad" : "good"];

  return (
    <Link
      to="/security/new-devices"
      className="rounded-lg border bg-card p-4 transition-colors hover:bg-accent/40"
    >
      <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
        New devices (24h)
      </p>
      {error && !data ? (
        <p className="mt-2 text-[11px]">
          <ListReadError error={error} what="new devices" />
        </p>
      ) : (
        <>
          <p className={cn("mt-2 text-3xl font-bold tabular-nums", cls.value)}>
            {last24h}
          </p>
          <p className="text-[11px] text-muted-foreground">
            {data?.new_count ?? 0} awaiting review · click to triage
          </p>
        </>
      )}
    </Link>
  );
}

function ComplianceKpi({
  label,
  count,
  total,
  to,
  tone,
  error,
}: {
  label: string;
  count: number;
  total: number;
  to: string;
  tone: Tone;
  /** The subnets read's error: the counts are of a list never read (#3234). */
  error?: unknown;
}) {
  const cls = TONE_CLASS[tone];
  const pct = total > 0 ? Math.round((count / total) * 100) : 0;
  return (
    <Link
      to={to}
      className="rounded-lg border bg-card p-4 transition-colors hover:bg-accent/40"
    >
      <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
        {label}
      </p>
      <p
        className={cn(
          "mt-2 text-3xl font-bold tabular-nums",
          error ? "text-muted-foreground" : cls.value,
        )}
      >
        {error ? "—" : count}
      </p>
      <p className="text-[11px] text-muted-foreground">
        {error
          ? isRefused(error)
            ? "you may not read subnets"
            : "couldn't load subnets"
          : `${pct}% of ${countNoun(total, "subnet")} · click to filter`}
      </p>
    </Link>
  );
}

// ── Conformity dashboard tab (issue #106) ───────────────────────────
//
// Proactive evaluation view:
//
//   - Per-framework summary cards (pulls /conformity/summary).
//   - "Generate audit PDF" button (uses the authenticated blob fetch).
//   - Currently failing: what the Failing card counts, the first 20.
//   - Quick link to /admin/conformity for full management.
//
// The companion Compliance tab covers the static + reactive picture
// (classification roll-up + audit-log change events).
export function ConformityPanel() {
  const { enabled, ready } = useFeatureModules();
  const moduleEnabled = enabled("compliance.conformity");
  // Gate queries on ``ready`` so they wait for the real module state; show the
  // "disabled" empty state only once we KNOW it's off (not while still loading).
  const moduleOn = ready && moduleEnabled;
  const [pdfError, setPdfError] = useState<string | null>(null);
  const [pdfBusy, setPdfBusy] = useState(false);
  const gate = useReadGate().read("conformity");
  const summaryQ = useQuery<ConformitySummary>({
    queryKey: ["conformity-summary"],
    queryFn: () => conformityApi.summary(),
    refetchInterval: pollUnlessRefused(60_000),
    enabled: moduleOn && gate.may,
  });
  // What fails now, not the newest failures ever recorded (#6794).
  const failingQ = useQuery<ConformityResultPage>({
    queryKey: ["conformity-results", "failing-now"],
    queryFn: () =>
      conformityApi.listResults({ status: "fail", current: true, limit: 20 }),
    refetchInterval: pollUnlessRefused(60_000),
    enabled: moduleOn && gate.may,
  });

  async function handleExportPdf() {
    setPdfError(null);
    setPdfBusy(true);
    try {
      await conformityApi.exportPdf();
    } catch (err) {
      setPdfError(
        err instanceof Error ? err.message : "Failed to generate audit PDF.",
      );
    } finally {
      setPdfBusy(false);
    }
  }

  // When the Conformity module is off the /conformity/* endpoints 404 —
  // show a muted empty state instead of a wall of red error cards. Only once
  // ready (known-off), so we don't flash this during the module-load window.
  if (ready && !moduleEnabled) {
    return (
      <div className="rounded-lg border bg-card p-8 text-center text-sm text-muted-foreground">
        Conformity module is disabled — enable it under Features & Integrations.
      </div>
    );
  }

  // A refused or failed conformity read is not "0 frameworks, nothing
  // failing" (#3148): say so instead of drawing zeros over it.
  const summaryError = summaryQ.error ?? gate.error;
  if (summaryError && !summaryQ.data) {
    return (
      <div
        role="alert"
        className="rounded-lg border bg-card p-8 text-center text-sm text-muted-foreground"
      >
        <ListReadError error={summaryError} what="conformity results" />
      </div>
    );
  }

  const failing = failingQ.data?.items ?? [];
  const failingTotal = failingQ.data?.total ?? 0;
  const summary = summaryQ.data;
  const overallRate = passRate({
    pass_count: summary?.overall_pass ?? 0,
    warn_count: summary?.overall_warn ?? 0,
    fail_count: summary?.overall_fail ?? 0,
  });

  return (
    <div className="space-y-5">
      {/* Headline */}
      <div className="grid gap-3 grid-cols-2 md:grid-cols-4">
        <div className="rounded-lg border bg-card p-4">
          <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
            Overall pass rate
          </p>
          <p className="mt-2 text-3xl font-bold tabular-nums">
            {passRateText(overallRate)}
          </p>
          <p className="text-[11px] text-muted-foreground">
            {summary?.overall_pass ?? 0} pass · {summary?.overall_fail ?? 0}{" "}
            fail · {summary?.overall_warn ?? 0} warn ·{" "}
            {summary?.overall_not_applicable ?? 0} not applicable
          </p>
        </div>
        <div className="rounded-lg border bg-card p-4">
          <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
            Failing
          </p>
          <p
            className={cn(
              "mt-2 text-3xl font-bold tabular-nums",
              (summary?.overall_fail ?? 0) > 0
                ? TONE_CLASS.bad.value
                : TONE_CLASS.good.value,
            )}
          >
            {summary?.overall_fail ?? 0}
          </p>
          <p className="text-[11px] text-muted-foreground">
            policy / resource pairs currently failing
          </p>
        </div>
        <div className="rounded-lg border bg-card p-4">
          <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
            Frameworks
          </p>
          <p className="mt-2 text-3xl font-bold tabular-nums">
            {summary?.frameworks.length ?? 0}
          </p>
          <p className="text-[11px] text-muted-foreground">
            {countNoun(
              summary?.frameworks.reduce((s, f) => s + f.policies_enabled, 0) ??
                0,
              "policy",
              "policies",
            )}{" "}
            enabled
          </p>
        </div>
        <div className="rounded-lg border bg-card p-4">
          <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
            Last evaluated
          </p>
          <p className="mt-2 text-sm font-medium">
            {summary?.last_evaluated_at
              ? humanTime(summary.last_evaluated_at)
              : "never"}
          </p>
          <p className="text-[11px] text-muted-foreground">
            beat ticks every 60 s; per-policy interval gate
          </p>
        </div>
      </div>

      {/* Action bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-card px-4 py-2.5">
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <ClipboardCheck className="h-4 w-4" />
          Auditor PDF export covers every framework + policy + resource with the
          latest result, plus a SHA-256 integrity hash.
        </div>
        <div className="flex flex-col items-end gap-1">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleExportPdf}
              disabled={pdfBusy}
              className="inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium hover:bg-accent disabled:cursor-not-allowed disabled:opacity-60"
            >
              <FileDown className="h-3.5 w-3.5" />
              {pdfBusy ? "Generating…" : "Generate audit PDF"}
            </button>
            <Link
              to="/admin/conformity"
              className="inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium hover:bg-accent"
            >
              Manage policies →
            </Link>
          </div>
          {pdfError && (
            <p
              role="alert"
              className="text-[11px] text-red-600 dark:text-red-400"
            >
              {pdfError}
            </p>
          )}
        </div>
      </div>

      {/* Per-framework cards */}
      {summary && summary.frameworks.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {summary.frameworks.map((fw) => {
            const rate = passRate(fw);
            return (
              <Link
                key={fw.framework}
                to="/admin/conformity"
                className="rounded-lg border bg-card p-3 transition-colors hover:bg-accent/40"
              >
                <p className="text-xs font-semibold">{fw.framework}</p>
                <p className="text-[11px] text-muted-foreground">
                  {fw.policies_enabled}/
                  {countNoun(fw.policies_total, "policy", "policies")} enabled
                </p>
                <p
                  className={cn(
                    "mt-2 text-xl font-bold tabular-nums",
                    rate === null
                      ? "text-muted-foreground"
                      : fw.fail_count > 0
                        ? TONE_CLASS.bad.value
                        : rate >= 95
                          ? TONE_CLASS.good.value
                          : TONE_CLASS.warn.value,
                  )}
                >
                  {passRateText(rate)}
                </p>
                <p className="text-[11px] text-muted-foreground">
                  <span className="text-emerald-600 dark:text-emerald-400">
                    {fw.pass_count}p
                  </span>{" "}
                  ·{" "}
                  <span className="text-amber-600 dark:text-amber-400">
                    {fw.warn_count}w
                  </span>{" "}
                  ·{" "}
                  <span className="text-red-600 dark:text-red-400">
                    {fw.fail_count}f
                  </span>{" "}
                  · <span>{fw.not_applicable_count}n/a</span>
                </p>
              </Link>
            );
          })}
        </div>
      )}

      {/* Failing results */}
      <div className="rounded-lg border bg-card">
        <div className="flex items-center justify-between border-b px-4 py-2.5">
          <h3 className="text-xs font-semibold uppercase tracking-wider">
            Currently failing
          </h3>
          <Link
            to="/admin/conformity"
            className="text-[11px] text-primary hover:underline"
          >
            View all →
          </Link>
        </div>
        {failingQ.isLoading ? (
          <div className="px-4 py-6 text-center text-xs text-muted-foreground">
            Loading…
          </div>
        ) : failingQ.isError ? (
          <div className="px-4 py-6 text-center text-xs">
            <ListReadError error={failingQ.error} what="failing results" />
          </div>
        ) : failing.length === 0 ? (
          <div className="px-4 py-6 text-center text-xs text-muted-foreground">
            <Check className="mx-auto mb-2 h-4 w-4 text-emerald-500" />
            Nothing currently failing. Either no policies are enabled, or
            nothing that was judged failed.
          </div>
        ) : (
          <ul className="divide-y max-h-96 overflow-auto">
            {failing.map((r) => (
              <li key={r.id} className="px-4 py-2 text-xs">
                <div className="flex items-baseline justify-between gap-2">
                  <span className="truncate font-medium">
                    {r.resource_kind} {r.resource_display}
                  </span>
                  <span className="shrink-0 text-[10px] tabular-nums text-muted-foreground">
                    {humanTime(r.evaluated_at)}
                  </span>
                </div>
                <p className="mt-0.5 truncate text-[11px] text-muted-foreground">
                  {r.detail || "(no detail)"}
                </p>
              </li>
            ))}
          </ul>
        )}
        {failingTotal > failing.length && (
          <p className="border-t px-4 py-2 text-[11px] text-muted-foreground">
            Showing {failing.length} of {failingTotal.toLocaleString()} failing
            results.
          </p>
        )}
      </div>
    </div>
  );
}

// ── Network dashboard tab (issue #107) ──────────────────────────────
//
// Single rollup endpoint at /dashboards/network/summary aggregates
// the cross-entity network signals (ASN drift / RPKI ROA expiry /
// circuit term + status / service orphans / overlay impact) into one
// payload, so the front end does one query per tab visit.
//
// Layout:
//
//   - Six KPI cards (drift / ROA expiring / ROA expired / circuits /
//     orphan services / overlay impact) — click-through to the
//     canonical admin pages.
//   - Two-column detail grid: ASN drift list + RPKI ROAs expiring
//     soon (left), circuit alerts + orphan services + overlay
//     impact (right).
function NetworkPanel() {
  const canAddAsn = usePermissions().can("write", "manage_asns");
  // The rollup takes read on any one of these (dashboards/network.py).
  const gate = useReadGate().read(
    "manage_asns",
    "circuit",
    "network_service",
    "overlay_network",
  );
  const query = useQuery<NetworkDashboardSummary>({
    queryKey: ["dashboards", "network"],
    queryFn: () => dashboardsApi.networkSummary(),
    // A refusal ends the poll (#3149).
    refetchInterval: pollUnlessRefused(60_000),
    enabled: gate.may,
  });
  const { data } = query;
  const error = query.error ?? gate.error;
  const isError = !!error;
  const isLoading = query.isLoading;

  // A refusal says so; any other failure says the read failed, never that
  // the role may lack access (#3149).
  if (isError) {
    return (
      <div className="rounded-lg border bg-card p-8 text-center text-xs text-muted-foreground">
        <ListReadError error={error} what="network signals" />
      </div>
    );
  }

  if (isLoading || !data) {
    return (
      <div className="rounded-lg border bg-card p-8 text-center text-xs text-muted-foreground">
        Loading network signals…
      </div>
    );
  }

  const w = data.withheld ?? {};
  const NV = "not visible to your role";

  // Nothing pulled: a zero here is not an all-clear (#3540). A withheld
  // grant zeroes the total too, so it is excluded: that tile says "not
  // visible to your role", never "nothing pulled". A missing total (an
  // older API) is unknown, not zero, and keeps the plain count.
  const rpkiUntracked = !w.asn && data.rpki_total_count === 0;
  return (
    <div className="space-y-5">
      {/* KPI ribbon */}
      <div className="grid gap-3 grid-cols-2 md:grid-cols-3 xl:grid-cols-6">
        <NetworkKpi
          label="ASN drift"
          value={w.asn ? "—" : data.asn_drift_count}
          tone={w.asn ? "default" : data.asn_drift_count > 0 ? "warn" : "good"}
          hint={w.asn ? NV : undefined}
          to="/network/asns"
        />
        {w.asn ? (
          <NetworkKpi
            label="RPKI expiring"
            value="—"
            tone="default"
            to="/network/asns"
            hint={NV}
          />
        ) : (
          <RpkiExpiringKpi data={data} canAddAsn={canAddAsn} />
        )}
        {!w.asn && !rpkiUntracked && rpkiExpiryUnmeasured(data) ? (
          <NetworkKpi
            label="RPKI expired"
            value="n/a"
            tone="default"
            to="/network/asns"
            hint={RPKI_NO_LIFETIME_HINT}
            title={RPKI_NO_LIFETIME_TITLE}
          />
        ) : (
          <NetworkKpi
            label="RPKI expired"
            value={w.asn || rpkiUntracked ? "—" : data.rpki_expired_count}
            tone={
              w.asn || rpkiUntracked
                ? "default"
                : data.rpki_expired_count > 0
                  ? "bad"
                  : "good"
            }
            hint={w.asn ? NV : rpkiUntracked ? "no ROAs tracked" : undefined}
            title={rpkiUntracked ? rpkiUntrackedTitle(canAddAsn) : undefined}
            to="/network/asns"
          />
        )}
        <NetworkKpi
          label="Circuit alerts"
          // Two counts, never their sum: a suspended circuit that is past its
          // term is in both (#6847).
          value={
            w.circuit
              ? "—"
              : `${data.circuit_term_expiring_count} · ${data.circuit_status_changed_count}`
          }
          tone={
            w.circuit
              ? "default"
              : data.circuit_term_expiring_count > 0 ||
                  data.circuit_status_changed_count > 0
                ? "warn"
                : "good"
          }
          to="/network/circuits"
          hint={w.circuit ? NV : "past term · suspended or decom"}
        />
        <NetworkKpi
          label="Orphan services"
          value={w.service ? "—" : data.service_orphan_count}
          tone={
            w.service
              ? "default"
              : data.service_orphan_count > 0
                ? "bad"
                : "good"
          }
          hint={w.service ? NV : undefined}
          to="/network/services"
        />
        <NetworkKpi
          label="Overlays impacted"
          value={w.overlay ? "—" : data.overlay_impacted_count}
          tone={
            w.overlay
              ? "default"
              : data.overlay_impacted_count > 0
                ? "warn"
                : "good"
          }
          hint={w.overlay ? NV : undefined}
          to="/network/overlays"
        />
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <DashboardListCard
          title="ASN holder drift"
          withheld={w.asn}
          withheldHint="Not visible to your role."
          emptyHint="No ASNs in drift state right now."
        >
          {data.asn_drift.map((row) => (
            <Link
              key={row.id}
              to={`/network/asns/${row.id}`}
              className="block px-4 py-2 transition-colors hover:bg-accent/40"
            >
              <div className="flex items-baseline justify-between gap-2 text-xs">
                <span className="font-medium">
                  AS{row.number}
                  {row.name ? ` · ${row.name}` : ""}
                </span>
                <span className="text-[10px] text-muted-foreground">drift</span>
              </div>
              <p className="mt-0.5 truncate text-[11px] text-muted-foreground">
                {row.previous_holder ? `${row.previous_holder} → ` : ""}
                {row.holder_org ?? "(unknown)"}
              </p>
            </Link>
          ))}
        </DashboardListCard>
        <DashboardListCard
          title="RPKI ROAs expiring soon"
          withheld={w.asn}
          withheldHint="Not visible to your role."
          emptyHint={
            rpkiUntracked
              ? "No RPKI ROAs are tracked yet."
              : rpkiExpiryUnmeasured(data)
                ? "Not measured: the ROA source ships no per-ROA lifetime."
                : "No ROAs are expiring in the next 30 days."
          }
        >
          {data.rpki_expiring.map((row) => (
            <Link
              key={row.id}
              to={row.asn_id ? `/network/asns/${row.asn_id}` : "/network/asns"}
              className="block px-4 py-2 transition-colors hover:bg-accent/40"
            >
              <div className="flex items-baseline justify-between gap-2 text-xs">
                <span className="font-mono">
                  AS{row.asn_number ?? "?"} {row.prefix}
                  {row.max_length != null ? `-${row.max_length}` : ""}
                </span>
                <span
                  className="text-[10px] text-muted-foreground tabular-nums"
                  title={row.valid_to ?? undefined}
                >
                  {row.valid_to ? futureTime(row.valid_to) : "—"}
                </span>
              </div>
            </Link>
          ))}
        </DashboardListCard>
        <DashboardListCard
          title="Circuit alerts"
          withheld={w.circuit}
          withheldHint="Not visible to your role."
          emptyHint="No circuits past term or in suspended/decom status."
        >
          {data.circuit_alerts.map((row) => (
            <Link
              key={row.id}
              to="/network/circuits"
              className="block px-4 py-2 transition-colors hover:bg-accent/40"
            >
              <div className="flex items-baseline justify-between gap-2 text-xs">
                <span className="font-medium">{row.name}</span>
                <span
                  className={cn(
                    "rounded px-1.5 py-0.5 text-[10px] uppercase tracking-wider",
                    row.status === "decom"
                      ? "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300"
                      : row.status === "suspended"
                        ? "bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-300"
                        : "bg-muted text-muted-foreground",
                  )}
                >
                  {row.status}
                </span>
              </div>
              <p className="mt-0.5 truncate text-[11px] text-muted-foreground">
                {row.transport ?? "—"}
                {row.term_end_date ? ` · term ${row.term_end_date}` : ""}
              </p>
            </Link>
          ))}
        </DashboardListCard>
        <DashboardListCard
          title="Orphan services + overlay impact"
          withheld={w.service && w.overlay}
          withheldHint="Not visible to your role."
          // With one half withheld, the card names that half whether or not
          // the other half has rows: a list of orphan services alone must not
          // read as "and no overlay impact" (#3449).
          emptyHint={
            w.service
              ? "No overlays touching down circuits."
              : w.overlay
                ? "Service catalog clean."
                : "Service catalog clean and no overlays touching down circuits."
          }
          note={
            w.service && !w.overlay
              ? "Orphan services are not visible to your role."
              : w.overlay && !w.service
                ? "Overlay impact is not visible to your role."
                : undefined
          }
        >
          {data.orphan_services.map((row) => (
            <Link
              key={row.service_id + row.resource_id}
              to="/network/services"
              className="block px-4 py-2 transition-colors hover:bg-accent/40"
            >
              <div className="flex items-baseline justify-between gap-2 text-xs">
                <span className="font-medium">{row.service_name}</span>
                <span className="text-[10px] text-red-600 dark:text-red-400">
                  orphan {row.resource_kind}
                </span>
              </div>
              <p className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground">
                {row.resource_id}
              </p>
            </Link>
          ))}
          {data.overlay_impact.map((row) => (
            <Link
              key={row.id}
              to={`/network/overlays/${row.id}`}
              className="block px-4 py-2 transition-colors hover:bg-accent/40"
            >
              <div className="flex items-baseline justify-between gap-2 text-xs">
                <span className="font-medium">{row.name}</span>
                <span className="text-[10px] text-amber-700 dark:text-amber-400">
                  impacted
                </span>
              </div>
              <p className="mt-0.5 truncate text-[11px] text-muted-foreground">
                {row.note}
              </p>
            </Link>
          ))}
        </DashboardListCard>
      </div>

      <p className="text-[11px] text-muted-foreground">
        Refreshes every 60 s. Click any row to deep-link into the canonical
        admin page for triage.
      </p>
    </div>
  );
}

/**
 * RPKI "expiring soon" KPI (#942).
 *
 * Three states, because a bare count answered the wrong question. An
 * empty ROA table and a healthy one both rendered a green 0, and a pull
 * that stopped days ago rendered whatever it last wrote as though it
 * were current. The count is only meaningful if the data behind it is
 * fresh, so freshness is checked first and reported instead of the
 * count when it fails.
 *
 * The threshold is 24 h against a default refresh interval of 4 h (beat
 * ticks hourly) — six missed cycles, generous enough not to flap on a
 * slow sweep and short enough to notice a dead task the same day.
 */
/**
 * True when ROAs are tracked but none carries a known certificate lifetime
 * (#3557). Neither Cloudflare's dump nor RIPE's export ships one, so the
 * expiring / expired counts are then always 0 by construction, and a green
 * 0 would read as an all-clear that nothing measured.
 */
function rpkiExpiryUnmeasured(data: NetworkDashboardSummary): boolean {
  return data.rpki_total_count > 0 && data.rpki_expiry_known_count === 0;
}

const RPKI_NO_LIFETIME_HINT = "source has no ROA lifetimes";
const RPKI_NO_LIFETIME_TITLE =
  "The configured ROA source does not publish each ROA's certificate lifetime, so expiry is not measured. This is not an all-clear.";

// The "add a public ASN" half is drawn only for a user New ASN is offered to
// (#4588).
function rpkiUntrackedTitle(canAddAsn: boolean): string {
  return (
    "No RPKI ROAs have been pulled yet." +
    (canAddAsn
      ? " Add a public ASN and the hourly refresh will populate them."
      : "")
  );
}

function RpkiExpiringKpi({
  data,
  canAddAsn,
}: {
  data: NetworkDashboardSummary;
  canAddAsn: boolean;
}) {
  const STALE_AFTER_MS = 24 * 60 * 60 * 1000;
  const checkedAt = data.rpki_last_checked_at;
  const ageMs = checkedAt ? Date.now() - new Date(checkedAt).getTime() : null;
  const stale = ageMs != null && ageMs > STALE_AFTER_MS;

  if (data.rpki_total_count === 0) {
    return (
      <NetworkKpi
        label="RPKI expiring"
        value="—"
        tone="default"
        to="/network/asns"
        hint="no ROAs tracked"
        title={rpkiUntrackedTitle(canAddAsn)}
      />
    );
  }
  if (stale || checkedAt === null) {
    return (
      <NetworkKpi
        label="RPKI expiring"
        value="stale"
        tone="warn"
        to="/network/asns"
        hint={checkedAt ? `checked ${humanTime(checkedAt)}` : "never checked"}
        title={`The ROA refresh has not run recently, so any count here would be fiction. ${data.rpki_total_count} ROAs tracked.`}
      />
    );
  }
  if (rpkiExpiryUnmeasured(data)) {
    return (
      <NetworkKpi
        label="RPKI expiring"
        value="n/a"
        tone="default"
        to="/network/asns"
        hint={`${RPKI_NO_LIFETIME_HINT} · ${data.rpki_total_count.toLocaleString()} tracked`}
        title={RPKI_NO_LIFETIME_TITLE}
      />
    );
  }
  return (
    <NetworkKpi
      label="RPKI expiring"
      value={data.rpki_expiring_count}
      tone={data.rpki_expiring_count > 0 ? "warn" : "good"}
      to="/network/asns"
      hint={`< 30 d · of ${data.rpki_total_count.toLocaleString()} · checked ${humanTime(checkedAt)}`}
      title="ROAs inside 30 days of their certificate expiry. Only sources whose validity field is a per-ROA lifetime contribute — Cloudflare's rpki.json ships a short-cycle cache expiry that every ROA carries, so it is deliberately not counted here."
    />
  );
}

function NetworkKpi({
  label,
  value,
  tone,
  to,
  hint,
  title,
}: {
  label: string;
  value: number | string;
  tone: Tone;
  to: string;
  hint?: string;
  title?: string;
}) {
  const cls = TONE_CLASS[tone];
  return (
    <Link
      to={to}
      title={title}
      className="rounded-lg border bg-card p-3 transition-colors hover:bg-accent/40"
    >
      <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
        {label}
      </p>
      <p className={cn("mt-1 text-2xl font-bold tabular-nums", cls.value)}>
        {value}
      </p>
      {hint && <p className="text-[11px] text-muted-foreground">{hint}</p>}
    </Link>
  );
}

// ── Integrations dashboard tab (issue #108) ─────────────────────────
//
// Per-integration health rollup. Renders one card per *enabled*
// integration; disabled ones get a one-line placeholder pointing to
// /settings → integrations. Recent reconciler errors at the bottom
// pull from the audit log via the same rollup endpoint.
//
// Named with the ``DashboardTab`` suffix so it doesn't collide with
// the existing ``IntegrationsPanel`` component used inside the
// Overview tab (the legacy one is per-target chips, this one is the
// rollup-driven tab body).
function IntegrationsDashboardTabPanel() {
  const gate = useReadGate().read(...INTEGRATION_RESOURCE_TYPES);
  const query = useQuery<IntegrationsDashboardSummary>({
    queryKey: ["dashboards", "integrations"],
    queryFn: () => dashboardsApi.integrationsSummary(),
    refetchInterval: pollUnlessRefused(30_000),
    enabled: gate.may,
  });
  const { data } = query;
  const error = query.error ?? gate.error;
  const isError = !!error;
  const isLoading = query.isLoading;

  // A refusal says so; any other failure says the read failed, never that
  // the role may lack access (#3149).
  if (isError) {
    return (
      <div className="rounded-lg border bg-card p-8 text-center text-xs text-muted-foreground">
        <ListReadError error={error} what="integration health" />
      </div>
    );
  }

  if (isLoading || !data) {
    return (
      <div className="rounded-lg border bg-card p-8 text-center text-xs text-muted-foreground">
        Loading integration health…
      </div>
    );
  }

  const enabledPanels = data.panels.filter((p) => p.enabled);
  const withheld = data.withheld ?? [];
  const withheldNote =
    withheld.length > 0
      ? `Not visible to your role: ${withheld.map((w) => w.label).join(", ")}.`
      : undefined;
  if (enabledPanels.length === 0) {
    return (
      <div className="rounded-lg border border-dashed p-10 text-center">
        <Plug className="mx-auto mb-3 h-10 w-10 text-muted-foreground/30" />
        {withheld.length > 0 ? (
          <>
            <p className="text-sm font-medium">
              No integrations your role can read are enabled
            </p>
            <p className="mt-1 text-xs text-muted-foreground">{withheldNote}</p>
          </>
        ) : (
          <>
            <p className="text-sm font-medium">
              No integrations are enabled yet
            </p>
            <p className="mt-1 text-xs text-muted-foreground">
              Head to{" "}
              <Link
                to="/admin/features"
                className="text-primary underline underline-offset-2"
              >
                Features → Integrations
              </Link>{" "}
              to enable read-only infrastructure mirrors.
            </p>
          </>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {withheldNote && (
        <p className="rounded-lg border border-dashed px-4 py-2 text-center text-xs text-muted-foreground">
          {withheldNote} The error and warning lists below leave them out too.
        </p>
      )}
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        {enabledPanels.map((p) => (
          <IntegrationCard key={p.kind} panel={p} />
        ))}
      </div>

      <DashboardListCard
        title="Recent reconciler errors"
        emptyHint={
          withheld.length > 0
            ? "No reconciler errors in the integrations you can read."
            : "No reconciler errors in recent history."
        }
      >
        {data.recent_errors.map((e) => (
          <div key={e.id} className="px-4 py-2 text-xs">
            <div className="flex items-baseline justify-between gap-2">
              <span className="font-medium">
                {e.integration} · {e.target_display || e.target_id}
              </span>
              <span className="text-[10px] tabular-nums text-muted-foreground">
                {humanTime(e.timestamp)}
              </span>
            </div>
            {e.error_detail && (
              <p
                role="alert"
                className="mt-0.5 truncate font-mono text-[10px] text-red-600 dark:text-red-400"
              >
                {e.error_detail}
              </p>
            )}
          </div>
        ))}
      </DashboardListCard>

      <DashboardListCard
        title="Recent reconciler warnings"
        emptyHint={
          withheld.length > 0
            ? "No reconciler warnings in the integrations you can read."
            : "No reconciler warnings in recent history."
        }
      >
        {(data.recent_warnings ?? []).map((w) => (
          <div key={w.id} className="px-4 py-2 text-xs">
            <div className="flex items-baseline justify-between gap-2">
              <span className="min-w-0 truncate font-medium">
                {w.integration} · {w.target_display || w.target_id}
              </span>
              <span className="shrink-0 text-[10px] tabular-nums text-muted-foreground">
                {humanTime(w.timestamp)}
              </span>
            </div>
            {w.error_detail && (
              <p
                className="mt-0.5 break-words font-mono text-[10px] text-amber-600 dark:text-amber-400"
                title={w.error_detail}
              >
                {w.error_detail}
              </p>
            )}
          </div>
        ))}
      </DashboardListCard>

      <p className="text-[11px] text-muted-foreground">
        Refreshes every 30 s. A target is flagged stale when its last sync is
        older than 2× its configured
        <code className="mx-1 rounded bg-muted px-1 font-mono text-[10px]">
          sync_interval_seconds
        </code>
        .
      </p>
    </div>
  );
}

function IntegrationCard({ panel }: { panel: IntegrationsDashboardPanel }) {
  // #797 — a warned target syncs on time and without error but isn't
  // producing what it was configured to produce, so it must not read as
  // green here while the IPAM-tab panel shows it amber.
  // #2138 — a credential about to lapse is a warning even while every sync
  // is still green; an expired / rejected one is as bad as an error.
  // #2192 — prefer the server's counts: `panel.targets` is a capped list.
  const credentialDead =
    panel.credential_dead_count ??
    panel.targets.filter(
      (t) =>
        t.credential_state === "expired" || t.credential_state === "rejected",
    ).length;
  const credentialExpiring =
    panel.credential_expiring_count ??
    panel.targets.filter((t) => t.credential_state === "expiring").length;
  const tone: Tone =
    panel.error_count > 0 || credentialDead > 0
      ? "bad"
      : panel.stale_count > 0 ||
          panel.warning_count > 0 ||
          credentialExpiring > 0
        ? "warn"
        : "good";
  const cls = TONE_CLASS[tone];
  // #2192 — problem targets are always named, ahead of healthy ones.
  const cardRows = cardTargets(panel.targets, 3, {
    total: panel.target_count,
    problemTotal: panel.problem_count,
  });
  return (
    <div className="rounded-lg border bg-card p-3">
      <div className="flex items-center justify-between">
        <p className="text-sm font-semibold">{panel.label}</p>
        <span
          className={cn("inline-block h-1.5 w-1.5 rounded-full", cls.accent)}
        />
      </div>
      <p className={cn("mt-1 text-2xl font-bold tabular-nums", cls.value)}>
        {panel.target_count}
      </p>
      <p className="text-[11px] text-muted-foreground">
        <span className="text-emerald-600 dark:text-emerald-400">
          {panel.healthy_count} healthy
        </span>
        {panel.stale_count > 0 && (
          <>
            {" · "}
            <span className="text-amber-600 dark:text-amber-400">
              {panel.stale_count} stale
            </span>
          </>
        )}
        {panel.warning_count > 0 && (
          <>
            {" · "}
            <span className="text-amber-600 dark:text-amber-400">
              {panel.warning_count} warning
            </span>
          </>
        )}
        {panel.error_count > 0 && (
          <>
            {" · "}
            <span className="text-red-600 dark:text-red-400">
              {panel.error_count} error
            </span>
          </>
        )}
        {credentialDead > 0 && (
          <>
            {" · "}
            <span className="text-red-600 dark:text-red-400">
              {credentialDead} token expired
            </span>
          </>
        )}
        {credentialExpiring > 0 && (
          <>
            {" · "}
            <span className="text-amber-600 dark:text-amber-400">
              {credentialExpiring} token expiring
            </span>
          </>
        )}
      </p>
      {panel.targets.length > 0 && (
        <ul className="mt-2 space-y-1 text-[11px]">
          {cardRows.shown.map((t) => (
            <li
              key={t.id}
              className="flex items-baseline justify-between gap-2"
            >
              <span className="flex min-w-0 items-baseline gap-1.5">
                <span
                  className="truncate"
                  title={t.last_sync_warning ?? t.display}
                >
                  {t.display}
                </span>
                <CredentialChip
                  state={t.credential_state}
                  daysLeft={t.credential_days_left}
                  expiresAt={t.credential_expires_at}
                />
              </span>
              <span
                className={cn(
                  "shrink-0 tabular-nums",
                  t.enabled === false
                    ? "text-muted-foreground"
                    : t.last_sync_error
                      ? "text-red-600 dark:text-red-400"
                      : t.is_stale || t.last_sync_warning
                        ? "text-amber-600 dark:text-amber-400"
                        : "text-muted-foreground",
                )}
                title={t.last_sync_error ?? t.last_sync_warning ?? undefined}
              >
                {t.last_synced_at ? humanTime(t.last_synced_at) : "never"}
              </span>
            </li>
          ))}
          {cardRows.hiddenProblems > 0 && (
            <li className="text-[10px] text-red-600 dark:text-red-400">
              + {cardRows.hiddenProblems} more with problems
            </li>
          )}
          {cardRows.hidden > 0 && (
            <li className="text-[10px] text-muted-foreground">
              + {cardRows.hidden} more
            </li>
          )}
        </ul>
      )}
    </div>
  );
}

/**
 * Copilot Watch rollup on the Security tab (#4405): open findings by
 * severity. Silent when the module is off or the viewer cannot read
 * findings; the query is gated on both so a refused install does not poll.
 */
export function AIWatchCard() {
  const { enabled, ready } = useFeatureModules();
  const moduleEnabled = ready && enabled("ai.watch");
  const { can, isLoading: permsLoading } = usePermissions();
  const mayRead = can("read", "ai_finding");
  const { data } = useQuery({
    queryKey: ["dashboards", "ai-watch"],
    queryFn: aiWatchApi.summary,
    refetchInterval: pollUnlessRefused(60_000),
    retry: false,
    enabled: moduleEnabled && mayRead,
  });
  if (!moduleEnabled || permsLoading || !mayRead || !data || !data.enabled)
    return null;
  const bySev = data.open_by_severity;
  return (
    <div className="rounded-lg border bg-card p-4" data-testid="ai-watch-card">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold">Copilot Watch</h3>
          <p className="mt-0.5 text-xs text-muted-foreground">
            {data.paused
              ? "Paused: findings are not being refreshed"
              : "Open findings from the unattended Copilot sweep"}
          </p>
        </div>
        <Link
          to="/admin/ai/watch"
          className="shrink-0 text-xs text-primary hover:underline"
        >
          View →
        </Link>
      </div>
      <div className="mt-3 flex items-baseline gap-3">
        <span className="text-2xl font-semibold">{data.open_total}</span>
        <span className="text-xs text-muted-foreground">
          open
          {(["critical", "warning", "info"] as const)
            .filter((k) => (bySev[k] ?? 0) > 0)
            .map((k) => ` · ${bySev[k]} ${k}`)
            .join("")}
        </span>
      </div>
    </div>
  );
}

// ── Security dashboard tab (issue #109) ─────────────────────────────
//
/**
 * DNS tunneling rollup card on the Security tab (#699).
 *
 * Deliberately silent when the feature module is off (the endpoint
 * 404s), and deliberately LOUD when it is on but has scored nothing —
 * "no data" and "no threats" look identical on a dashboard unless you
 * say which one you mean, and only one of them is reassuring.
 */
export function DNSThreatCard() {
  // Gate the QUERY on the module, not just the render (#942). Hiding
  // the card on a 404 still fired the request — and with a 60 s
  // refetch, that is a console error every minute forever on every
  // install with the module off. The 404 handling below stays as a
  // backstop for the module being turned off while the page is open.
  // ``ready &&`` is load-bearing, not belt-and-braces: ``enabled``
  // optimistically returns true until the module set has loaded, so
  // gating on it alone still fires one 404 per hard page load — see
  // the hook's own docstring.
  const { enabled, ready } = useFeatureModules();
  const moduleEnabled = ready && enabled("security.dns_threat");
  // The route needs read on servers (#3450): a user without it was refused
  // every 60 s, each a 403 and a denied audit row. ``can`` is false while
  // the grants load, so the query waits for them as well.
  const {
    can,
    isLoading: permsLoading,
    isError: permsFailed,
  } = usePermissions();
  const mayRead = can("read", "server");
  const { data, isLoading, error } = useQuery({
    queryKey: ["dashboards", "dns-threat"],
    queryFn: () => dnsThreatApi.summary({ hours: 24 }),
    // A grant revoked while the tab is open (or a time-bound grant that
    // lapsed) still leaves a stale ``can`` for up to the permission cache's
    // lifetime; stop on the first refusal rather than ask every minute.
    refetchInterval: pollUnlessRefused(60_000),
    retry: false,
    enabled: moduleEnabled && mayRead,
  });

  const moduleOff =
    (error as { response?: { status?: number } } | null)?.response?.status ===
    404;
  if (!moduleEnabled || permsLoading) return null;
  if (!mayRead) {
    return (
      <div className="rounded-lg border bg-card p-4">
        <h3 className="text-sm font-semibold">DNS tunneling (24 h)</h3>
        <p className="mt-1 text-xs text-muted-foreground">
          {permsFailed
            ? "Not shown: your permissions could not be read, so the DNS tunneling rollup was not requested. Reload to try again."
            : "Not shown: the DNS tunneling rollup needs read on servers (the server logs permission), which your role does not have."}
        </p>
      </div>
    );
  }
  if (moduleOff || isLoading) return null;
  if (!data) return null;

  // The counts end with the newest scored hour. When that is hours ago, a
  // zero says nothing about the time since (#7104).
  const behind =
    data.up_to_date === false && data.scored_until ? (
      <p className="mt-2 text-xs text-amber-600 dark:text-amber-400">
        Nothing newer than {new Date(data.scored_until).toLocaleString()} has
        been scored. This is <strong>not</strong> an all-clear for the time
        since.
      </p>
    ) : null;
  const tone: Tone =
    data.suspicious_clients > 0
      ? "bad"
      : !data.has_data || behind
        ? "warn"
        : "good";

  return (
    <div className="rounded-lg border bg-card p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold">DNS tunneling (24 h)</h3>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Clients scored for exfiltration-shaped DNS behaviour
          </p>
        </div>
        <Link
          to="/logs?tab=dns-threat"
          className="shrink-0 text-xs text-primary hover:underline"
        >
          View →
        </Link>
      </div>

      {!data.has_data ? (
        (behind ?? (
          <p className="mt-3 text-xs text-amber-600 dark:text-amber-400">
            Nothing scored yet — this is <strong>not</strong> an all-clear. The
            rollup needs query logging enabled on a DNS server group.
          </p>
        ))
      ) : (
        <>
          <div className="mt-3 flex items-baseline gap-2">
            <span
              className={cn(
                "text-2xl font-semibold",
                tone === "bad"
                  ? "text-rose-600 dark:text-rose-400"
                  : tone === "warn"
                    ? "text-amber-600 dark:text-amber-400"
                    : "text-emerald-600 dark:text-emerald-400",
              )}
            >
              {data.suspicious_clients}
            </span>
            <span className="text-xs text-muted-foreground">
              suspicious of {data.clients_seen} client(s) scored
            </span>
          </div>
          {data.worst_client_ip && data.worst_client_score != null && (
            <p className="mt-2 break-words text-xs text-muted-foreground">
              Worst: <span className="font-mono">{data.worst_client_ip}</span>{" "}
              at {data.worst_client_score.toFixed(0)}/100
              {data.worst_client_parent && (
                <>
                  {" "}
                  on{" "}
                  <span className="font-mono">{data.worst_client_parent}</span>
                </>
              )}
            </p>
          )}
          {behind}
        </>
      )}
    </div>
  );
}

// MFA coverage / API token expiry / failed-login bursts / recent
// permission changes. Single rollup endpoint at
// /dashboards/security/summary to keep the front end down to one
// query. MFA coverage uses local-auth users only — external-auth
// users authenticate against the upstream provider.
function SecurityPanel() {
  const { data, isLoading, isError, error } =
    useQuery<SecurityDashboardSummary>({
      queryKey: ["dashboards", "security"],
      queryFn: () => dashboardsApi.securitySummary(),
      refetchInterval: pollUnlessRefused(60_000),
    });

  // A failed read used to leave "Loading security signals…" up for good.
  if (isError) {
    return (
      <div className="rounded-lg border bg-card p-8 text-center text-xs text-muted-foreground">
        <ListReadError error={error} what="security signals" />
      </div>
    );
  }

  if (isLoading || !data) {
    return (
      <div className="rounded-lg border bg-card p-8 text-center text-xs text-muted-foreground">
        Loading security signals…
      </div>
    );
  }

  const withheld = data.detail_withheld === true;
  const mfaTone: Tone =
    data.mfa_coverage_pct >= 90
      ? "good"
      : data.mfa_coverage_pct >= 50
        ? "warn"
        : "bad";

  return (
    <div className="space-y-5">
      <DNSThreatCard />
      <AIWatchCard />
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <Link
          to="/admin/users"
          className="rounded-lg border bg-card p-3 transition-colors hover:bg-accent/40"
        >
          <div className="flex items-center justify-between">
            <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
              MFA coverage
            </p>
            <Lock className="h-3.5 w-3.5 text-muted-foreground" />
          </div>
          <p
            className={cn(
              "mt-1 text-2xl font-bold tabular-nums",
              TONE_CLASS[mfaTone].value,
            )}
          >
            {data.mfa_total_local_users === 0
              ? "—"
              : `${data.mfa_coverage_pct.toFixed(0)}%`}
          </p>
          <p className="text-[11px] text-muted-foreground">
            {data.mfa_enrolled_count}/{data.mfa_total_local_users} local users
          </p>
        </Link>
        <Link
          to="/admin/api-tokens"
          className="rounded-lg border bg-card p-3 transition-colors hover:bg-accent/40"
        >
          <div className="flex items-center justify-between">
            <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
              Tokens expiring
            </p>
            <KeyRound className="h-3.5 w-3.5 text-muted-foreground" />
          </div>
          <p
            className={cn(
              "mt-1 text-2xl font-bold tabular-nums",
              data.api_tokens_expiring_count > 0
                ? TONE_CLASS.warn.value
                : TONE_CLASS.good.value,
            )}
          >
            {data.api_tokens_expiring_count}
          </p>
          <p className="text-[11px] text-muted-foreground">
            of {countNoun(data.api_tokens_total, "token")} · within 30 d
          </p>
        </Link>
        <Link
          to="/admin/audit"
          className="rounded-lg border bg-card p-3 transition-colors hover:bg-accent/40"
        >
          <div className="flex items-center justify-between">
            <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
              Failed logins
            </p>
            <Ban className="h-3.5 w-3.5 text-muted-foreground" />
          </div>
          <p
            className={cn(
              "mt-1 text-2xl font-bold tabular-nums",
              data.failed_login_total > 0
                ? TONE_CLASS.warn.value
                : TONE_CLASS.good.value,
            )}
          >
            {data.failed_login_total}
          </p>
          <p className="text-[11px] text-muted-foreground">
            past {data.failed_login_window_hours} h
          </p>
        </Link>
        <Link
          to="/admin/audit"
          className="rounded-lg border bg-card p-3 transition-colors hover:bg-accent/40"
        >
          <div className="flex items-center justify-between">
            <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
              Permission changes
            </p>
            <Clock className="h-3.5 w-3.5 text-muted-foreground" />
          </div>
          <p className="mt-1 text-2xl font-bold tabular-nums">
            {data.permission_change_count}
          </p>
          <p className="text-[11px] text-muted-foreground">
            past {data.permission_change_window_days} d
          </p>
        </Link>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <DashboardListCard
          title={
            withheld
              ? "Local users without MFA"
              : `Local users without MFA (${data.mfa_unenrolled.length})`
          }
          withheld={withheld}
          emptyHint="Every local user has TOTP enrolled."
        >
          {data.mfa_unenrolled.map((u) => (
            <Link
              key={u.id}
              to="/admin/users"
              className="block px-4 py-2 transition-colors hover:bg-accent/40"
            >
              <div className="flex items-baseline justify-between gap-2 text-xs">
                <span className="font-medium">{u.display_name}</span>
                <span className="text-[10px] tabular-nums text-muted-foreground">
                  {u.last_login_at
                    ? `last seen ${humanTime(u.last_login_at)}`
                    : "never logged in"}
                </span>
              </div>
              <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                {u.username}
              </p>
            </Link>
          ))}
        </DashboardListCard>
        <DashboardListCard
          title="API tokens expiring < 30 d"
          withheld={withheld}
          emptyHint="No tokens are expiring in the next 30 days."
        >
          {data.api_tokens_expiring.map((t) => (
            <Link
              key={t.id}
              to="/admin/api-tokens"
              className="block px-4 py-2 transition-colors hover:bg-accent/40"
            >
              <div className="flex items-baseline justify-between gap-2 text-xs">
                <span className="font-medium">{t.name}</span>
                <span className="text-[10px] tabular-nums text-muted-foreground">
                  {t.days_remaining != null
                    ? `${t.days_remaining} d remaining`
                    : "—"}
                </span>
              </div>
              <p className="mt-0.5 truncate text-[11px] text-muted-foreground">
                {t.user_display ?? "(no owner)"} ·{" "}
                {t.scopes.length === 0 ? "all scopes" : t.scopes.join(", ")}
              </p>
            </Link>
          ))}
        </DashboardListCard>
        <DashboardListCard
          title={`Failed logins past ${data.failed_login_window_hours} h`}
          withheld={withheld}
          emptyHint={`No failed logins in the last ${data.failed_login_window_hours} h.`}
        >
          {data.failed_login_top_sources.map((row, i) => (
            <div
              key={`${row.user_display_name}-${row.source_ip ?? "na"}-${i}`}
              className="px-4 py-2 text-xs"
            >
              <div className="flex items-baseline justify-between gap-2">
                <span className="font-medium">{row.user_display_name}</span>
                <span
                  className={cn(
                    "rounded px-1.5 py-0.5 text-[10px] tabular-nums",
                    row.failure_count >= 5
                      ? "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300"
                      : "bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-300",
                  )}
                >
                  {row.failure_count}× fail
                </span>
              </div>
              <p className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground">
                {row.source_ip ?? "(unknown source)"} · last{" "}
                {humanTime(row.latest_at)}
              </p>
            </div>
          ))}
        </DashboardListCard>
        <DashboardListCard
          title={`Permission changes past ${data.permission_change_window_days} d`}
          withheld={withheld}
          emptyHint="No role / group / token / auth-provider changes recorded."
        >
          {data.permission_changes.map((row) => (
            <div key={row.id} className="px-4 py-2 text-xs">
              <div className="flex items-baseline justify-between gap-2">
                <span className="font-medium">{row.actor}</span>
                <span className="text-[10px] tabular-nums text-muted-foreground">
                  {humanTime(row.timestamp)}
                </span>
              </div>
              <p className="mt-0.5 truncate text-[11px] text-muted-foreground">
                <span className="font-mono">{row.action}</span>{" "}
                {row.resource_type}{" "}
                <span className="font-mono">
                  {row.resource_display || row.resource_id}
                </span>
              </p>
            </div>
          ))}
        </DashboardListCard>
      </div>

      <p className="text-[11px] text-muted-foreground">
        MFA coverage is computed against local-auth users only — external-auth
        users (LDAP / OIDC / SAML) authenticate against the upstream provider.
        Refreshes every 60 s.
      </p>
    </div>
  );
}

// ── Shared list-card scaffold for dashboard panels ──────────────────
function DashboardListCard({
  title,
  emptyHint,
  withheld = false,
  withheldHint,
  note,
  children,
}: {
  title: string;
  emptyHint: string;
  /** A line under the list or the empty sentence, shown either way: for a
   *  card part of which the server withheld (#3449). */
  note?: string;
  /** Replaces the default withheld sentence where there is no count above
   *  the card to lean on (#3449). */
  withheldHint?: string;
  /** The server stripped this list for the caller (#400): say so in place of
   *  the all-clear sentence (#3235). */
  withheld?: boolean;
  children: React.ReactNode;
}) {
  // ``React.Children.toArray`` flattens nested arrays (a card fed two
  // separate ``.map()`` lists arrives as ``[arrayA, arrayB]``) and drops
  // ``null`` / ``false`` / empty children, so an empty card correctly
  // shows its ``emptyHint`` instead of rendering two empty <li>s.
  const childArray = Children.toArray(children).filter(Boolean);
  return (
    <div className="rounded-lg border bg-card">
      <div className="flex items-center justify-between border-b px-4 py-2.5">
        <h3 className="text-xs font-semibold uppercase tracking-wider">
          {title}
        </h3>
      </div>
      {childArray.length === 0 ? (
        <div className="px-4 py-6 text-center text-xs text-muted-foreground">
          {withheld
            ? (withheldHint ??
              "The detail is not shown to your role. The count above is the whole headline.")
            : emptyHint}
        </div>
      ) : (
        <ul className="divide-y max-h-96 overflow-auto">
          {childArray.map((child, i) => (
            <li key={i}>{child}</li>
          ))}
        </ul>
      )}
      {note && (
        <p className="border-t px-4 py-2 text-center text-[11px] text-muted-foreground">
          {note}
        </p>
      )}
    </div>
  );
}
