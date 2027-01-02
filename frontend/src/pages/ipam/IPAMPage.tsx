import { DualServedBanner } from "./DualServedBanner";
import { poolCovering } from "@/lib/dhcpPools";
import { putBack } from "@/lib/putBack";
import { useSinglePress } from "@/hooks/useSinglePress";
import { displayHost } from "@/lib/host-display";
import { countNoun, pluralize } from "@/lib/count-noun";
import { WORK_GOES_ON, workGoesOn } from "@/lib/long-write";
import { handOffFocusOnRemove } from "@/components/ui/focus-return";
import { useOwnershipModules } from "@/hooks/useOwnershipModules";
import {
  useState,
  useEffect,
  useMemo,
  useRef,
  useCallback,
  useId,
} from "react";
import { FormError } from "@/components/ui/form-error";
import { DHCPSubnetPanel } from "@/pages/dhcp/DHCPSubnetPanel";
import { CreateScopeModal } from "@/pages/dhcp/CreateScopeModal";
import { Field } from "@/pages/dhcp/_shared";
import { SubnetClientFields } from "./SubnetClientFields";
import { ReprovisionAddressModal } from "@/pages/dhcp/ReprovisionLeaseModal";
import { IconCell } from "@/components/icons/IconCell";
import { IconField } from "@/components/icons/IconField";
import { SHOW_ICONS_KEY, useLocalBoolPref } from "@/lib/useLocalPref";
import {
  useQuery,
  useQueries,
  useMutation,
  useQueryClient,
  type QueryClient,
} from "@tanstack/react-query";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import {
  ChevronRight,
  Network,
  Layers,
  Phone,
  Plus,
  Server,
  Trash2,
  Pencil,
  RefreshCw,
  X,
  Copy,
  Check,
  Upload,
  Globe2,
  AlertTriangle,
  Filter,
  Lock,
  Search,
  Radar,
  ShieldAlert,
  Wrench,
  Sparkles,
  HelpCircle,
  type LucideIcon,
  Scissors,
  GitMerge,
  Maximize2,
  ShieldCheck,
  Radio,
  Boxes,
} from "lucide-react";
import { dndAccessibility } from "@/lib/dndAccessibility";
import {
  DndContext,
  KeyboardSensor,
  PointerSensor,
  useSensor,
  useSensors,
  useDraggable,
  useDroppable,
  type DragEndEvent,
  type DraggableAttributes,
} from "@dnd-kit/core";
import {
  ipamApi,
  settingsApi,
  dnsApi,
  dhcpApi,
  customFieldsApi,
  vlansApi,
  natApi,
  networkApi,
  asnsApi,
  vrfsApi,
  multicastApi,
  addressSetsApi,
  lookingGlassApi,
  IP_ROLE_OPTIONS,
  SUBNET_ROLES,
  SUBNET_ROLE_LABELS,
  type IPSpace,
  type IPBlock,
  type Subnet,
  type SubnetReconciliation,
  type ReconciliationEntry,
  type SubnetRole,
  type IPAddress,
  type IPRole,
  type CustomField,
  type IPAMTemplate,
  type DNSZone,
  type EffectiveDdns,
  type FreeCidrRange,
  type Router as NetworkRouter,
  type SubnetVLANRef,
  type VLAN,
  type DHCPLeaseSyncResult,
  type DnsSyncCommitResult,
  type DnsSyncHeldBack,
  type DnsSyncPreview,
  type MacHistoryEntry,
  type NATMapping,
  type NetworkContextEntry,
  type IPAddressSearchItem,
  type AddressSet,
  type AddressSetCreate,
  type AddressSetUpdate,
  formatApiError,
  formatDialogError,
} from "@/lib/api";
import {
  CollisionWarningBanner,
  parseCollisionWarnings,
  type CollisionWarning,
} from "@/components/CollisionWarnings";
import { NameWarningList } from "@/components/NameWarningList";
import { breakLongWords } from "@/lib/longWords";
import { ResizablePane, useFoldingPane } from "@/components/ui/resizable-pane";
import {
  NEEDS_SUPERADMIN,
  PERMISSIONS_CHECKING,
  disabledBecause,
  permissionGate,
  usePermissions,
} from "@/hooks/usePermissions";
import {
  APPROVAL_QUEUED_MESSAGE,
  CHANGE_REQUEST_QUERY_KEY,
  handleApprovalQueued,
} from "@/lib/approvalQueue";
import { cascadeList } from "@/lib/delete-cascade";
import { copyOrAlert, copyToClipboard } from "@/lib/clipboard";
import {
  customFieldChecked,
  customFieldDisplay,
  missingRequiredCustomFields,
  requiredFieldsMessage,
  withCustomFieldDefaults,
} from "@/lib/customFieldValues";
import {
  hostnameError,
  nameInZoneError,
  parseTtlInput,
  reversePointerName,
  summarizeZoneNames,
  zoneKindForName,
} from "@/lib/dnsNames";
import {
  GATEWAY_FORWARD_SKIPPED_LABEL,
  gatewayForwardSkippedNote,
  classifyIpDnsState,
  isDefaultGatewayHostnameInput,
  staleReasonText,
  type IpDnsState,
} from "@/lib/gatewayDns";
import { CustomFieldMultiSelect } from "@/components/CustomFieldMultiSelect";
import { TenantChip } from "@/components/TenantChip";
import { GatewayHostnameNote } from "@/components/GatewayHostnameNote";
import { cn, selectedRowClass, swatchTintCls, zebraBodyCls } from "@/lib/utils";
import { withoutEmptyValues } from "@/lib/withoutEmptyValues";
import { StatusTag } from "@/components/ui/status-tag";
import { SwatchPicker } from "@/components/ui/swatch-picker";
import { useStickyLocation } from "@/lib/stickyLocation";
import { useAutoSelectOnly } from "@/lib/useAutoSelectOnly";
import { useSessionState } from "@/lib/useSessionState";
import { resolveShowFreeRanges } from "@/lib/ipam-free-ranges";
import { useZoneLabeler } from "@/hooks/useZoneLabeler";
import { useMediaQuery } from "@/hooks/useMediaQuery";
import { changedFields, useFreshRow } from "@/hooks/useFreshRow";
import { mergeMapsIntoDiff, mergeMemberList } from "@/lib/keyedMerge";
import {
  useUtilizationThresholds,
  utilizationColor,
} from "@/hooks/useUtilizationThresholds";
import { FreshRowError } from "@/components/FreshRowError";
import { useRowHighlight } from "@/lib/useRowHighlight";
import { SavedNoticeModal } from "@/components/ui/saved-notice-modal";
import { WarningNotes } from "@/components/ui/warning-notes";
import { Modal, ModalTabs } from "@/components/ui/modal";
import { tabListProps, tabProps } from "@/components/ui/tabs";
import { ListEmpty, ListReadError } from "@/components/ui/list-read-error";
import { isRefused } from "@/lib/refusal";
import { AsnPicker } from "@/components/ipam/asn-picker";
import { VrfPicker } from "@/components/ipam/vrf-picker";
import {
  CustomerChip,
  CustomerPicker,
  SiteChip,
  SitePicker,
} from "@/components/ownership/pickers";
import { BgpAdvertisedChip } from "@/components/network/bgp-lg-chips";
import { BgpRouteMiniTable } from "@/components/network/bgp-route-table";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import { useModuleOn } from "@/hooks/useModuleOn";
import { useTenantRefusal, useTenantUser } from "@/hooks/useTenantUser";
import {
  TenantRefusedNote,
  TenantRefusedSelect,
} from "@/components/tenant-refused";
import {
  MODAL_BACKDROP_CLS,
  useModalDialog,
} from "@/components/ui/use-draggable-modal";
import { HeaderButton } from "@/components/ui/header-button";
import { HeaderMenu } from "@/components/ui/header-menu";
import { FilterModePicker } from "@/components/ui/filter-mode-picker";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { DeleteChoiceModal } from "@/components/ui/delete-choice-modal";
import { TagFilterChips } from "@/components/TagFilterChips";
import { BulkCustomFieldsSection } from "@/components/ipam/BulkCustomFieldsSection";
import { bulkCustomFieldChanges } from "@/components/ipam/bulk-custom-fields";
import { TagRows, TagsField } from "@/components/ipam/TagRows";
import {
  tagRowsFromRecord,
  tagRowsToRecord,
  type TagRow,
} from "@/components/ipam/tag-rows";
import { matchesAllTagChips } from "@/components/tag-filter-utils";
import { askAI } from "@/components/copilot/askAI";
import { useAiAvailable } from "@/components/copilot/useAiAvailable";
import { ServicesUsingButton } from "@/components/ServicesUsingButton";
import {
  ImportModal,
  ExportButton,
  SubnetImportExportButton,
} from "./ImportExportModals";
import { AddressTimelineModal } from "./AddressTimelineModal";
import { PopulateFromDnsButton } from "./PopulateFromDnsModal";
import {
  defaultTicks,
  keptTicks,
  missingKey,
  previewChanges,
  type DnsSyncChanges,
  type DnsSyncRow,
  type DnsSyncTicks,
} from "./dns-sync-selection";
import { ResizeBlockModal, ResizeSubnetModal } from "./ResizeModals";
import { DecommissionHostModal } from "./DecommissionHostModal";
import { HoldsPanel } from "./HoldsPanel";
import { MoveBlockModal } from "./MoveBlockModal";
import {
  IPNetworkTab,
  NetworkTabBadge,
  useNetworkContext,
} from "./IPNetworkTab";
import { NmapScanModal } from "@/pages/nmap/NmapScanModal";
import { BulkAllocateModal } from "./BulkAllocateModal";
import { IPDetailModal } from "./IPDetailModal";
import { SeenDot } from "./SeenDot";
import {
  FindFreeModal,
  MergeSubnetSiblingPicker,
  SplitSubnetModal,
} from "./SubnetOpsModals";
import { cidrContains, compareNetwork, isCgnatCidr } from "@/lib/cidr";
import { FreeSpaceBand } from "@/components/ipam/FreeSpaceBand";
import { PlanAllocationModal } from "@/components/ipam/PlanAllocationModal";
import { AggregationCandidatesBadge } from "@/components/ipam/AggregationSuggestions";
import { toLocalInputValue } from "@/lib/localTime";
import { FreeSpaceTreemap } from "@/components/ipam/FreeSpaceTreemap";
import { DaysToFull } from "@/components/ipam/DaysToFull";
import { SubnetUtilizationHistory } from "@/components/ipam/SubnetUtilizationHistory";
import { assertBoxesComplete } from "@/lib/incompleteBoxes";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
  ContextMenuLabel,
} from "@/components/ui/context-menu";

// ─── Status Badge ────────────────────────────────────────────────────────────

// Thin wrapper over the shared <StatusTag> (icon + text + color). Kept as a
// local name because the IPAM file references StatusBadge in dozens of places;
// the icon+color source of truth now lives in components/ui/status-tag.tsx.
// ``discovered`` is passive observation only — the Seen column's recency dot
// tells the operator whether the row is currently up; this badge labels source.
function StatusBadge({ status }: { status: string }) {
  return <StatusTag status={status} />;
}

// Compact role badge — paired with StatusBadge in the IP table.
// ``anycast`` / ``vip`` / ``vrrp`` are intentionally shared roles
// (the API skips MAC-collision warnings for them) so they get a
// hint colour the operator can spot at a glance.
function RoleBadge({ role }: { role: string }) {
  const SHARED = new Set(["anycast", "vip", "vrrp"]);
  const cls = SHARED.has(role)
    ? "bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-300 border border-amber-200/60 dark:border-amber-900/60"
    : "bg-slate-100 text-slate-700 dark:bg-slate-800/40 dark:text-slate-300 border border-slate-200/60 dark:border-slate-800/60";
  const tip = SHARED.has(role)
    ? `${role} — shared-by-design (MAC collisions suppressed)`
    : role;
  return (
    <span
      title={tip}
      className={cn(
        "ml-1 inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-medium",
        cls,
      )}
    >
      {role}
    </span>
  );
}

// Import-provenance custom-field keys (stamped by the NetBox / phpIPAM / cloud
// importers — the lists are in backend/app/services/netbox_import/mapping.py
// and phpipam_import/mapping.py). We
// collapse exactly these into a single "Imported from …" chip instead of
// leaking raw key/value pairs into the UI.
//
// This is a precise allowlist on purpose. A broad `^netbox`/`^import` prefix
// would also swallow — and, on chip-dismiss, permanently delete — a
// NetBox-origin custom field an operator deliberately named e.g. `netbox_url`
// or `import_notes`: `_merge_custom_fields` copies NetBox's own custom fields
// in verbatim, so they sit alongside the keys we stamp. New importers add
// their keys here.
const PROVENANCE_KEYS = new Set<string>([
  "netbox_id",
  "netbox_slug",
  "netbox_role",
  "netbox_rir",
  "netbox_is_pool",
  "netbox_vlan_id",
  "netbox_managed_by",
  "netbox_enforce_unique",
  "netbox_tenant_group",
  // Only the keys the phpIPAM import puts on a block or subnet: its address
  // keys (owner, mac, state) are data.
  "phpipam_id",
  "phpipam_is_pool",
  "phpipam_is_full",
  "import_source",
  "imported_at",
]);
function isProvenanceKey(k: string): boolean {
  return PROVENANCE_KEYS.has(k);
}

// Split a custom_fields dict into its import-provenance subset (`prov`) and the
// rest (`keep`). Both the subnet- and block-detail headers use this — one pass
// instead of the two inline filters each previously ran.
function splitProvenance(
  customFields: Record<string, unknown> | null | undefined,
): { prov: Record<string, unknown>; keep: Record<string, unknown> } {
  const prov: Record<string, unknown> = {};
  const keep: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(customFields ?? {})) {
    (isProvenanceKey(k) ? prov : keep)[k] = v;
  }
  return { prov, keep };
}

// Collapsed import-provenance chip with a dismiss (×) that clears the
// source's and import_* keys from the resource's custom_fields. `fields` is the
// provenance subset (for the label/tooltip). On removal the custom_fields dict
// WITHOUT the provenance keys is PUT back, built from a read made at that
// moment (#3739).
export function ImportedChip({
  fields,
  kind,
  id,
  writable = true,
  onUpdated,
}: {
  fields: Record<string, unknown>;
  kind: "block" | "subnet";
  id: string;
  /** False for a caller the write would be refused: the × is disabled with
   * the reason instead of leading to a confirm the server then refuses (#3883). */
  writable?: boolean;
  onUpdated: (updated: IPBlock | Subnet) => void;
}) {
  const qc = useQueryClient();
  const [confirming, setConfirming] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const stamped = String(fields["import_source"] ?? "").toLowerCase();
  const sources = [
    ["netbox", "NetBox"],
    ["phpipam", "phpIPAM"],
  ]
    .filter(
      ([key]) =>
        stamped.includes(key) ||
        Object.keys(fields).some((k) => k.startsWith(`${key}_`)),
    )
    .map(([, name]) => name);
  const label = sources.length
    ? `Imported from ${sources.join(" and ")}`
    : "Imported";
  const detail = Object.entries(fields)
    .map(([k, v]) => `${k}: ${customFieldDisplay(v)}`)
    .join(" · ");
  const clearMut = useMutation<IPBlock | Subnet, Error, void>({
    // The API replaces the whole custom_fields dict, so the dict to send is
    // taken from a read made now (#3739), not from the detail view's copy:
    // a field another client set since that copy was taken would be erased.
    mutationFn: async () => {
      const current =
        kind === "block"
          ? await ipamApi.getBlock(id)
          : await ipamApi.getSubnet(id);
      const fresh = splitProvenance(current.custom_fields).keep;
      return kind === "block"
        ? ipamApi.updateBlock(id, { custom_fields: fresh })
        : ipamApi.updateSubnet(id, { custom_fields: fresh });
    },
    onSuccess: (updated) => {
      // Update the displayed detail object immediately. The chip renders
      // from the detail view's local copy of the block/subnet, which query
      // invalidation alone does not refresh — without this the chip only
      // disappeared after a full page reload.
      onUpdated(updated);
      qc.invalidateQueries({ queryKey: ["blocks"] });
      qc.invalidateQueries({ queryKey: ["subnets"] });
      setErr(null);
      setConfirming(false);
    },
    // Surface a failed clear (403 RBAC / 422) in the modal instead of
    // silently leaving the Remove button re-enabled with no feedback.
    onError: (e) => setErr(formatApiError(e)),
  });
  return (
    <>
      <span
        className="inline-flex items-center gap-1 rounded bg-sky-100 px-1.5 py-0.5 text-[11px] font-medium text-sky-700 dark:bg-sky-900/30 dark:text-sky-400"
        title={detail}
      >
        {label}
        <button
          type="button"
          onClick={() => {
            setErr(null);
            setConfirming(true);
          }}
          aria-label={`Remove import metadata from this ${kind}`}
          title={`Clear this ${kind}'s import provenance fields after you confirm. The ${kind} itself is unchanged.`}
          {...permissionGate(
            writable,
            kind === "block" ? NEEDS_BLOCK_WRITE : NEEDS_SUBNET_WRITE,
          )}
          className="ml-0.5 rounded px-0.5 leading-none text-sky-700/60 hover:bg-sky-200 hover:text-sky-900 disabled:cursor-not-allowed disabled:opacity-50 dark:text-sky-400/60 dark:hover:bg-sky-800/60"
        >
          ×
        </button>
      </span>
      <ConfirmModal
        open={confirming}
        title="Remove import metadata?"
        confirmLabel="Remove"
        loading={clearMut.isPending}
        error={err}
        message={
          <>
            {`This clears the import-provenance fields (${Object.keys(
              fields,
            ).join(
              ", ",
            )}) from this ${kind}, so the "${label}" chip disappears. The ${kind} itself and its other fields are unchanged.`}
          </>
        }
        onConfirm={() => clearMut.mutate()}
        onClose={() => setConfirming(false)}
      />
    </>
  );
}

const COUNTABLE_MAX = Number.MAX_SAFE_INTEGER;

// Max rows rendered in a single tree sibling group before a "Show N more…"
// reveal. Bounds the DOM for a pathologically large group (a /16 split into
// thousands of /24s) without windowing the dnd-kit tree. Never applied while
// the quick-filter is active.
const TREE_GROUP_CAP = 300;

// Max IP rows painted in the per-subnet address table before a
// "Show N more…" reveal (issue #517). A busy /16 can carry tens of
// thousands of rows, each wrapped in a ContextMenu + inline-edit cells;
// mounting them all locks the tab for seconds. The cap bounds the DOM
// while every filter / select-all / shift-range op still runs over the
// FULL filtered set (only the *rendering* is windowed).
const ADDRESS_ROW_CAP = 500;

// Sortable columns for the per-subnet IP table (issue #519). Client-side
// sort over the already-loaded page; ``null`` = the API's native inet
// order (which also keeps the DHCP-pool / gap boundary rows meaningful).
type AddressSortKey =
  | "address"
  | "hostname"
  | "mac"
  | "description"
  | "status"
  | "dns"
  | "last_seen";
type AddressSortState = { key: AddressSortKey; dir: "asc" | "desc" };

// IPv6 subnets (a /64 is 2^64 addresses) overflow the BIGINT total_ips column,
// which the API clamps to ~9.2e18. A raw "N / 9,223,372,036,854,776,000" ratio
// and a 0% bar are meaningless, so we present such prefixes as uncountable.
function isUncountable(total: number): boolean {
  return total > COUNTABLE_MAX;
}

// Human size for a subnet's address count: exact for countable prefixes,
// 2^bits power-notation for uncountable IPv6 (falls back gracefully).
function subnetSizeLabel(total: number, network?: string): string {
  if (!isUncountable(total)) return total.toLocaleString();
  if (network && network.includes("/")) {
    const prefix = Number(network.split("/")[1]);
    if (Number.isFinite(prefix)) {
      const bits = (network.includes(":") ? 128 : 32) - prefix;
      if (bits >= 0) return `2^${bits}`;
    }
  }
  return "huge";
}

// Allocated / total cell — suppresses the meaningless huge denominator for
// uncountable IPv6 prefixes.
function UsedIps({ allocated, total }: { allocated: number; total: number }) {
  if (isUncountable(total)) {
    return (
      <span title="IPv6 address space too large to enumerate">
        {allocated.toLocaleString()}{" "}
        <span className="text-muted-foreground">/ ∞</span>
      </span>
    );
  }
  return (
    <>
      {allocated.toLocaleString()} / {total.toLocaleString()}
    </>
  );
}

export function UtilizationBar({
  percent,
  uncountable = false,
}: {
  percent: number;
  uncountable?: boolean;
}) {
  const thresholds = useUtilizationThresholds();
  if (uncountable) {
    return (
      <span
        className="text-xs text-muted-foreground"
        title="Utilization is not meaningful for an IPv6 subnet this large"
      >
        —
      </span>
    );
  }
  const color = utilizationColor(percent, thresholds);
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-20 rounded-full bg-muted">
        <div
          className={cn("h-full rounded-full transition-all", color)}
          style={{ width: `${Math.min(percent, 100)}%` }}
        />
      </div>
      <span className="text-xs tabular-nums text-muted-foreground">
        {percent.toFixed(0)}%
      </span>
    </div>
  );
}

export function UtilizationDot({
  percent,
  uncountable = false,
}: {
  percent: number;
  uncountable?: boolean;
}) {
  const thresholds = useUtilizationThresholds();
  if (uncountable) {
    // Parity with UtilizationBar — a clamped IPv6 subnet computes ≈0%, so a
    // green dot would falsely read "empty". Render a neutral dot instead.
    const tip = "Utilization is not meaningful for an IPv6 subnet this large";
    return (
      <span
        title={tip}
        aria-label={tip}
        className="inline-block h-2 w-2 flex-shrink-0 rounded-full bg-muted-foreground/30"
      />
    );
  }
  const color = utilizationColor(percent, thresholds);
  const tip = `${percent.toFixed(0)}% utilized`;
  return (
    <span
      title={tip}
      aria-label={tip}
      className={cn("inline-block h-2 w-2 flex-shrink-0 rounded-full", color)}
    />
  );
}

// Synthesized wrapper blocks are named "auto:<cidr>" by the importers, which
// just duplicates the Network column. Render a compact "auto" badge instead of
// the redundant string; realBlockName() strips it for plain-text label sites.
function realBlockName(name?: string | null): string {
  return name && !name.startsWith("auto:") ? name : "";
}

// "network (name)" when the block carries a real (non-auto) name, else just the
// network. Used by the breadcrumb + DNS-sync scope label so realBlockName isn't
// evaluated twice per label.
function blockLabel(network: string, name?: string | null): string {
  const n = realBlockName(name);
  return n ? `${network} (${n})` : network;
}

function BlockNameTag({
  name,
  className,
}: {
  name?: string | null;
  className?: string;
}) {
  if (!name) return null;
  if (name.startsWith("auto:")) {
    return (
      <span
        title="Auto-created wrapper block (name derived from its CIDR)"
        className="inline-flex items-center rounded bg-muted px-1 py-0.5 text-[9px] font-medium uppercase tracking-wide text-muted-foreground/70"
      >
        auto
      </span>
    );
  }
  return <span className={className}>{name}</span>;
}

// Row-type tag for the mixed block + subnet tables. The two row kinds share
// columns and blocks legitimately leave several blank (a block has no
// Router / VLAN / Status), which reads as "missing data" without a cue. This
// tag labels each row so the em-dashes read as "not applicable here". (#465)
function RowTypeBadge({ kind }: { kind: "block" | "subnet" }) {
  return (
    <span
      title={
        kind === "block"
          ? "IP block — a container that holds child blocks / subnets"
          : "Subnet — holds individual IP addresses"
      }
      className={cn(
        "inline-flex flex-shrink-0 items-center rounded px-1 py-0.5 text-[9px] font-semibold uppercase tracking-wide",
        kind === "block"
          ? "bg-violet-100 text-violet-700 dark:bg-violet-900/30 dark:text-violet-300"
          : "bg-blue-100 text-blue-700 dark:bg-blue-900/30 dark:text-blue-300",
      )}
    >
      {kind}
    </span>
  );
}

// Cycle a sort spec asc → desc → cleared for a clicked column (issue #519).
function cycleSort(
  prev: AddressSortState | null,
  key: AddressSortKey,
): AddressSortState | null {
  if (!prev || prev.key !== key) return { key, dir: "asc" };
  if (prev.dir === "asc") return { key, dir: "desc" };
  return null;
}

// Clickable column-header label that toggles the table sort. Renders a
// ▲/▼ indicator for the active column and a faint ⇅ otherwise. Kept
// separate from the per-column filter toggle so both affordances coexist.
function SortLabel({
  label,
  sortKey,
  state,
  onSort,
  className,
}: {
  label: string;
  sortKey: AddressSortKey;
  state: AddressSortState | null;
  onSort: (key: AddressSortKey) => void;
  className?: string;
}) {
  const active = state?.key === sortKey;
  // Reflect the current sort state + what a click does next (cycle is
  // asc → desc → cleared) so screen readers and tooltips aren't blind to it.
  const sortedDesc = active
    ? `sorted ${state?.dir === "asc" ? "ascending" : "descending"}`
    : "not sorted";
  const nextDesc = !active
    ? "sort ascending"
    : state?.dir === "asc"
      ? "sort descending"
      : "clear the sort";
  const a11yLabel = `${label} — ${sortedDesc}. Activate to ${nextDesc}.`;
  return (
    <button
      type="button"
      onClick={() => onSort(sortKey)}
      title={a11yLabel}
      aria-label={a11yLabel}
      className={cn(
        "inline-flex items-center gap-1 hover:text-foreground",
        active ? "text-primary" : "",
        className,
      )}
    >
      <span className="capitalize">{label}</span>
      <span className="text-[9px] leading-none">
        {active ? (state?.dir === "asc" ? "▲" : "▼") : "⇅"}
      </span>
    </button>
  );
}

// Double-click-to-edit cell for the IP table. Enter/blur commit, Escape
// cancels. `display` is what shows when not editing; `value` seeds the input.
// #522#4: a single click now enters edit mode immediately — the prior
// module-level 220 ms defer (which existed to disambiguate a single-click
// "open detail" from a double-click "edit") added a perceptible lag on
// every inline edit. Editable cells now edit on click; the read-only
// detail modal stays reachable by clicking any non-editable cell of the
// row (address / MAC / tags / pool / DNS / Seen / Network) or the row's
// right-click menu. Double-click still enters edit for muscle memory.
function InlineEditableText({
  value,
  placeholder,
  display,
  onSave,
  disabled = false,
}: {
  value: string;
  placeholder: string;
  display: React.ReactNode;
  onSave: (next: string) => void;
  disabled?: boolean;
}) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value);
  if (disabled) return <>{display}</>;
  if (editing) {
    const commit = () => {
      setEditing(false);
      if (draft.trim() !== value.trim()) onSave(draft);
    };
    return (
      <input
        autoFocus
        value={draft}
        placeholder={placeholder}
        aria-label={placeholder}
        onChange={(e) => setDraft(e.target.value)}
        onClick={(e) => e.stopPropagation()}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            commit();
          } else if (
            e.key === "Escape" &&
            !e.nativeEvent.isComposing &&
            e.keyCode !== 229
          ) {
            e.preventDefault();
            setDraft(value);
            setEditing(false);
          }
        }}
        className="w-full min-w-[6rem] rounded border bg-background px-1 py-0.5 text-xs"
      />
    );
  }
  const enterEdit = (e: React.MouseEvent) => {
    e.stopPropagation();
    setDraft(value);
    setEditing(true);
  };
  return (
    <span
      onClick={enterEdit}
      onDoubleClick={enterEdit}
      title="Click to edit"
      className="cursor-text"
    >
      {display}
    </span>
  );
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  function handleCopy(e: React.MouseEvent) {
    e.stopPropagation();
    copyToClipboard(text).then((ok) => {
      if (ok) {
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      }
    });
  }
  return (
    <button
      onClick={handleCopy}
      title="Copy to clipboard"
      aria-label={`Copy ${text} to clipboard`}
      className="ml-1 rounded p-0.5 text-muted-foreground/0 hover:text-muted-foreground group-hover/addr:text-muted-foreground/60 hover:!text-foreground transition-colors"
    >
      {copied ? (
        <Check className="h-3 w-3 text-green-500" />
      ) : (
        <Copy className="h-3 w-3" />
      )}
    </button>
  );
}

// ─── Network discovery cell ───────────────────────────────────────────────
//
// Renders the SNMP-discovered switch/port/VLAN context for an IP. Inputs
// come from the batched ``/ipam/subnets/{id}/network-context`` join — see
// the ``subnetNetworkContext`` query in ``SubnetView``.
//
// Cardinality matters: a single MAC can legitimately appear on multiple
// (device, port, VLAN) tuples — the canonical case is a hypervisor host
// and its VMs all egressing through one trunk port, learned per-VLAN. We
// surface the most-recent entry by default and expose the rest via a
// ``+N more`` badge with a hover tooltip listing all of them.

function NetworkContextCell({ entries }: { entries: NetworkContextEntry[] }) {
  if (!entries.length)
    return <span className="text-muted-foreground/40">—</span>;
  const primary = entries[0];
  const more = entries.length - 1;
  const tooltipLines = entries
    .map(
      (e) =>
        `${e.device_name} : ${e.interface_name}` +
        (e.vlan_id != null ? ` (VLAN ${e.vlan_id})` : ""),
    )
    .join("\n");
  return (
    <span
      className="inline-flex items-center gap-1.5 text-xs"
      title={tooltipLines}
    >
      <span className="font-medium">{primary.device_name}</span>
      <span className="text-muted-foreground">·</span>
      <span className="font-mono text-[11px]">{primary.interface_name}</span>
      {primary.vlan_id != null && (
        <span className="rounded bg-amber-500/15 px-1 py-0.5 font-mono text-[10px] font-semibold text-amber-700 dark:text-amber-300">
          VLAN {primary.vlan_id}
        </span>
      )}
      {more > 0 && (
        <span className="rounded bg-muted px-1 py-0.5 text-[10px] text-muted-foreground">
          +{more} more
        </span>
      )}
    </span>
  );
}

// ─── Custom Fields Section ───────────────────────────────────────────────────

function CustomFieldsSection({
  definitions,
  values,
  onChange,
  inherited,
  inheritedLabels,
}: {
  definitions: CustomField[];
  values: Record<string, unknown>;
  onChange: (key: string, value: unknown) => void;
  /**
   * Optional effective-field values inherited from ancestors (block/space).
   * When a key is present here but missing (or empty) from ``values``, the
   * field is rendered with the inherited value as a placeholder plus an
   * "inherited from …" badge. Typing replaces the inherited value; clearing
   * the input reveals the placeholder again.
   */
  inherited?: Record<string, unknown>;
  /**
   * Optional human-friendly label per inherited key (e.g. "block Corp" /
   * "IP Space Corporate"). Keyed by the custom-field name. Missing entries
   * fall back to a generic "inherited".
   */
  inheritedLabels?: Record<string, string>;
}) {
  // The definitions read refuses a tenant user: not "no custom fields" (#6027).
  if (useTenantUser()) return <TenantRefusedNote what="Custom fields are" />;
  if (definitions.length === 0) return null;
  return (
    <>
      <div className="border-t pt-3">
        <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Custom Fields
        </p>
        <div className="space-y-3">
          {definitions.map((def) => {
            const rawLocal = values[def.name];
            const localUnset =
              rawLocal === undefined || rawLocal === null || rawLocal === "";
            const inheritedVal = inherited?.[def.name];
            const hasInherited =
              inheritedVal !== undefined &&
              inheritedVal !== null &&
              inheritedVal !== "";
            const effectivePlaceholder =
              localUnset && hasInherited
                ? String(inheritedVal)
                : def.is_required
                  ? "Required"
                  : "Optional";
            // Displayed value: local if set, else empty (so the inherited
            // value shows through the HTML placeholder). We never pre-fill
            // the input with the inherited value — that would flip it from
            // "inherited" to "locally set" the moment the user saves. Nor
            // with the definition's Default Value: a create dialog puts it
            // in ``values``, which is what it sends (#1303), and an edit
            // dialog shows only what is stored.
            const val = rawLocal ?? "";
            const inheritedBadge =
              localUnset && hasInherited ? (
                <span className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                  inherited from {inheritedLabels?.[def.name] ?? "ancestor"}
                </span>
              ) : null;
            return (
              <Field
                key={def.name}
                label={`${def.label}${def.is_required ? " *" : ""}`}
              >
                {(def.description || inheritedBadge) && (
                  <div className="mb-1 flex items-center justify-between gap-2">
                    {def.description ? (
                      <p className="text-xs text-muted-foreground">
                        {def.description}
                      </p>
                    ) : (
                      <span />
                    )}
                    {inheritedBadge}
                  </div>
                )}
                {def.field_type === "boolean" ? (
                  <input
                    type="checkbox"
                    className="rounded"
                    checked={customFieldChecked(val)}
                    onChange={(e) => onChange(def.name, e.target.checked)}
                  />
                ) : def.field_type === "multi_select" && def.options ? (
                  <CustomFieldMultiSelect
                    label={def.label}
                    options={def.options}
                    value={val}
                    onChange={(next) => onChange(def.name, next)}
                  />
                ) : def.field_type === "select" && def.options ? (
                  <select
                    className={inputCls}
                    value={String(val)}
                    onChange={(e) => onChange(def.name, e.target.value)}
                  >
                    {/* Always offer the empty choice: without it the browser
                        shows the first option for a value that matches none,
                        and an option nobody chose is what the Save looks like
                        it sends (#2478). A Required field with nothing to
                        inherit cannot be left on it, so it is not pickable. */}
                    <option
                      value=""
                      disabled={
                        def.is_required && !(localUnset && hasInherited)
                      }
                    >
                      {localUnset && hasInherited
                        ? `— inherited: ${String(inheritedVal)} —`
                        : def.is_required
                          ? "— Select —"
                          : "— None —"}
                    </option>
                    {/* A stored value the admin later removed from the options
                        gets a choice of its own, else the browser shows the
                        empty choice or the first option (#4840). */}
                    {withStoredValue(
                      def.options,
                      val === "" ? null : String(val),
                    ).map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    className={inputCls}
                    type={
                      def.field_type === "number"
                        ? "number"
                        : def.field_type === "date"
                          ? "date"
                          : def.field_type === "email"
                            ? "email"
                            : def.field_type === "url"
                              ? "url"
                              : "text"
                    }
                    value={String(val)}
                    onChange={(e) => onChange(def.name, e.target.value)}
                    placeholder={effectivePlaceholder}
                  />
                )}
              </Field>
            );
          })}
        </div>
      </div>
    </>
  );
}

// ─── Modal helpers ────────────────────────────────────────────────────────────

// `focus:ring-inset` draws the focus ring inside the element, which prevents
// the left/right edges of the ring from being clipped by the modal's
// `overflow-y-auto` container (browsers default `overflow-x` to `auto` too
// when `overflow-y` is set).
const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-inset focus:ring-ring";

/**
 * Shared DNS-zone dropdown options renderer.
 *
 * When the subnet/block has explicit zone assignments, shows the primary
 * zone at the top as a flat option, then an <optgroup label="Additional
 * zones"> containing the rest. Otherwise renders a flat list.
 */
function ZoneOptions({
  zones,
  primaryId,
  additionalIds,
  noneOption,
}: {
  zones: DNSZone[];
  primaryId: string | null | undefined;
  additionalIds: string[];
  /** When set, render a leading "— <label> —" option with empty value. */
  noneOption?: string;
}) {
  const label = useZoneLabeler(zones);
  // ZoneOptions has always shown names without the root dot.
  const fmt = (z: DNSZone) => label(z).replace(/\.(?= \(|$)/, "");
  const primary = primaryId ? zones.find((z) => z.id === primaryId) : null;
  const additional = zones.filter(
    (z) => additionalIds.includes(z.id) && z.id !== primaryId,
  );
  const others = zones.filter(
    (z) => z.id !== primaryId && !additionalIds.includes(z.id),
  );
  return (
    <>
      {noneOption && <option value="">— {noneOption} —</option>}
      {primary && <option value={primary.id}>{fmt(primary)} (primary)</option>}
      {additional.length > 0 && (
        <optgroup label="Additional zones">
          {additional.map((z) => (
            <option key={z.id} value={z.id}>
              {fmt(z)}
            </option>
          ))}
        </optgroup>
      )}
      {/* Zones neither pinned nor additional — only surfaces when the
          subnet's groups expose extras (e.g. nothing explicitly pinned). */}
      {others.length > 0 && !primary && additional.length === 0 && (
        <>
          {others.map((z) => (
            <option key={z.id} value={z.id}>
              {fmt(z)}
            </option>
          ))}
        </>
      )}
      {others.length > 0 && (primary || additional.length > 0) && (
        <optgroup label="Other">
          {others.map((z) => (
            <option key={z.id} value={z.id}>
              {fmt(z)}
            </option>
          ))}
        </optgroup>
      )}
    </>
  );
}

// ─── Create Space Modal ───────────────────────────────────────────────────────

export function CreateSpaceModal({ onClose }: { onClose: () => void }) {
  const own = useOwnershipModules();
  const qc = useQueryClient();
  const canReadVrfs = usePermissions().can("read", "vrf");
  const tenantUser = useTenantUser();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [color, setColor] = useState<string | null>(null);
  const [dnsGroupIds, setDnsGroupIds] = useState<string[]>([]);
  const [dnsZoneId, setDnsZoneId] = useState<string | null>(null);
  const [dnsAdditionalZoneIds, setDnsAdditionalZoneIds] = useState<string[]>(
    [],
  );
  const [dhcpServerGroupId, setDhcpServerGroupId] = useState<string | null>(
    null,
  );
  // VRF / BGP annotation — pure metadata, parity with EditSpaceModal so
  // operators don't have to round-trip through Edit just to set their
  // routing context on a freshly-created space. Lives on its own tab
  // so most homelab operators can ignore it without scrolling past it.
  const [vrfId, setVrfId] = useState<string | null>(null);
  const [asnId, setAsnId] = useState<string | null>(null);
  const [customerId, setCustomerId] = useState<string | null>(null);
  const [tagRows, setTagRows] = useState<TagRow[]>([]);
  const dhcpOn = useModuleOn("core.dhcp");
  // #2135 — the DNS tab is hidden while core.dns is off; a tab left
  // selected (the default, for a space) falls back to one that exists.
  const dnsOn = useModuleOn("core.dns");
  const [tabChoice, setTab] = useState<"dns" | "dhcp" | "networking">("dns");
  const tab =
    tabChoice === "dns" && !dnsOn
      ? dhcpOn
        ? "dhcp"
        : "networking"
      : tabChoice;

  const mutation = useMutation({
    mutationFn: () => {
      return ipamApi.createSpace({
        name,
        description,
        is_default: false,
        color,
        dns_group_ids: dnsGroupIds,
        dns_zone_id: dnsZoneId,
        dns_additional_zone_ids: dnsAdditionalZoneIds,
        dhcp_server_group_id: dhcpServerGroupId,
        vrf_id: vrfId,
        asn_id: asnId,
        customer_id: customerId,
        tags: tagRowsToRecord(tagRows),
      });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["spaces"] });
      onClose();
    },
  });
  return (
    <Modal title="New IP Space" onClose={onClose} wide>
      {/* Identity fields stay pinned above the tab strip so the operator
          always sees what they're working on as they click through DNS /
          DHCP / Networking configuration. */}
      <div className="space-y-3 pb-4">
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Corporate"
            autoFocus
          />
        </Field>
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional"
          />
        </Field>
        <Field label="Color">
          <SwatchPicker value={color} onChange={setColor} />
        </Field>
        <TagsField rows={tagRows} onChange={setTagRows} />
      </div>

      <ModalTabs
        tabs={[
          ...(dnsOn ? [{ key: "dns" as const, label: "DNS" }] : []),
          ...(dhcpOn ? [{ key: "dhcp" as const, label: "DHCP" }] : []),
          { key: "networking", label: "Networking" },
        ]}
        active={tab}
        onChange={setTab}
      />

      {tab === "dns" && (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">
            DNS settings here cascade down to every block and subnet that keeps{" "}
            <code>dns_inherit_settings</code> enabled (the default).
          </p>
          <DnsSettingsSection
            inherit={false}
            hideInheritToggle
            groupIds={dnsGroupIds}
            zoneId={dnsZoneId}
            additionalZoneIds={dnsAdditionalZoneIds}
            onInheritChange={() => {}}
            onGroupIdsChange={setDnsGroupIds}
            onZoneIdChange={setDnsZoneId}
            onAdditionalZoneIdsChange={setDnsAdditionalZoneIds}
          />
        </div>
      )}

      {tab === "dhcp" && (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">
            DHCP server group here cascades down to scopes carved out from
            blocks / subnets that inherit.
          </p>
          <DhcpSettingsSection
            inherit={false}
            hideInheritToggle
            serverGroupId={dhcpServerGroupId}
            onInheritChange={() => {}}
            onServerGroupIdChange={setDhcpServerGroupId}
          />
        </div>
      )}

      {tab === "networking" && (
        <div className="space-y-4">
          <p className="text-xs text-muted-foreground">
            Pure annotation — address allocation does not consult these fields.
            Different VRFs with overlapping IPs already work via separate
            IPSpace rows.
          </p>
          <Field label="VRF">
            <VrfPicker className={inputCls} value={vrfId} onChange={setVrfId} />
            {/* The VRFs page reads the same list the picker may not (#3451). */}
            {canReadVrfs && !tenantUser && (
              <p className="mt-1 text-[11px] text-muted-foreground">
                Manage VRFs (RD + import / export RTs) under{" "}
                <a
                  href="/network/vrfs"
                  className="underline hover:text-foreground"
                >
                  Network → VRFs
                </a>
                .
              </p>
            )}
          </Field>
          <Field label="Origin ASN (BGP)">
            <AsnPicker className={inputCls} value={asnId} onChange={setAsnId} />
          </Field>
          {own.customer && (
            <Field label="Customer" hint="Logical owner of this space.">
              <CustomerPicker
                className={inputCls}
                value={customerId}
                onChange={setCustomerId}
              />
            </Field>
          )}
        </div>
      )}

      {mutation.isError && (
        <p role="alert" className="mt-4 text-sm text-destructive">
          {formatDialogError(mutation.error, "Failed to create IP space")}
        </p>
      )}

      <div className="mt-6 flex justify-end gap-2 border-t pt-3">
        <button
          onClick={onClose}
          className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
        >
          Cancel
        </button>
        <button
          onClick={() => mutation.mutate()}
          disabled={!name || mutation.isPending}
          className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
        >
          {mutation.isPending ? "Creating…" : "Create"}
        </button>
      </div>
    </Modal>
  );
}

/** A tenant user's DNS or DHCP settings (#6027): no group or zone can be read
 *  or named, but the server takes the inherit flag, so that box stays. */
function TenantInheritOnly({
  title,
  what,
  inherit,
  onInheritChange,
  holdsOwn,
}: {
  title: string;
  what: string;
  inherit: boolean;
  /** Absent where there is no parent to inherit from (an IP space). */
  onInheritChange?: (v: boolean) => void;
  holdsOwn: boolean;
}) {
  if (!onInheritChange) return <TenantRefusedNote what={what} />;
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-medium">{title}</span>
        <label className="flex items-center gap-1.5 text-xs cursor-pointer select-none">
          <input
            type="checkbox"
            checked={inherit}
            onChange={(e) => onInheritChange(e.target.checked)}
            className="h-3.5 w-3.5"
          />
          Inherit from parent
        </label>
      </div>
      <TenantRefusedNote what={what} />
      {holdsOwn && (
        <p className="text-xs text-muted-foreground">
          Saving with the box ticked clears what is set here, and a tenant user
          cannot set it again.
        </p>
      )}
    </div>
  );
}

// ─── DNS Settings Section (reused in block & subnet modals) ──────────────────

/**
 * Shows DNS group / zone assignment with an "Inherit from parent" toggle.
 * When inheriting the fields are grayed out showing what would be inherited.
 * parentBlockId: pass the parent block's id to fetch effective inherited values.
 */
function DnsSettingsSection({
  inherit,
  groupIds,
  zoneId,
  additionalZoneIds,
  onInheritChange,
  onGroupIdsChange,
  onZoneIdChange,
  onAdditionalZoneIdsChange,
  parentBlockId,
  fallbackSpaceId,
  hideInheritToggle,
  subnetId,
}: {
  inherit: boolean;
  groupIds: string[];
  zoneId: string | null;
  additionalZoneIds: string[];
  onInheritChange: (v: boolean) => void;
  onGroupIdsChange: (v: string[]) => void;
  onZoneIdChange: (v: string | null) => void;
  onAdditionalZoneIdsChange: (v: string[]) => void;
  parentBlockId?: string | null;
  fallbackSpaceId?: string | null;
  hideInheritToggle?: boolean;
  /** Set when editing an existing subnet: a writer of it who cannot read
   *  zones type-wide is offered the zones it may write there (#5006). */
  subnetId?: string | null;
}) {
  const dnsGroupSelectId = useId();
  const primaryZoneSelectId = useId();
  // #1068 — mirror of the DHCP gate below; DNS can be switched off too.
  const { enabled: dnsFeature, ready: dnsFeatureReady } = useFeatureModules();
  // The group, zone and effective-DNS reads refuse every tenant user, and so
  // does a save that names one, so they get a note in place of the controls.
  const tenantUser = useTenantUser();
  const dnsOn = dnsFeatureReady && dnsFeature("core.dns") && !tenantUser;
  // The group list takes read on "dns_group" and a group's zone list read on
  // "dns_zone"; the IPAM Editor holds neither. Without them neither is asked
  // (#3466), and a stored group or zone reads as linked, never as "No groups
  // configured." or a raw id.
  const { can, unanswered } = usePermissions();
  const canReadGroups = can("read", "dns_group");
  const canReadZones = can("read", "dns_zone");
  // A subnet-scoped writer cannot read the group's zone list (#4854); the
  // subnet's writable-zones read serves it, so the zone query runs for it too
  // (#5006). The server still decides which zones come back.
  const subnetWriter = !!subnetId && can("write", "subnet", subnetId);
  const canListZones = canReadZones || subnetWriter;
  const { data: allGroups = [], error: allGroupsError } = useQuery({
    queryKey: ["dns-groups"],
    queryFn: dnsApi.listGroups,
    enabled: dnsOn && canReadGroups,
    // Re-read on open: the dialog's row is read fresh, and a group or zone
    // another client made since a cached list was taken would be missing
    // from the options, so the select showed None (#4311).
    staleTime: 0,
    refetchOnMount: "always",
  });

  // Fetch effective inherited DNS from parent block (if provided)
  const { data: blockDns, error: blockDnsError } = useQuery({
    queryKey: ["effective-dns-block", parentBlockId],
    queryFn: () => ipamApi.getEffectiveBlockDns(parentBlockId!),
    enabled: !tenantUser && !!parentBlockId,
    staleTime: 30_000,
  });

  // Fallback: fetch space-level DNS when no parent block (top-level block creation)
  const { data: spaceDns, error: spaceDnsError } = useQuery({
    queryKey: ["effective-dns-space", fallbackSpaceId],
    queryFn: () => ipamApi.getEffectiveSpaceDns(fallbackSpaceId!),
    enabled: !tenantUser && !parentBlockId && !!fallbackSpaceId,
    staleTime: 30_000,
  });

  const effectiveDns = blockDns ?? spaceDns ?? null;
  // A scoped grant may not read the parent's effective settings (#4186): the
  // refusal is not "nothing configured", so say the parent is not visible.
  const parentUnreadable =
    effectiveDns == null &&
    isRefused(parentBlockId ? blockDnsError : spaceDnsError);

  // The group IDs to drive zone loading (own or inherited depending on mode)
  const activeGroupIds = inherit
    ? (effectiveDns?.dns_group_ids ?? [])
    : groupIds;

  const zoneQueries = useQueries({
    queries: (activeGroupIds as string[]).map((gId: string) => ({
      queryKey: ["dns-zones", gId, subnetWriter ? subnetId : null],
      queryFn: () =>
        subnetWriter
          ? dnsApi.listZones(gId, undefined, subnetId!)
          : dnsApi.listZones(gId),
      staleTime: 0,
      refetchOnMount: "always" as const,
      // Needs its own gate, unlike the dashboard's: these ids come from
      // the inherited block/space settings, not from the dns-groups query
      // that the module gate empties.
      enabled: dnsOn && canListZones,
    })),
  });
  const allAvailableZones: DNSZone[] = zoneQueries.flatMap(
    (q: { data?: DNSZone[] }) => q.data ?? [],
  );
  // Exclude reverse-lookup zones (under in-addr.arpa / ip6.arpa, by label —
  // not a name that merely contains "arpa", #2472) from primary/additional pickers
  const availableZones = allAvailableZones.filter(
    (z) => zoneKindForName(z.name) !== "reverse",
  );
  const zoneLabel = useZoneLabeler(availableZones);

  // Displayed values when inheriting
  const displayGroupIds = inherit
    ? (effectiveDns?.dns_group_ids ?? [])
    : groupIds;
  const displayZoneId = inherit ? (effectiveDns?.dns_zone_id ?? null) : zoneId;
  const displayAdditionalIds = inherit
    ? (effectiveDns?.dns_additional_zone_ids ?? [])
    : additionalZoneIds;

  const inheritedFrom = effectiveDns?.inherited_from_block_id
    ? "a parent block"
    : null;

  if (tenantUser)
    return (
      <TenantInheritOnly
        title="DNS Settings"
        what="DNS groups and zones are"
        inherit={inherit}
        onInheritChange={hideInheritToggle ? undefined : onInheritChange}
        holdsOwn={
          groupIds.length > 0 || !!zoneId || additionalZoneIds.length > 0
        }
      />
    );

  return (
    <div className="space-y-2">
      {!hideInheritToggle && (
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5">
            <Globe2 className="h-3.5 w-3.5 text-muted-foreground" />
            <span className="text-xs font-medium">DNS Settings</span>
          </div>
          <label className="flex items-center gap-1.5 text-xs cursor-pointer select-none">
            <input
              type="checkbox"
              checked={inherit}
              onChange={(e) => onInheritChange(e.target.checked)}
              className="h-3.5 w-3.5"
            />
            Inherit from parent
          </label>
        </div>
      )}

      {inherit && (
        <p className="text-xs text-muted-foreground italic">
          {effectiveDns &&
          (effectiveDns.dns_group_ids.length > 0 || effectiveDns.dns_zone_id)
            ? `Inheriting from ${inheritedFrom ?? "parent"}: ${effectiveDns.dns_group_ids.length} group(s), zone: ${effectiveDns.dns_zone_id ? (availableZones.find((z) => z.id === effectiveDns.dns_zone_id)?.name ?? (canReadZones ? effectiveDns.dns_zone_id : unanswered ? "linked, checking permissions" : "linked, not shown")) : "none"}`
            : parentUnreadable
              ? "The parent's DNS settings are not visible to your role."
              : "No DNS settings configured in parent chain."}
        </p>
      )}

      <fieldset disabled={inherit} className="space-y-2 disabled:opacity-50">
        {/* DNS Server Group — single-select dropdown to match the DHCP
            picker visually. The API still stores a list for backwards
            compatibility; we round-trip through a single-element array. */}
        <div>
          <label
            htmlFor={dnsGroupSelectId}
            className="mb-1 block text-xs text-muted-foreground"
          >
            DNS Server Group
          </label>
          {!canReadGroups ? (
            // Disabled, so the form keeps the stored group (never a clear).
            <select
              id={dnsGroupSelectId}
              value={displayGroupIds[0] ? "linked" : ""}
              disabled
              title={
                unanswered ??
                "Your role cannot read DNS server groups, so this cannot be changed here."
              }
              className={`${inputCls} w-full`}
            >
              <option value="">{"\u2014 None \u2014"}</option>
              {displayGroupIds[0] && (
                <option value="linked">
                  {unanswered ?? "Linked (not visible to your role)"}
                </option>
              )}
            </select>
          ) : allGroups.length === 0 ? (
            <p className="text-xs text-muted-foreground italic">
              <ListEmpty error={allGroupsError} what="the DNS server groups">
                No groups configured.
              </ListEmpty>
            </p>
          ) : (
            <select
              id={dnsGroupSelectId}
              value={displayGroupIds[0] ?? ""}
              onChange={(e) => {
                if (inherit) return;
                const id = e.target.value;
                // Switching groups invalidates zone picks from the old
                // group — clear primary and additional zones.
                onGroupIdsChange(id ? [id] : []);
                onZoneIdChange(null);
                onAdditionalZoneIdsChange([]);
              }}
              className={`${inputCls} w-full`}
            >
              <option value="">— None —</option>
              {allGroups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          )}
        </div>

        {/* A stored zone the user may not read: said, not dropped. */}
        {!canReadZones &&
          displayZoneId &&
          !availableZones.some((z) => z.id === displayZoneId) && (
            <div>
              <label
                htmlFor={primaryZoneSelectId}
                className="mb-1 block text-xs text-muted-foreground"
              >
                Primary Zone
              </label>
              <select
                id={primaryZoneSelectId}
                value="linked"
                disabled
                title={
                  unanswered ??
                  "Your role cannot read DNS zones, so this cannot be changed here."
                }
                className={`${inputCls} w-full`}
              >
                <option value="linked">
                  {unanswered ?? "Linked (not visible to your role)"}
                </option>
              </select>
            </div>
          )}
        {!canReadZones &&
          availableZones.length === 0 &&
          !inherit &&
          displayAdditionalIds.length > 0 && (
            <p
              className="text-xs text-muted-foreground"
              title={
                unanswered ??
                "Your role cannot read DNS zones, so these cannot be changed here."
              }
            >
              Additional Zones: {displayAdditionalIds.length} linked (
              {unanswered ?? "not visible to your role"})
            </p>
          )}

        {/* Primary Zone */}
        {availableZones.length > 0 && (
          <div>
            <label
              htmlFor={primaryZoneSelectId}
              className="mb-1 block text-xs text-muted-foreground"
            >
              Primary Zone
            </label>
            <select
              id={primaryZoneSelectId}
              value={displayZoneId ?? ""}
              onChange={(e) =>
                !inherit && onZoneIdChange(e.target.value || null)
              }
              className={`${inputCls} w-full`}
            >
              <option value="">— None —</option>
              {availableZones.map((z) => (
                <option key={z.id} value={z.id}>
                  {zoneLabel(z)}
                </option>
              ))}
            </select>
          </div>
        )}

        {/* Additional Zones — collapsed by default. The dual-listbox is
            bulky so we hide it behind a <details> expander; most users
            don't need to override the primary zone's sibling zones. When
            inheriting we skip it entirely. */}
        {availableZones.length > 0 && !inherit && (
          <details className="group rounded-md border border-primary/40 bg-primary/[0.03]">
            <summary className="flex cursor-pointer select-none items-center justify-between gap-2 rounded-md px-2 py-1.5 text-xs font-medium text-foreground hover:bg-primary/10 [&::-webkit-details-marker]:hidden">
              <span className="flex items-center gap-1.5">
                <svg
                  className="h-3.5 w-3.5 shrink-0 text-primary transition-transform group-open:rotate-90"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2.5"
                  viewBox="0 0 24 24"
                >
                  <path
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    d="M9 5l7 7-7 7"
                  />
                </svg>
                <span>Additional Zones</span>
              </span>
              <span className="rounded bg-primary/15 px-1.5 py-0.5 text-[10px] font-medium text-primary">
                {displayAdditionalIds.length} selected
              </span>
            </summary>
            <div className="border-t border-primary/20 px-2 py-2">
              <AdditionalZonesPicker
                allZones={availableZones.filter((z) => z.id !== displayZoneId)}
                selectedIds={displayAdditionalIds}
                onChange={(ids) => onAdditionalZoneIdsChange(ids)}
                disabled={false}
              />
            </div>
          </details>
        )}
      </fieldset>
    </div>
  );
}

// ─── DHCP Settings Section (reused in space/block/subnet modals) ────────────

/**
 * Parallels DnsSettingsSection for DHCP. Picks a single server group that
 * cascades down the IPAM hierarchy. When ``inherit`` is true the dropdown
 * shows the effective group from the parent chain and is disabled. The
 * space variant skips the inherit toggle (the space is the root).
 */
function DhcpSettingsSection({
  inherit,
  serverGroupId,
  onInheritChange,
  onServerGroupIdChange,
  parentBlockId,
  fallbackSpaceId,
  hideInheritToggle,
}: {
  inherit: boolean;
  serverGroupId: string | null;
  onInheritChange: (v: boolean) => void;
  onServerGroupIdChange: (v: string | null) => void;
  parentBlockId?: string | null;
  fallbackSpaceId?: string | null;
  hideInheritToggle?: boolean;
}) {
  const dhcpGroupSelectId = useId();
  // #1068 — DHCP can be switched off wholesale; these reads 404 then.
  // ``ready`` matters: ``enabled`` answers true while the module set is
  // still loading, so without it each of these fires once on a hard
  // reload before the real state is known.
  const { enabled: dhcpFeature, ready: dhcpFeatureReady } = useFeatureModules();
  // As in DnsSettingsSection: every read here refuses a tenant user (#6027).
  const tenantUser = useTenantUser();
  const dhcpOn = dhcpFeatureReady && dhcpFeature("core.dhcp") && !tenantUser;
  // The server group list takes read on "dhcp_server", which the IPAM Editor
  // lacks: not asked without it (#3466), and a stored group reads as linked,
  // never as "No DHCP server groups configured.".
  const dhcpPerms = usePermissions();
  const canReadGroups = dhcpPerms.can("read", "dhcp_server");
  const { data: allGroups = [], error: allGroupsError } = useQuery({
    queryKey: ["dhcp-groups"],
    queryFn: () => dhcpApi.listGroups(),
    staleTime: 0,
    refetchOnMount: "always",
    enabled: dhcpOn && canReadGroups,
  });

  const { data: blockDhcp, error: blockDhcpError } = useQuery({
    queryKey: ["effective-dhcp-block", parentBlockId],
    queryFn: () => ipamApi.getEffectiveBlockDhcp(parentBlockId!),
    enabled: dhcpOn && !!parentBlockId,
    staleTime: 30_000,
  });
  const { data: spaceDhcp, error: spaceDhcpError } = useQuery({
    queryKey: ["effective-dhcp-space", fallbackSpaceId],
    queryFn: () => ipamApi.getEffectiveSpaceDhcp(fallbackSpaceId!),
    enabled: dhcpOn && !parentBlockId && !!fallbackSpaceId,
    staleTime: 30_000,
  });
  const effectiveDhcp = blockDhcp ?? spaceDhcp ?? null;
  // See DnsSettingsSection (#4186): a refused parent read is not "none".
  const parentUnreadable =
    effectiveDhcp == null &&
    isRefused(parentBlockId ? blockDhcpError : spaceDhcpError);

  const displayGroupId = inherit
    ? (effectiveDhcp?.dhcp_server_group_id ?? null)
    : serverGroupId;
  const displayGroup = allGroups.find((g) => g.id === displayGroupId);

  const inheritedFrom = effectiveDhcp?.inherited_from_block_id
    ? "a parent block"
    : effectiveDhcp?.inherited_from_space
      ? "the space"
      : null;

  if (tenantUser)
    return (
      <TenantInheritOnly
        title="DHCP Settings"
        what="DHCP server groups are"
        inherit={inherit}
        onInheritChange={hideInheritToggle ? undefined : onInheritChange}
        holdsOwn={!!serverGroupId}
      />
    );

  return (
    <div className="space-y-2">
      {!hideInheritToggle && (
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5">
            <Network className="h-3.5 w-3.5 text-muted-foreground" />
            <span className="text-xs font-medium">DHCP Settings</span>
          </div>
          <label className="flex items-center gap-1.5 text-xs cursor-pointer select-none">
            <input
              type="checkbox"
              checked={inherit}
              onChange={(e) => onInheritChange(e.target.checked)}
              className="h-3.5 w-3.5"
            />
            Inherit from parent
          </label>
        </div>
      )}

      {inherit && (
        <p className="text-xs text-muted-foreground italic">
          {effectiveDhcp?.dhcp_server_group_id
            ? canReadGroups
              ? `Inheriting from ${inheritedFrom ?? "parent"}: group "${displayGroup?.name ?? "unknown"}".`
              : `Inheriting from ${inheritedFrom ?? "parent"}: a group (${dhcpPerms.unanswered ?? "not visible to your role"}).`
            : parentUnreadable
              ? "The parent's DHCP settings are not visible to your role."
              : "No DHCP group configured in parent chain."}
        </p>
      )}

      <fieldset disabled={inherit} className="space-y-2 disabled:opacity-50">
        <div>
          <label
            htmlFor={dhcpGroupSelectId}
            className="mb-1 block text-xs text-muted-foreground"
          >
            DHCP Server Group
          </label>
          {!canReadGroups ? (
            // Disabled, so the form keeps the stored group (never a clear).
            <select
              id={dhcpGroupSelectId}
              value={displayGroupId ? "linked" : ""}
              disabled
              title={
                dhcpPerms.unanswered ??
                "Your role cannot read DHCP server groups, so this cannot be changed here."
              }
              className={`${inputCls} w-full`}
            >
              <option value="">{"\u2014 None \u2014"}</option>
              {displayGroupId && (
                <option value="linked">
                  {dhcpPerms.unanswered ?? "Linked (not visible to your role)"}
                </option>
              )}
            </select>
          ) : allGroups.length === 0 ? (
            <p className="text-xs text-muted-foreground italic">
              <ListEmpty error={allGroupsError} what="the DHCP server groups">
                No DHCP server groups configured.
              </ListEmpty>
            </p>
          ) : (
            <select
              id={dhcpGroupSelectId}
              value={displayGroupId ?? ""}
              onChange={(e) =>
                !inherit && onServerGroupIdChange(e.target.value || null)
              }
              className={`${inputCls} w-full`}
            >
              <option value="">— None —</option>
              {allGroups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          )}
        </div>
      </fieldset>
    </div>
  );
}

/**
 * DDNS — dynamic DNS from DHCP leases. Subnet-only setting (unlike DNS /
 * DHCP which inherit through space → block → subnet). Four knobs:
 *
 *   ``enabled``       — master toggle. When off, leases on this subnet
 *                       don't publish A/AAAA/PTR regardless of policy.
 *   ``policy``        — ``client_provided`` | ``client_or_generated`` |
 *                       ``always_generate`` | ``disabled`` — governs
 *                       how the DDNS service picks a hostname when the
 *                       lease's client hostname is missing / unwanted.
 *   ``domainOverride`` — optional different zone for DDNS writes.
 *   ``ttl``            — optional TTL override for auto-generated records.
 *
 * The preview row shows what hostname the ``always_generate`` path
 * would produce for the subnet's first usable IP, so the operator can
 * sanity-check the pattern before enabling.
 */
type DdnsPolicy =
  | "client_provided"
  | "client_or_generated"
  | "always_generate"
  | "disabled";

/**
 * Device profiling — auto-nmap on new DHCP leases. Subnet-only setting
 * (Phase 1: no inheritance). Three knobs:
 *
 *   ``enabled``       — master toggle. Default off because nmap is loud:
 *                       corporate IDS will flag the SpatiumDDI host as a
 *                       port-scanner once enabled.
 *   ``preset``        — nmap preset key. ``service_and_os`` is the
 *                       default: services + OS fingerprint in one pass
 *                       (``-T4 -sV -O --version-light``), without the
 *                       heavyweight ``-A`` aggressive scripts.
 *   ``refreshDays``   — dedupe window. The same IP won't re-scan within
 *                       this many days of its last successful profile.
 *                       Wi-Fi clients churning leases on roam events
 *                       won't fire-hose nmap.
 */
type AutoProfilePreset =
  | "quick"
  | "service_version"
  | "os_fingerprint"
  | "service_and_os"
  | "default_scripts"
  | "udp_top1000"
  | "aggressive";

function ProfilingSettingsSection({
  enabled,
  preset,
  refreshDays,
  onEnabledChange,
  onPresetChange,
  onRefreshDaysChange,
  stored,
}: {
  /** What the subnet holds now; absent for a new one. A tenant user may keep
   *  or clear profiling, not turn it on or up (#6027). */
  stored?: { enabled: boolean; refreshDays: number };
  enabled: boolean;
  preset: AutoProfilePreset;
  refreshDays: number;
  onEnabledChange: (v: boolean) => void;
  onPresetChange: (v: AutoProfilePreset) => void;
  onRefreshDaysChange: (v: number) => void;
}) {
  const disabled = !enabled;
  const tenantRefusal = useTenantRefusal();
  const refusal = stored?.enabled ? null : tenantRefusal;
  const held = stored?.enabled ? tenantRefusal : null;
  const refusalId = useId();
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-1.5">
          <Network className="h-3.5 w-3.5 text-muted-foreground" />
          <span className="text-xs font-medium">
            Device profiling (auto-nmap on new DHCP lease)
          </span>
        </div>
        <label className="flex items-center gap-1.5 text-xs cursor-pointer select-none">
          <input
            type="checkbox"
            checked={enabled}
            disabled={!!refusal}
            title={refusal ?? undefined}
            aria-describedby={refusal ? refusalId : undefined}
            onChange={(e) => onEnabledChange(e.target.checked)}
            className="h-3.5 w-3.5"
          />
          Enabled
        </label>
      </div>
      {refusal && (
        <p id={refusalId} className="text-xs text-muted-foreground">
          {refusal}
        </p>
      )}
      {!enabled && (
        <p className="text-xs text-muted-foreground italic">
          When enabled, a fresh DHCP lease in this subnet kicks off an nmap scan
          to fingerprint the device. Loud — corporate IDS will see the
          SpatiumDDI host as a port-scanner. Authorise the source first.
        </p>
      )}
      {enabled && (
        <div className="space-y-2 pl-5 border-l-2 border-muted">
          <label className="block text-xs">
            <span className="block text-muted-foreground mb-0.5">
              Scan preset
            </span>
            <select
              value={preset}
              onChange={(e) =>
                onPresetChange(e.target.value as AutoProfilePreset)
              }
              disabled={disabled || !!held}
              title={held ?? undefined}
              className="w-full rounded-md border bg-background px-2 py-1 text-sm disabled:opacity-60"
            >
              <option value="service_and_os">
                service_and_os — services + OS guess (default)
              </option>
              <option value="quick">
                quick — top 1000 TCP ports, no banner
              </option>
              <option value="service_version">
                service_version — top 1000 ports + service banners
              </option>
              <option value="os_fingerprint">
                os_fingerprint — TCP stack OS guess only
              </option>
              <option value="default_scripts">
                default_scripts — NSE -sC checks
              </option>
              <option value="udp_top1000">
                udp_top1000 — UDP top 1000 ports
              </option>
              <option value="aggressive">
                aggressive — -A (loud, slow, full)
              </option>
            </select>
          </label>
          <label className="block text-xs">
            <span className="block text-muted-foreground mb-0.5">
              Refresh window (days)
            </span>
            <input
              type="number"
              min={held ? stored?.refreshDays : 1}
              max={365}
              value={refreshDays}
              onChange={(e) => {
                const v = e.target.value.trim();
                if (!v) return;
                const n = parseInt(v, 10);
                if (!isNaN(n)) onRefreshDaysChange(n);
              }}
              disabled={disabled}
              className="w-full rounded-md border bg-background px-2 py-1 text-sm disabled:opacity-60"
            />
            <span className="mt-0.5 block text-[11px] text-muted-foreground">
              Same (IP, MAC) pair won't re-scan within this many days. 30 is a
              sane default — Wi-Fi roam churn won't re-trigger.
            </span>
            {held && (
              <span className="mt-0.5 block text-[11px] text-muted-foreground">
                A tenant user cannot change the preset or shorten this window.
              </span>
            )}
          </label>
        </div>
      )}
    </div>
  );
}

/**
 * IP discovery (issue #23) — opt-in scheduled ping/ARP sweep. Mirrors
 * the profiling section's shape. Default-off + per-subnet because a
 * sweep only makes sense for subnets the worker can reach, and
 * unsolicited probes can trip an IDS. The sweep stamps last-seen on
 * existing rows and inserts ``discovered`` rows for live IPs not yet
 * in IPAM (locked rows + dynamic DHCP pools are never clobbered).
 */
function DiscoverySettingsSection({
  enabled,
  storedEnabled = false,
  storedIntervalMinutes,
  intervalMinutes,
  onEnabledChange,
  onIntervalChange,
}: {
  enabled: boolean;
  /** What the subnet holds now. A tenant user may keep or clear it, but not
   *  turn it on (#6027). */
  storedEnabled?: boolean;
  storedIntervalMinutes?: number;
  intervalMinutes: number;
  onEnabledChange: (v: boolean) => void;
  onIntervalChange: (v: number) => void;
}) {
  const tenantRefusal = useTenantRefusal();
  const refusal = storedEnabled ? null : tenantRefusal;
  const held = storedEnabled ? tenantRefusal : null;
  const refusalId = useId();
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-1.5">
          <Radar className="h-3.5 w-3.5 text-muted-foreground" />
          <span className="text-xs font-medium">
            IP discovery (scheduled ping / ARP sweep)
          </span>
        </div>
        <label className="flex items-center gap-1.5 text-xs cursor-pointer select-none">
          <input
            type="checkbox"
            checked={enabled}
            disabled={!!refusal}
            title={refusal ?? undefined}
            aria-describedby={refusal ? refusalId : undefined}
            onChange={(e) => onEnabledChange(e.target.checked)}
            className="h-3.5 w-3.5"
          />
          Enabled
        </label>
      </div>
      {refusal && (
        <p id={refusalId} className="text-xs text-muted-foreground">
          {refusal}
        </p>
      )}
      {!enabled && (
        <p className="text-xs text-muted-foreground italic">
          When enabled, SpatiumDDI periodically pings this subnet (and reads the
          worker's ARP table), stamping last-seen on tracked IPs and flagging
          live-but-untracked IPs as <code>discovered</code>. Only useful for
          subnets the worker can route to.
        </p>
      )}
      {enabled && (
        <div className="space-y-2 pl-5 border-l-2 border-muted">
          <label className="block text-xs">
            <span className="block text-muted-foreground mb-0.5">
              Sweep interval (minutes)
            </span>
            <input
              type="number"
              min={held ? storedIntervalMinutes : 5}
              max={10080}
              value={intervalMinutes}
              onChange={(e) => {
                const v = e.target.value.trim();
                if (!v) return;
                const n = parseInt(v, 10);
                if (!isNaN(n)) onIntervalChange(n);
              }}
              className="w-full rounded-md border bg-background px-2 py-1 text-sm"
            />
            <span className="mt-0.5 block text-[11px] text-muted-foreground">
              How often to sweep. 360 (6h) is a sane default; 5-minute floor.
              Subnets larger than a /20 are skipped (too big to sweep safely).
            </span>
            {held && (
              <span className="mt-0.5 block text-[11px] text-muted-foreground">
                A tenant user cannot make the sweep run more often.
              </span>
            )}
          </label>
        </div>
      )}
    </div>
  );
}

/**
 * Fragile-device probe suppression (issue #722).
 *
 * Medical- and OT-device vendors instruct sites not to scan their
 * VLANs, and fragile IP stacks genuinely fault under a sweep. This
 * flag is what an operator sets to say so, and it suppresses every
 * active probe SpatiumDDI can originate against the scope.
 *
 * Used at all three levels of the hierarchy (space / block / subnet),
 * so the copy is deliberately level-agnostic and the caller passes
 * ``inherited`` when an ancestor is already suppressing — clearing the
 * local checkbox in that case changes nothing, and the UI has to say
 * so rather than let an operator think they re-enabled probing.
 */
function DoNotProbeSection({
  enabled,
  reason,
  onEnabledChange,
  onReasonChange,
  inherited,
  inheritedFrom,
}: {
  enabled: boolean;
  reason: string;
  onEnabledChange: (v: boolean) => void;
  onReasonChange: (v: string) => void;
  inherited?: boolean;
  inheritedFrom?: string | null;
}) {
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-1.5">
          <ShieldAlert className="h-3.5 w-3.5 text-muted-foreground" />
          <span className="text-xs font-medium">
            Do not probe (fragile devices)
          </span>
        </div>
        <label className="flex cursor-pointer select-none items-center gap-1.5 text-xs">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => onEnabledChange(e.target.checked)}
            className="h-3.5 w-3.5"
          />
          Suppress probes
        </label>
      </div>
      {inherited && (
        <p className="rounded-md border border-amber-500/30 bg-amber-500/5 px-2 py-1.5 text-[11px] text-amber-700 dark:text-amber-400">
          Already suppressed by {inheritedFrom ?? "a parent scope"}. The flag
          ORs down the hierarchy, so clearing it here will not re-enable probing
          — clear it on the parent instead.
        </p>
      )}
      <p className="text-xs italic text-muted-foreground">
        Suppresses every active probe SpatiumDDI originates against this scope:
        the scheduled discovery sweep, nmap (including auto-profile on DHCP
        lease), and the ping / traceroute / port-test tools. Passive collection
        (packet capture, DHCP fingerprinting, ARP reads) is unaffected — it was
        never the hazard. A superadmin can override per request, and every
        override is audited.
      </p>
      {enabled && (
        <label className="block space-y-1 border-l-2 border-muted pl-5 text-xs">
          <span className="block text-muted-foreground">
            Reason (quoted back in every refusal)
          </span>
          <input
            value={reason}
            onChange={(e) => onReasonChange(e.target.value)}
            placeholder="e.g. Alaris infusion pumps — vendor bulletin VB-2024-11 forbids scanning"
            className="w-full rounded-md border bg-background px-2 py-1 text-sm"
          />
          <span className="block text-[11px] text-muted-foreground">
            Worth filling in: a refusal that just says &ldquo;marked
            do-not-probe&rdquo; is the kind an operator overrides without
            thinking.
          </span>
        </label>
      )}
    </div>
  );
}

/**
 * Compliance classification — first-class boolean flags on the
 * subnet for PCI / HIPAA / internet-facing scope. Used by the
 * Compliance dashboard at /admin/compliance to answer auditor
 * queries ("show me every PCI subnet") with indexed predicates
 * rather than freeform-tag scans. Subnet-level only, no
 * inheritance — a parent block being PCI-scope doesn't
 * automatically tag its children. Operators tag deliberately.
 */
function ClassificationSection({
  pciScope,
  hipaaScope,
  internetFacing,
  decomDate,
  onPciChange,
  onHipaaChange,
  onInternetFacingChange,
  onDecomDateChange,
}: {
  pciScope: boolean;
  hipaaScope: boolean;
  internetFacing: boolean;
  // Planned decommission date (issue #46). Empty string = no scheduled
  // decom (sent to the API as null on submit).
  decomDate: string;
  onPciChange: (v: boolean) => void;
  onHipaaChange: (v: boolean) => void;
  onInternetFacingChange: (v: boolean) => void;
  onDecomDateChange: (v: string) => void;
}) {
  return (
    <div className="space-y-2">
      <div className="flex items-center gap-1.5">
        <ShieldCheck className="h-3.5 w-3.5 text-muted-foreground" />
        <span className="text-xs font-medium">Compliance classification</span>
      </div>
      <p className="text-[11px] text-muted-foreground">
        First-class scope flags surfaced on the Compliance dashboard. Indexed
        for auditor queries.
      </p>
      <div className="space-y-1.5 pl-5 border-l-2 border-muted">
        <label className="flex items-center gap-2 text-xs cursor-pointer select-none">
          <input
            type="checkbox"
            checked={pciScope}
            onChange={(e) => onPciChange(e.target.checked)}
            className="h-3.5 w-3.5"
          />
          <span>
            <span className="font-medium">PCI scope</span>
            <span className="text-muted-foreground">
              {" "}
              — handles cardholder data
            </span>
          </span>
        </label>
        <label className="flex items-center gap-2 text-xs cursor-pointer select-none">
          <input
            type="checkbox"
            checked={hipaaScope}
            onChange={(e) => onHipaaChange(e.target.checked)}
            className="h-3.5 w-3.5"
          />
          <span>
            <span className="font-medium">HIPAA scope</span>
            <span className="text-muted-foreground"> — handles ePHI</span>
          </span>
        </label>
        <label className="flex items-center gap-2 text-xs cursor-pointer select-none">
          <input
            type="checkbox"
            checked={internetFacing}
            onChange={(e) => onInternetFacingChange(e.target.checked)}
            className="h-3.5 w-3.5"
          />
          <span>
            <span className="font-medium">Internet-facing</span>
            <span className="text-muted-foreground">
              {" "}
              — directly reachable from the public internet
            </span>
          </span>
        </label>
        <div className="space-y-1 pt-1">
          <label
            htmlFor="ipampage-field"
            className="flex items-center gap-2 text-xs"
          >
            <span className="font-medium">Decommission date</span>
          </label>
          <div className="flex items-center gap-2">
            <input
              id="ipampage-field"
              type="date"
              value={decomDate}
              onChange={(e) => onDecomDateChange(e.target.value)}
              className="rounded-md border bg-background px-2 py-1 text-xs"
            />
            {decomDate && (
              <button
                type="button"
                onClick={() => onDecomDateChange("")}
                className="text-[11px] text-muted-foreground hover:text-foreground"
              >
                Clear
              </button>
            )}
          </div>
          <p className="text-[11px] text-muted-foreground">
            Drives the decom-expiring alert + dashboard widget. Leave empty for
            no scheduled decommission.
          </p>
        </div>
      </div>
    </div>
  );
}

/** Network-role select (issue #112 phase 2). Lives on the General tab
 *  next to VLAN/VXLAN — operators tag this routinely on every subnet,
 *  unlike the compliance flags which are infrequent. Voice unlocks
 *  the voice-VLAN conformity check + voice-lease-count alert rule;
 *  other roles are pure metadata for filter chips. */
function NetworkRoleField({
  value,
  onChange,
}: {
  value: SubnetRole | null;
  onChange: (v: SubnetRole | null) => void;
}) {
  return (
    <Field
      label="Network role"
      hint="Voice unlocks the voice-VLAN conformity check + lease-count-below alert rule. Other roles are pure metadata used by IPAM filter chips + the VLAN page."
    >
      <select
        className={inputCls}
        value={value ?? ""}
        onChange={(e) =>
          onChange(e.target.value ? (e.target.value as SubnetRole) : null)
        }
      >
        <option value="">— unspecified —</option>
        {SUBNET_ROLES.map((r) => (
          <option key={r} value={r}>
            {SUBNET_ROLE_LABELS[r]}
          </option>
        ))}
      </select>
    </Field>
  );
}

export function DdnsSettingsSection({
  enabled,
  policy,
  domainOverride,
  ttlText,
  subnetNetwork,
  inherit,
  effective,
  effectiveUnreadable,
  onInheritChange,
  onEnabledChange,
  onPolicyChange,
  onDomainOverrideChange,
  onTtlTextChange,
}: {
  enabled: boolean;
  policy: DdnsPolicy;
  domainOverride: string | null;
  ttlText: string;
  subnetNetwork?: string;
  /** #2475 — a subnet inherits its DDNS unless it opts out. Without
   *  `onInheritChange` the section is the old subnet-only form. */
  inherit?: boolean;
  effective?: EffectiveDdns | null;
  /** The effective read was refused or failed (#4348): the parent's state is
   *  unknown, so the section never draws it as "off". */
  effectiveUnreadable?: boolean;
  onInheritChange?: (v: boolean) => void;
  onEnabledChange: (v: boolean) => void;
  onPolicyChange: (v: DdnsPolicy) => void;
  onDomainOverrideChange: (v: string | null) => void;
  onTtlTextChange: (v: string) => void;
}) {
  // #2086 — the text is the caller's state (this section unmounts when the
  // tab changes), read with parseTtlInput: "1h" is refused, not sent as 1.
  const ttlParsed = parseTtlInput(ttlText);
  const ttlError = typeof ttlParsed === "string" ? ttlParsed : null;
  // Preview: synthesise what ``dhcp-<address>`` would look like for the
  // first host IP in this subnet. Mirrors the Python implementation in
  // ``backend/app/services/dns/ddns.py::_generate_hostname`` — the whole
  // address, hyphenated (#3364) — keep in sync when policy generators change.
  const preview = (() => {
    if (!subnetNetwork) return null;
    const match = subnetNetwork.match(/^([\d.]+)\/(\d+)$/);
    if (!match) return null;
    const octets = match[1].split(".").map((s) => parseInt(s, 10));
    if (octets.length !== 4 || octets.some((n) => isNaN(n))) return null;
    // First usable: network + 1 for /30 and shorter, + 1 for /31 / /32
    octets[3] = (octets[3] + 1) & 0xff;
    return `dhcp-${octets.join("-")}`;
  })();

  // While inheriting, the controls show what the subnet resolves to (the
  // parent's settings), read-only — never the subnet's own stored values,
  // which are not the ones in force (#2475).
  const inheriting = inherit === true && !!onInheritChange;
  const shown = inheriting && effective ? effective : null;
  const unknown = inheriting && !effective && effectiveUnreadable === true;
  // The parent's settings and a domain override refuse a tenant user; the
  // other fields are the subnet's own and the server takes them (#6027).
  const tenantRefusal = useTenantRefusal();
  const shownEnabled = inheriting ? (effective?.enabled ?? false) : enabled;
  const shownPolicy = (shown?.hostname_policy as DdnsPolicy) ?? policy;
  const shownOverride = inheriting
    ? (shown?.domain_override ?? null)
    : domainOverride;
  const shownTtl = inheriting
    ? shown?.ttl == null
      ? ""
      : String(shown.ttl)
    : ttlText;
  const sourceText = !effective
    ? "the parent block or space"
    : effective.source === "block"
      ? `block ${effective.source_name ?? ""}`.trim()
      : effective.source === "space"
        ? `space ${effective.source_name ?? ""}`.trim()
        : "the parent block or space";

  const disabled = inheriting || !shownEnabled;

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-1.5">
          <Network className="h-3.5 w-3.5 text-muted-foreground" />
          <span className="text-xs font-medium">Dynamic DNS (from DHCP)</span>
        </div>
        <div className="flex items-center gap-3">
          {onInheritChange && (
            <label className="flex items-center gap-1.5 text-xs cursor-pointer select-none">
              <input
                type="checkbox"
                checked={inherit === true}
                onChange={(e) => onInheritChange(e.target.checked)}
                className="h-3.5 w-3.5"
              />
              Inherit from parent
            </label>
          )}
          <label className="flex items-center gap-1.5 text-xs cursor-pointer select-none">
            <input
              type="checkbox"
              checked={shownEnabled && !unknown}
              disabled={inheriting}
              onChange={(e) => onEnabledChange(e.target.checked)}
              className="h-3.5 w-3.5"
            />
            Enabled
          </label>
        </div>
      </div>
      {inheriting && (
        <p className="text-xs text-muted-foreground italic">
          {effective
            ? `Inheriting from ${sourceText}: DDNS is ${effective.enabled ? "enabled" : "disabled"}.`
            : unknown
              ? tenantRefusal
                ? "The parent's DDNS settings are not available to tenant users."
                : "The parent's DDNS settings are not visible to your role."
              : "Inheriting from the parent block or space."}
        </p>
      )}
      {!shownEnabled && !inheriting && (
        <p className="text-xs text-muted-foreground italic">
          When enabled, DHCP leases in this subnet will publish A/AAAA + PTR
          records into the subnet's forward / reverse zones.
        </p>
      )}
      {shownEnabled && (
        <div className="space-y-2 pl-5 border-l-2 border-muted">
          <label className="block text-xs">
            <span className="block text-muted-foreground mb-0.5">
              Hostname policy
            </span>
            <select
              value={shownPolicy}
              onChange={(e) => onPolicyChange(e.target.value as DdnsPolicy)}
              disabled={disabled}
              className="w-full rounded-md border bg-background px-2 py-1 text-sm disabled:opacity-60"
            >
              <option value="client_or_generated">
                client_or_generated — use client hostname else generate
              </option>
              <option value="client_provided">
                client_provided — skip if no client hostname
              </option>
              <option value="always_generate">
                always_generate — ignore client, always synthesise
              </option>
              <option value="disabled">disabled — no DDNS records</option>
            </select>
          </label>
          {preview &&
            shownPolicy !== "client_provided" &&
            shownPolicy !== "disabled" && (
              <p className="text-[11px] text-muted-foreground">
                Generated names look like{" "}
                <code className="rounded bg-muted px-1">{preview}</code>.
              </p>
            )}
          <label className="block text-xs">
            <span className="block text-muted-foreground mb-0.5">
              Domain override (optional)
            </span>
            <input
              type="text"
              value={shownOverride ?? ""}
              onChange={(e) =>
                onDomainOverrideChange(e.target.value.trim() || null)
              }
              placeholder="dhcp.corp.example.com"
              disabled={disabled || !!tenantRefusal}
              title={tenantRefusal ?? undefined}
              className="w-full rounded-md border bg-background px-2 py-1 text-sm disabled:opacity-60"
            />
            <span className="mt-0.5 block text-[11px] text-muted-foreground">
              {tenantRefusal
                ? "A domain override is not available to tenant users."
                : "Publish DDNS records into this zone instead of the subnet's primary forward zone. Leave blank to use the subnet's zone."}
            </span>
          </label>
          <label className="block text-xs">
            <span className="block text-muted-foreground mb-0.5">
              TTL override (seconds, optional)
            </span>
            <input
              type="text"
              inputMode="numeric"
              value={shownTtl}
              onChange={(e) => onTtlTextChange(e.target.value)}
              placeholder="300"
              disabled={disabled}
              aria-invalid={ttlError !== null}
              className="w-full rounded-md border bg-background px-2 py-1 text-sm disabled:opacity-60"
            />
            {ttlError && (
              <span
                role="alert"
                className="mt-0.5 block text-[11px] text-destructive"
              >
                TTL override {ttlError}. Leave blank to inherit.
              </span>
            )}
          </label>
        </div>
      )}
    </div>
  );
}

// ─── Additional Zones dual-listbox ──────────────────────────────────────────

function AdditionalZonesPicker({
  allZones,
  selectedIds,
  onChange,
  disabled,
}: {
  allZones: DNSZone[];
  selectedIds: string[];
  onChange: (ids: string[]) => void;
  disabled: boolean;
}) {
  const zoneLabel = useZoneLabeler(allZones);
  const [leftFilter, setLeftFilter] = useState("");
  const [rightFilter, setRightFilter] = useState("");
  const [leftPick, setLeftPick] = useState<Set<string>>(new Set());
  const [rightPick, setRightPick] = useState<Set<string>>(new Set());

  const selected = allZones.filter((z) => selectedIds.includes(z.id));
  const available = allZones.filter((z) => !selectedIds.includes(z.id));

  const leftFiltered = available.filter((z) =>
    z.name.toLowerCase().includes(leftFilter.toLowerCase()),
  );
  const rightFiltered = selected.filter((z) =>
    z.name.toLowerCase().includes(rightFilter.toLowerCase()),
  );

  const moveRight = () => {
    if (leftPick.size === 0) return;
    onChange([...selectedIds, ...Array.from(leftPick)]);
    setLeftPick(new Set());
  };
  const moveLeft = () => {
    if (rightPick.size === 0) return;
    onChange(selectedIds.filter((id) => !rightPick.has(id)));
    setRightPick(new Set());
  };
  const moveAllRight = () =>
    onChange([...selectedIds, ...leftFiltered.map((z) => z.id)]);
  const moveAllLeft = () =>
    onChange(
      selectedIds.filter((id) => !rightFiltered.some((z) => z.id === id)),
    );

  function List({
    label,
    items,
    filter,
    onFilter,
    picks,
    onPicks,
    onDouble,
  }: {
    label: string;
    items: DNSZone[];
    filter: string;
    onFilter: (v: string) => void;
    picks: Set<string>;
    onPicks: (s: Set<string>) => void;
    onDouble: (id: string) => void;
  }) {
    return (
      <div className="flex-1 min-w-0">
        <div className="flex items-center justify-between mb-1">
          <span className="text-[11px] font-medium text-muted-foreground">
            {label}
          </span>
          <span className="text-[11px] text-muted-foreground/70">
            {items.length}
          </span>
        </div>
        <input
          type="text"
          value={filter}
          onChange={(e) => onFilter(e.target.value)}
          placeholder="Filter…"
          aria-label="Filter"
          disabled={disabled}
          className="w-full rounded-t-md border border-b-0 bg-background px-2 py-1 text-xs focus:outline-none focus:ring-1 focus:ring-ring disabled:opacity-50"
        />
        <div className="h-28 min-h-[5rem] max-h-[24rem] resize-y overflow-y-auto rounded-b-md border bg-background">
          {items.length === 0 ? (
            <p className="p-2 text-center text-[11px] text-muted-foreground italic">
              —
            </p>
          ) : (
            items.map((z) => {
              const on = picks.has(z.id);
              return (
                <button
                  key={z.id}
                  type="button"
                  disabled={disabled}
                  aria-pressed={on}
                  onDoubleClick={() => onDouble(z.id)}
                  onClick={() => {
                    const next = new Set(picks);
                    if (on) next.delete(z.id);
                    else next.add(z.id);
                    onPicks(next);
                  }}
                  className={`block w-full truncate px-2 py-0.5 text-left text-xs ${
                    on ? "bg-primary/20" : "hover:bg-muted/50"
                  } disabled:opacity-50`}
                >
                  {zoneLabel(z)}
                </button>
              );
            })
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-2">
      <List
        label="Available"
        items={leftFiltered}
        filter={leftFilter}
        onFilter={setLeftFilter}
        picks={leftPick}
        onPicks={setLeftPick}
        onDouble={(id) => onChange([...selectedIds, id])}
      />
      <div className="flex items-center justify-center gap-1">
        <button
          type="button"
          onClick={moveAllLeft}
          disabled={disabled || rightFiltered.length === 0}
          title="Remove every zone shown in the Selected list (respects its filter) from the additional zones."
          aria-label="Remove all (filtered)"
          className="rounded border px-2 py-0.5 text-xs hover:bg-accent disabled:opacity-40"
        >
          ▲▲
        </button>
        <button
          type="button"
          onClick={moveLeft}
          disabled={disabled || rightPick.size === 0}
          title="Remove the zones you picked in the Selected list from the additional zones."
          aria-label="Remove selected"
          className="rounded border px-2 py-0.5 text-xs hover:bg-accent disabled:opacity-40"
        >
          ▲
        </button>
        <span className="mx-2 text-xs text-muted-foreground">
          {selectedIds.length} selected
        </span>
        <button
          type="button"
          onClick={moveRight}
          disabled={disabled || leftPick.size === 0}
          title="Add the zones you picked in the Available list as additional DDNS zones."
          aria-label="Add selected"
          className="rounded border px-2 py-0.5 text-xs hover:bg-accent disabled:opacity-40"
        >
          ▼
        </button>
        <button
          type="button"
          onClick={moveAllRight}
          disabled={disabled || leftFiltered.length === 0}
          title="Add every zone shown in the Available list (respects its filter) as additional DDNS zones."
          aria-label="Add all (filtered)"
          className="rounded border px-2 py-0.5 text-xs hover:bg-accent disabled:opacity-40"
        >
          ▼▼
        </button>
      </div>
      <List
        label="Selected"
        items={rightFiltered}
        filter={rightFilter}
        onFilter={setRightFilter}
        picks={rightPick}
        onPicks={setRightPick}
        onDouble={(id) => onChange(selectedIds.filter((x) => x !== id))}
      />
    </div>
  );
}

// ─── VLAN Picker (Router + VLAN selects with inline create) ───────────────────

function VlanPicker({
  vlanRefId,
  onChange,
  current,
}: {
  vlanRefId: string | null;
  onChange: (vlanRefId: string | null) => void;
  /** The VLAN the record already carries, as its own row names it (router
   *  and VLAN). The router and VLAN lists are reads a grant scoped to one
   *  subnet lacks, so the picker names this link itself rather than drawing
   *  "None" over it (#3904). */
  current?: SubnetVLANRef | null;
}) {
  const qc = useQueryClient();
  // Every /vlans route refuses a tenant user (#6027).
  const tenantUser = useTenantUser();
  const { data: routers = [] } = useQuery({
    queryKey: ["vlans", "routers"],
    queryFn: vlansApi.listRouters,
    enabled: !tenantUser,
  });

  // Seed the router from the selected VLAN, if any (the record's own VLAN
  // names it, so that read is skipped).
  const known = current && current.id === vlanRefId ? current : null;
  const [routerId, setRouterId] = useState<string>(known?.router_id ?? "");
  const { data: selectedVlan } = useQuery({
    queryKey: ["vlans", "vlan", vlanRefId],
    queryFn: () => vlansApi.getVlan(vlanRefId as string),
    enabled: !tenantUser && !!vlanRefId && !routerId,
  });
  useEffect(() => {
    if (selectedVlan && !routerId) setRouterId(selectedVlan.router_id);
  }, [selectedVlan, routerId]);

  const { data: vlans = [] } = useQuery({
    queryKey: ["vlans", routerId],
    queryFn: () => vlansApi.listVlans(routerId),
    enabled: !tenantUser && !!routerId,
  });

  const [showInline, setShowInline] = useState(false);
  const [inlineTag, setInlineTag] = useState("");
  const [inlineName, setInlineName] = useState("");
  const [inlineError, setInlineError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  async function handleInlineCreate() {
    const n = parseInt(inlineTag, 10);
    if (Number.isNaN(n) || n < 1 || n > 4094) {
      setInlineError("VLAN tag must be 1–4094");
      return;
    }
    if (!inlineName.trim()) {
      setInlineError("Name is required");
      return;
    }
    setCreating(true);
    setInlineError(null);
    try {
      const created = await vlansApi.createVlan(routerId, {
        vlan_id: n,
        name: inlineName.trim(),
      });
      qc.invalidateQueries({ queryKey: ["vlans", routerId] });
      onChange(created.id);
      setShowInline(false);
      setInlineTag("");
      setInlineName("");
    } catch (e: unknown) {
      setInlineError(formatApiError(e, "Failed to create VLAN"));
    } finally {
      setCreating(false);
    }
  }

  if (tenantUser)
    return (
      <Field label="VLAN">
        <TenantRefusedSelect
          className={inputCls}
          linked={!!vlanRefId}
          linkedLabel={known ? `${known.vlan_id} — ${known.name}` : undefined}
        />
      </Field>
    );

  return (
    <div className="space-y-2">
      <div className="grid grid-cols-2 gap-2">
        <Field label="Router">
          <select
            className={inputCls}
            value={routerId}
            onChange={(e) => {
              setRouterId(e.target.value);
              onChange(null);
              setShowInline(false);
            }}
          >
            <option value="">— None —</option>
            {known &&
              routerId === known.router_id &&
              !routers.some((r: NetworkRouter) => r.id === routerId) && (
                <option value={routerId}>
                  {known.router_name ?? "(current router)"}
                </option>
              )}
            {routers.map((r: NetworkRouter) => (
              <option key={r.id} value={r.id}>
                {r.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="VLAN">
          <select
            className={inputCls}
            value={vlanRefId ?? ""}
            onChange={(e) => onChange(e.target.value || null)}
            disabled={!routerId}
          >
            <option value="">— None —</option>
            {known &&
              routerId === known.router_id &&
              !vlans.some((v: VLAN) => v.id === known.id) && (
                <option value={known.id}>
                  {known.vlan_id} — {known.name}
                </option>
              )}
            {vlans.map((v: VLAN) => (
              <option key={v.id} value={v.id}>
                {v.vlan_id} — {v.name}
              </option>
            ))}
          </select>
        </Field>
      </div>
      {routerId && !showInline && (
        <button
          type="button"
          onClick={() => setShowInline(true)}
          className="text-xs text-primary hover:underline"
        >
          + Create VLAN
        </button>
      )}
      {routerId && showInline && (
        <div className="rounded-md border p-2 space-y-2 bg-muted/30">
          <div className="grid grid-cols-[80px_1fr] gap-2">
            <input
              className={inputCls}
              type="number"
              placeholder="Tag"
              value={inlineTag}
              onChange={(e) => setInlineTag(e.target.value)}
              autoFocus
            />
            <input
              className={inputCls}
              placeholder="Name"
              value={inlineName}
              onChange={(e) => setInlineName(e.target.value)}
            />
          </div>
          {inlineError && (
            <FormError className="text-[11px]">{inlineError}</FormError>
          )}
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                setShowInline(false);
                setInlineError(null);
              }}
              className="rounded-md border px-2 py-0.5 text-xs hover:bg-muted"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleInlineCreate}
              disabled={creating}
              className="rounded-md bg-primary px-2 py-0.5 text-xs text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
            >
              {creating ? "Adding…" : "Add VLAN"}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

// ─── Create Subnet Modal ──────────────────────────────────────────────────────

// Prefix options for the "Find by size" picker. We offer the full IPv4 range
// (/8-/32) plus the common IPv6 sizes. The CreateSubnetModal filters this
// list to just the values larger than the selected block's prefix.
const PREFIX_OPTIONS_V4 = Array.from({ length: 25 }, (_, i) => i + 8); // /8 – /32
const PREFIX_OPTIONS_V6 = [
  32, 40, 44, 48, 52, 56, 60, 64, 72, 80, 96, 112, 120, 124, 127, 128,
];

function isIPv6Cidr(cidr: string): boolean {
  return cidr.includes(":");
}

/**
 * What a template picked in New Subnet / New IP Block puts in the dialog's
 * own fields (#1304). The API fills only the fields a request leaves out,
 * and these dialogs send every one of them, so a template's value reaches
 * the new row only by being shown in the form, and so sent. Each part is
 * null when the template does not set it, and that part of the form is left
 * as it is. DDNS counts as set by the same test the API's template lock
 * uses (services/ipam/templates.py).
 */
function templateFormValues(tpl: IPAMTemplate) {
  const additionalZoneIds = tpl.dns_additional_zone_ids ?? [];
  return {
    customFields:
      Object.keys(tpl.custom_fields ?? {}).length > 0
        ? tpl.custom_fields
        : null,
    ddns:
      tpl.ddns_enabled ||
      tpl.ddns_hostname_policy !== "client_or_generated" ||
      tpl.ddns_domain_override !== null ||
      tpl.ddns_ttl !== null
        ? {
            enabled: tpl.ddns_enabled,
            policy: tpl.ddns_hostname_policy,
            domainOverride: tpl.ddns_domain_override,
            ttl: tpl.ddns_ttl,
          }
        : null,
    dns:
      tpl.dns_group_id || tpl.dns_zone_id || additionalZoneIds.length > 0
        ? {
            groupIds: tpl.dns_group_id ? [tpl.dns_group_id] : [],
            zoneId: tpl.dns_zone_id,
            additionalZoneIds,
          }
        : null,
    dhcpGroupId: tpl.dhcp_group_id,
    tags: tpl.tags ?? {},
  };
}

/**
 * The tags a block / subnet inherits from its ancestors, for the tag editor's
 * placeholders. ``ownSource`` ("subnet" or "block:<id>") is the row's own
 * trail entry, which is not inherited.
 */
function inheritedTagsFrom(
  fields:
    | { tags: Record<string, unknown>; tag_sources: Record<string, string> }
    | undefined,
  ownSource: string | null,
  blocks: { id: string; name?: string | null; network?: string }[],
  spaces: { id: string; name: string }[],
): Record<string, { value: unknown; from: string }> {
  const out: Record<string, { value: unknown; from: string }> = {};
  for (const [key, src] of Object.entries(fields?.tag_sources ?? {})) {
    if (src === ownSource) continue;
    let from = src;
    if (src.startsWith("block:")) {
      const b = blocks.find((x) => x.id === src.slice("block:".length));
      from = b?.name
        ? `block ${b.name}`
        : b?.network
          ? `block ${b.network}`
          : "parent block";
    } else if (src.startsWith("space:")) {
      const sp = spaces.find((x) => x.id === src.slice("space:".length));
      from = sp?.name ? `IP Space ${sp.name}` : "IP Space";
    }
    out[key] = { value: fields?.tags[key], from };
  }
  return out;
}

/** Rows for a template's tags the form does not already hold, so a template's
 *  tags are visible and removable before create, not stamped behind the
 *  form's back (#4107). */
function withTemplateTagRows(
  rows: TagRow[],
  tags: Record<string, unknown>,
): TagRow[] {
  const have = new Set(rows.map((r) => r.k.trim()));
  const add = tagRowsFromRecord(tags).filter((r) => !have.has(r.k));
  return add.length > 0 ? [...rows, ...add] : rows;
}

/** The comma-separated text of the DNS servers box as the list the API takes. */
function splitServers(text: string): string[] {
  return text
    .split(/[,\s]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}

export function CreateSubnetModal({
  spaceId,
  defaultBlockId,
  defaultNetwork,
  onClose,
}: {
  spaceId: string;
  defaultBlockId?: string;
  defaultNetwork?: string;
  onClose: () => void;
}) {
  const own = useOwnershipModules();
  const qc = useQueryClient();
  const [subnetMode, setSubnetMode] = useState<"manual" | "size">("manual");
  const [network, setNetwork] = useState(defaultNetwork ?? "");
  const [name, setName] = useState("");
  const [blockId, setBlockId] = useState(defaultBlockId ?? "");
  const [gateway, setGateway] = useState("");
  const [domainName, setDomainName] = useState("");
  const [dnsServers, setDnsServers] = useState("");
  const [vlanRefId, setVlanRefId] = useState<string | null>(null);
  const [vxlanId, setVxlanId] = useState<string>("");
  const [skipAuto, setSkipAuto] = useState(false);
  const [customFields, setCustomFields] = useState<Record<string, unknown>>({});
  const [error, setError] = useState<string | null>(null);
  const [notes, setNotes] = useState<string[]>([]);

  // "Find by size" state
  const [prefixLen, setPrefixLen] = useState("24");
  const [selectedNet, setSelectedNet] = useState("");

  // DNS state
  const [dnsInherit, setDnsInherit] = useState(true);
  const [dnsGroupIds, setDnsGroupIds] = useState<string[]>([]);
  const [dnsZoneId, setDnsZoneId] = useState<string | null>(null);
  const [dnsAdditionalZoneIds, setDnsAdditionalZoneIds] = useState<string[]>(
    [],
  );
  // DHCP state
  const [dhcpInherit, setDhcpInherit] = useState(true);
  const [dhcpServerGroupId, setDhcpServerGroupId] = useState<string | null>(
    null,
  );
  // DDNS state — a new subnet inherits unless the operator opts out (#2475)
  const [ddnsInherit, setDdnsInherit] = useState(true);
  const tenantUser = useTenantUser();
  const { data: effectiveDdns, isError: effectiveDdnsError } = useQuery({
    queryKey: ["effective-ddns-block", blockId],
    queryFn: () => ipamApi.getEffectiveBlockDdns(blockId),
    enabled: !tenantUser && !!blockId,
    staleTime: 30_000,
  });
  const [ddnsEnabled, setDdnsEnabled] = useState(false);
  const [ddnsPolicy, setDdnsPolicy] = useState<DdnsPolicy>(
    "client_or_generated",
  );
  const [ddnsDomainOverride, setDdnsDomainOverride] = useState<string | null>(
    null,
  );
  const [ddnsTtlText, setDdnsTtlText] = useState("");
  const ddnsTtl = parseTtlInput(ddnsTtlText);
  // Device profiling state — Phase 1 active layer.
  const [autoProfileEnabled, setAutoProfileEnabled] = useState(false);
  const [autoProfilePreset, setAutoProfilePreset] =
    useState<AutoProfilePreset>("service_and_os");
  const [autoProfileRefreshDays, setAutoProfileRefreshDays] = useState(30);
  // IP discovery (issue #23) — opt-in scheduled ping/ARP sweep.
  const [discoveryEnabled, setDiscoveryEnabled] = useState(false);
  const [discoveryIntervalMinutes, setDiscoveryIntervalMinutes] = useState(360);
  // Fragile-device probe suppression (issue #722). On create there is
  // no subnet row to resolve an effective verdict against yet, so the
  // inherited hint is only shown on edit.
  const [doNotProbe, setDoNotProbe] = useState(false);
  const [doNotProbeReason, setDoNotProbeReason] = useState("");
  const probeInherited = false;
  const probeInheritedFrom: string | null = null;
  // Compliance / classification flags (issue #75).
  const [pciScope, setPciScope] = useState(false);
  const [hipaaScope, setHipaaScope] = useState(false);
  const [internetFacing, setInternetFacing] = useState(false);
  // Planned decommission date (issue #46). Empty string = none.
  const [decomDate, setDecomDate] = useState("");
  // Network-role (issue #112 phase 2).
  const [subnetRole, setSubnetRole] = useState<SubnetRole | null>(null);
  // Logical ownership (issue #91).
  const [customerId, setCustomerId] = useState<string | null>(null);
  const [siteId, setSiteId] = useState<string | null>(null);
  // Optional template pre-fill (issue #26).
  const [templateId, setTemplateId] = useState<string>("");
  const [tagRows, setTagRows] = useState<TagRow[]>([]);
  const dhcpOn = useModuleOn("core.dhcp");
  // #2135 — the DNS tab is hidden while core.dns is off; a tab left
  // selected (the default, for a space) falls back to one that exists.
  const dnsOn = useModuleOn("core.dns");
  const [tabChoice, setTab] = useState<
    "general" | "dns" | "dhcp" | "ddns" | "advanced"
  >("general");
  const tab = tabChoice === "dns" && !dnsOn ? "general" : tabChoice;

  const { data: blocks } = useQuery({
    queryKey: ["blocks", spaceId],
    queryFn: () => ipamApi.listBlocks(spaceId),
  });
  // Re-read on open, and hold the picker until it answers: applying a
  // template copies its DHCP group into the form, and another client may have
  // changed it since a cached list was taken (#4029, as #3868).
  const { data: subnetTemplates, isFetching: templatesFetching } = useQuery({
    queryKey: ["ipam-templates", "subnet"],
    queryFn: () => ipamApi.listTemplates({ applies_to: "subnet" }),
    enabled: !tenantUser,
    staleTime: 0,
    refetchOnMount: "always",
  });

  // #1304 — a picked template fills the fields it sets, where the operator
  // sees them; this dialog sends every field, so that is how they apply.
  function applyTemplate(id: string) {
    setTemplateId(id);
    const tpl = subnetTemplates?.find((t) => t.id === id);
    if (!tpl) return;
    const v = templateFormValues(tpl);
    if (v.customFields) {
      setCustomFields((prev) => ({ ...prev, ...v.customFields }));
    }
    setTagRows((prev) => withTemplateTagRows(prev, v.tags));
    if (v.ddns) {
      // A template's DDNS is this subnet's own, as its DNS group is (#1304).
      setDdnsInherit(false);
      setDdnsEnabled(v.ddns.enabled);
      setDdnsPolicy(v.ddns.policy);
      setDdnsDomainOverride(v.ddns.domainOverride);
      setDdnsTtlText(v.ddns.ttl == null ? "" : String(v.ddns.ttl));
    }
    if (v.dns) {
      setDnsInherit(false);
      setDnsGroupIds(v.dns.groupIds);
      setDnsZoneId(v.dns.zoneId);
      setDnsAdditionalZoneIds(v.dns.additionalZoneIds);
    }
    if (v.dhcpGroupId) {
      setDhcpInherit(false);
      setDhcpServerGroupId(v.dhcpGroupId);
    }
  }

  // Narrow the prefix picker to values valid for the selected block's family
  // and larger than the block's own prefix. /24 stays the default for IPv4,
  // /64 for IPv6.
  const selectedBlock = blocks?.find((b) => b.id === blockId);
  const blockIsV6 = selectedBlock ? isIPv6Cidr(selectedBlock.network) : false;
  const blockPrefixOptions = (() => {
    if (!selectedBlock) return PREFIX_OPTIONS_V4;
    const blockPrefix = parseInt(
      selectedBlock.network.split("/")[1] ?? "0",
      10,
    );
    const pool = blockIsV6 ? PREFIX_OPTIONS_V6 : PREFIX_OPTIONS_V4;
    return pool.filter((p) => p > blockPrefix);
  })();
  useEffect(() => {
    if (blockPrefixOptions.length === 0) return;
    const current = parseInt(prefixLen, 10);
    if (!blockPrefixOptions.includes(current)) {
      const preferred = blockIsV6 ? 64 : 24;
      const next = blockPrefixOptions.includes(preferred)
        ? preferred
        : blockPrefixOptions[0];
      setPrefixLen(String(next));
      setSelectedNet("");
    }
  }, [blockId, blockIsV6]); // eslint-disable-line react-hooks/exhaustive-deps

  const {
    data: cfDefs = [],
    isFetching: cfDefsFetching,
    isError: cfDefsFailed,
    refetch: refetchCfDefs,
  } = useQuery({
    queryKey: ["custom-fields", "subnet"],
    queryFn: () => customFieldsApi.list("subnet"),
    enabled: !tenantUser,
    // Defaults are pre-filled and sent: re-read them on open, so a default
    // another client changed is not sent as it was (#4308).
    staleTime: 0,
    refetchOnMount: "always",
  });
  // Values the new subnet inherits from its block chain count towards a
  // Required field (#2478).
  const {
    data: parentFields,
    isFetching: parentFieldsFetching,
    isError: parentFieldsFailed,
    refetch: refetchParentFields,
  } = useQuery({
    queryKey: ["block-effective-fields", blockId],
    queryFn: () => ipamApi.effectiveBlockFields(blockId),
    enabled: !!blockId,
    // Re-read on open: a save elsewhere changes inherited values (#4581).
    staleTime: 0,
    refetchOnMount: "always",
  });
  const cfInherited = parentFields?.custom_fields ?? {};
  // Create waits for both reads (#5082); one that failed leaves no basis for
  // the defaults, so the request then sends only what was typed.
  const cfPending = cfDefsFetching || parentFieldsFetching;
  const cfFailed = cfDefsFailed || parentFieldsFailed;
  // A tenant user's definitions read is refused; the section says so (#6027).
  // What the Custom Fields section shows, defaults included, is what the
  // request sends (#1303); a value the block chain gives wins over the
  // default and is left to inherit (#4556).
  const shownCustomFields = cfFailed
    ? customFields
    : withCustomFieldDefaults(cfDefs, customFields, cfInherited);

  // Available subnets query (only active when in size mode and block + prefix are set)
  const {
    data: availableNets = [],
    isFetching: searchingNets,
    error: availableNetsError,
  } = useQuery({
    queryKey: ["available-subnets", blockId, prefixLen],
    queryFn: () => ipamApi.availableSubnets(blockId, parseInt(prefixLen)),
    enabled: subnetMode === "size" && !!blockId && !!prefixLen,
    staleTime: 15_000,
  });

  // Auto-select if only one block
  useEffect(() => {
    if (!blockId && blocks?.length === 1) setBlockId(blocks[0].id);
  }, [blocks, blockId]);

  // Size mode (#372): the operator picks a candidate from the free list and the
  // atomic endpoint allocates that exact CIDR (validated free under a block
  // lock; a concurrent claim 409s). Default to the lowest free one, but keep a
  // still-valid operator pick across refetches — only reset when the current
  // selection drops out of the list (e.g. prefix change or it got taken).
  useEffect(() => {
    if (subnetMode !== "size") return;
    if (!selectedNet || !availableNets.includes(selectedNet)) {
      setSelectedNet(availableNets[0] ?? "");
    }
  }, [subnetMode, availableNets, selectedNet]);

  // When switching to size mode, clear manually typed network
  function switchMode(m: "manual" | "size") {
    setSubnetMode(m);
    setNetwork("");
    setSelectedNet("");
    setError(null);
  }

  // The actual network to submit — typed value in manual mode, selected in size mode
  const effectiveNetwork = subnetMode === "manual" ? network : selectedNet;

  const mutation = useMutation({
    mutationFn: () => {
      assertBoxesComplete();
      // "Find by size" carves atomically server-side (#372) — one locked
      // call picks the lowest free CIDR + creates it, so two concurrent
      // operators can't pick the same network. Manual mode posts the typed
      // CIDR. The optional-field payload is identical either way; size mode
      // sends prefix_len instead of network.
      const common = {
        name: name || undefined,
        gateway: gateway || undefined,
        ...(domainName.trim() ? { domain_name: domainName.trim() } : {}),
        ...(splitServers(dnsServers).length
          ? { dns_servers: splitServers(dnsServers) }
          : {}),
        vlan_ref_id: vlanRefId ?? undefined,
        vxlan_id: vxlanId.trim() ? Number(vxlanId.trim()) : null,
        status: "active",
        skip_auto_addresses: skipAuto,
        custom_fields: shownCustomFields,
        // The tags the form shows are the tags the request sends. Left out
        // when empty and no template is picked, so the API's own defaults
        // (a template's tags) still apply.
        ...(templateId || Object.keys(tagRowsToRecord(tagRows)).length > 0
          ? { tags: tagRowsToRecord(tagRows) }
          : {}),
        dns_inherit_settings: dnsInherit,
        ...(dnsInherit
          ? {}
          : {
              dns_group_ids: dnsGroupIds,
              dns_zone_id: dnsZoneId,
              dns_additional_zone_ids: dnsAdditionalZoneIds,
            }),
        dhcp_inherit_settings: dhcpInherit,
        ...(dhcpInherit ? {} : { dhcp_server_group_id: dhcpServerGroupId }),
        // While inheriting, only the flag is sent: the form's own DDNS
        // values are not in force, and sending ``ddns_enabled`` would read as
        // an opt-out (#2475).
        ddns_inherit_settings: ddnsInherit,
        ...(ddnsInherit
          ? {}
          : {
              ddns_enabled: ddnsEnabled,
              ddns_hostname_policy: ddnsPolicy,
              ddns_domain_override: ddnsDomainOverride,
              ddns_ttl: typeof ddnsTtl === "string" ? null : ddnsTtl,
            }),
        auto_profile_on_dhcp_lease: autoProfileEnabled,
        auto_profile_preset: autoProfilePreset,
        auto_profile_refresh_days: autoProfileRefreshDays,
        discovery_enabled: discoveryEnabled,
        discovery_interval_minutes: discoveryIntervalMinutes,
        do_not_probe: doNotProbe,
        do_not_probe_reason: doNotProbeReason,
        pci_scope: pciScope,
        hipaa_scope: hipaaScope,
        internet_facing: internetFacing,
        decom_date: decomDate || null,
        subnet_role: subnetRole,
        customer_id: customerId,
        site_id: siteId,
        ...(templateId ? { template_id: templateId } : {}),
      };
      return subnetMode === "size"
        ? ipamApi.allocateSubnet(blockId, {
            prefix_len: parseInt(prefixLen, 10),
            // The operator-picked CIDR; the endpoint allocates this exact one
            // (or the lowest free if somehow empty).
            network: selectedNet || undefined,
            ...common,
          })
        : ipamApi.createSubnet({
            space_id: spaceId,
            block_id: blockId,
            network: effectiveNetwork,
            ...common,
          });
    },
    onSuccess: (created: Subnet) => {
      qc.invalidateQueries({ queryKey: ["subnets", spaceId] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      qc.invalidateQueries({ queryKey: ["spaces"] });
      // Refresh the VLAN detail page's "Subnets using this VLAN" list
      qc.invalidateQueries({ queryKey: ["subnets-by-vlan"] });
      // #6157 — the subnet is saved, but the DNS server refused something:
      // stay open until that has been read.
      if (created.warnings?.length) {
        setNotes(created.warnings);
        return;
      }
      onClose();
    },
    onError: (err: unknown) => {
      setError(formatApiError(err, "Failed to create subnet"));
    },
  });

  if (notes.length > 0)
    return (
      <SavedNoticeModal
        title="Subnet created"
        notes={notes}
        onClose={onClose}
      />
    );

  return (
    <Modal title="New Subnet" onClose={onClose} wide>
      {/* Identity fields stay pinned above the tab strip — block +
          network + name are what makes a subnet a subnet, and they
          have to be visible regardless of which configuration tab
          the operator is on. */}
      <div className="space-y-3 pb-4">
        {/* Mode toggle — manual CIDR vs. carve from available list */}
        <div className="flex gap-2">
          {(["manual", "size"] as const).map((m) => (
            <button
              key={m}
              type="button"
              aria-pressed={subnetMode === m}
              onClick={() => switchMode(m)}
              className={cn(
                "flex-1 rounded-md border px-3 py-1.5 text-sm",
                subnetMode === m
                  ? "bg-primary text-primary-foreground border-primary"
                  : "hover:bg-muted",
              )}
            >
              {m === "manual" ? "Manual CIDR" : "Find by size"}
            </button>
          ))}
        </div>

        <Field label="Block *">
          <select
            className={inputCls}
            value={blockId}
            onChange={(e) => {
              setBlockId(e.target.value);
              setSelectedNet("");
            }}
          >
            <option value="">Select a block…</option>
            {blocks?.map((b: IPBlock) => (
              <option key={b.id} value={b.id}>
                {b.network}
                {b.name ? ` — ${b.name}` : ""}
              </option>
            ))}
          </select>
          {blocks?.length === 0 && (
            <p className="text-xs text-amber-600 mt-1">
              No blocks in this space. Create a block first.
            </p>
          )}
        </Field>

        {subnetMode === "manual" ? (
          <Field label="Network (CIDR)">
            <input
              className={inputCls}
              value={network}
              onChange={(e) => {
                setNetwork(e.target.value);
                setError(null);
              }}
              placeholder="e.g. 10.0.1.0/24 or 2001:db8:1::/64"
              autoFocus
            />
            {isCgnatCidr(network) && (
              <p className="mt-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-1.5 text-xs text-amber-700 dark:text-amber-300">
                This is RFC 6598 carrier-grade NAT space (100.64.0.0/10).
                Overlays like Tailscale allocate it per-tenant — double-check
                before using it for a normal on-prem LAN, or you may hit silent
                overlap with an overlay route.
              </p>
            )}
          </Field>
        ) : (
          <div className="space-y-2">
            <Field label="Prefix size">
              <select
                className={inputCls}
                value={prefixLen}
                onChange={(e) => {
                  setPrefixLen(e.target.value);
                  setSelectedNet("");
                }}
              >
                {blockPrefixOptions.map((n) => (
                  <option key={n} value={String(n)}>
                    /{n}
                  </option>
                ))}
              </select>
            </Field>
            {!blockId ? (
              <p className="text-xs text-muted-foreground italic">
                Select a block first.
              </p>
            ) : searchingNets ? (
              <p className="text-xs text-muted-foreground italic">Searching…</p>
            ) : availableNets.length === 0 ? (
              <p className="text-xs text-amber-600 italic">
                <ListEmpty
                  error={availableNetsError}
                  what="the block's free subnets"
                >
                  No available /{prefixLen} subnets in this block.
                </ListEmpty>
              </p>
            ) : (
              <div>
                <p className="text-xs text-muted-foreground mb-1">
                  Free /{prefixLen} subnets (click to choose; allocated
                  atomically on submit):
                </p>
                <div className="flex flex-wrap gap-1.5 max-h-36 overflow-y-auto">
                  {availableNets.map((net: string) => (
                    <button
                      key={net}
                      type="button"
                      aria-pressed={selectedNet === net}
                      onClick={() => setSelectedNet(net)}
                      className={cn(
                        "font-mono rounded border px-2 py-0.5 text-xs transition-colors",
                        selectedNet === net
                          ? "bg-primary text-primary-foreground border-primary"
                          : "bg-background hover:border-primary/50",
                      )}
                    >
                      {net}
                    </button>
                  ))}
                </div>
                {selectedNet && (
                  <p className="text-xs text-emerald-600 dark:text-emerald-400 mt-1">
                    Will allocate:{" "}
                    <span className="font-mono">{selectedNet}</span>
                  </p>
                )}
              </div>
            )}
          </div>
        )}

        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Optional"
          />
        </Field>
      </div>

      <ModalTabs
        tabs={[
          { key: "general", label: "General" },
          ...(dnsOn ? [{ key: "dns" as const, label: "DNS" }] : []),
          ...(dhcpOn ? [{ key: "dhcp" as const, label: "DHCP" }] : []),
          ...(dhcpOn && dnsOn ? [{ key: "ddns" as const, label: "DDNS" }] : []),
          { key: "advanced", label: "Advanced" },
        ]}
        active={tab}
        onChange={setTab}
      />

      {tab === "general" && (
        <div className="space-y-3">
          {(subnetTemplates ?? []).length > 0 && (
            <Field label="Apply template (optional)">
              <select
                className={inputCls}
                value={templateId}
                disabled={templatesFetching}
                onChange={(e) => applyTemplate(e.target.value)}
              >
                <option value="">— none —</option>
                {(subnetTemplates ?? []).map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                    {t.description ? ` — ${t.description}` : ""}
                  </option>
                ))}
              </select>
              {templateId && (
                <p className="mt-1 text-xs text-muted-foreground">
                  The template's custom fields and its DNS, DHCP and DDNS
                  settings are filled in on these tabs; change any of them
                  before you create. Its tags are added to the Tags field.
                </p>
              )}
            </Field>
          )}
          <Field label="Gateway">
            <input
              className={inputCls}
              value={gateway}
              onChange={(e) => setGateway(e.target.value)}
              placeholder="Auto-assigned if blank"
              disabled={skipAuto}
            />
          </Field>
          <VlanPicker vlanRefId={vlanRefId} onChange={setVlanRefId} />
          <NetworkRoleField value={subnetRole} onChange={setSubnetRole} />
          <Field label="VXLAN ID (optional)">
            <input
              type="number"
              min={1}
              max={16777214}
              placeholder="1 – 16777214"
              value={vxlanId}
              onChange={(e) => setVxlanId(e.target.value)}
              className={inputCls}
            />
          </Field>
          <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer">
            <input
              type="checkbox"
              checked={skipAuto}
              onChange={(e) => setSkipAuto(e.target.checked)}
              className="rounded"
            />
            Skip network / broadcast / gateway records (loopback, P2P)
          </label>
          {own.customer && (
            <Field label="Customer" hint="Logical owner of this subnet.">
              <CustomerPicker
                className={inputCls}
                value={customerId}
                onChange={setCustomerId}
              />
            </Field>
          )}
          {own.site && (
            <Field label="Site" hint="Physical location of this subnet.">
              <SitePicker
                className={inputCls}
                value={siteId}
                onChange={setSiteId}
              />
            </Field>
          )}
          <CustomFieldsSection
            definitions={cfDefs}
            values={shownCustomFields}
            onChange={(k, v) =>
              setCustomFields((prev) => ({ ...prev, [k]: v }))
            }
            inherited={cfInherited}
          />
          <TagsField
            rows={tagRows}
            onChange={setTagRows}
            inherited={inheritedTagsFrom(parentFields, null, blocks ?? [], [])}
          />
        </div>
      )}

      {tab === "dns" && (
        <DnsSettingsSection
          inherit={dnsInherit}
          groupIds={dnsGroupIds}
          zoneId={dnsZoneId}
          additionalZoneIds={dnsAdditionalZoneIds}
          onInheritChange={setDnsInherit}
          onGroupIdsChange={setDnsGroupIds}
          onZoneIdChange={setDnsZoneId}
          onAdditionalZoneIdsChange={setDnsAdditionalZoneIds}
          parentBlockId={blockId || null}
        />
      )}

      {tab === "dhcp" && (
        <div className="space-y-4">
          <DhcpSettingsSection
            inherit={dhcpInherit}
            serverGroupId={dhcpServerGroupId}
            onInheritChange={setDhcpInherit}
            onServerGroupIdChange={setDhcpServerGroupId}
            parentBlockId={blockId || null}
            fallbackSpaceId={spaceId}
          />
          <SubnetClientFields
            domainName={domainName}
            dnsServers={dnsServers}
            onDomainNameChange={setDomainName}
            onDnsServersChange={setDnsServers}
          />
        </div>
      )}

      {tab === "ddns" && (
        <DdnsSettingsSection
          inherit={ddnsInherit}
          effective={effectiveDdns ?? null}
          effectiveUnreadable={effectiveDdnsError || tenantUser}
          onInheritChange={setDdnsInherit}
          enabled={ddnsEnabled}
          policy={ddnsPolicy}
          domainOverride={ddnsDomainOverride}
          ttlText={ddnsTtlText}
          subnetNetwork={effectiveNetwork}
          onEnabledChange={setDdnsEnabled}
          onPolicyChange={setDdnsPolicy}
          onDomainOverrideChange={setDdnsDomainOverride}
          onTtlTextChange={setDdnsTtlText}
        />
      )}

      {tab === "advanced" && (
        <div className="space-y-4">
          {dhcpOn && (
            <ProfilingSettingsSection
              enabled={autoProfileEnabled}
              preset={autoProfilePreset}
              refreshDays={autoProfileRefreshDays}
              onEnabledChange={setAutoProfileEnabled}
              onPresetChange={setAutoProfilePreset}
              onRefreshDaysChange={setAutoProfileRefreshDays}
            />
          )}
          <div className={dhcpOn ? "border-t pt-4" : ""}>
            <DiscoverySettingsSection
              enabled={discoveryEnabled}
              intervalMinutes={discoveryIntervalMinutes}
              onEnabledChange={setDiscoveryEnabled}
              onIntervalChange={setDiscoveryIntervalMinutes}
            />
          </div>
          <div className="border-t pt-4">
            <DoNotProbeSection
              enabled={doNotProbe}
              reason={doNotProbeReason}
              onEnabledChange={setDoNotProbe}
              onReasonChange={setDoNotProbeReason}
              inherited={probeInherited}
              inheritedFrom={probeInheritedFrom}
            />
          </div>
          <div className="border-t pt-4">
            <ClassificationSection
              pciScope={pciScope}
              hipaaScope={hipaaScope}
              internetFacing={internetFacing}
              decomDate={decomDate}
              onPciChange={setPciScope}
              onHipaaChange={setHipaaScope}
              onInternetFacingChange={setInternetFacing}
              onDecomDateChange={setDecomDate}
            />
          </div>
        </div>
      )}

      <FormError className="mt-3">{error}</FormError>
      {cfFailed && !cfPending && !tenantUser && (
        <p
          role="alert"
          className="mt-3 text-xs text-amber-600 dark:text-amber-400"
        >
          Custom field defaults could not be loaded, so Create sends only the
          values typed here.{" "}
          <button
            type="button"
            className="underline"
            onClick={() => {
              void refetchCfDefs();
              void refetchParentFields();
            }}
          >
            Retry
          </button>
        </p>
      )}
      <div className="mt-6 flex justify-end gap-2 border-t pt-3">
        <button
          onClick={onClose}
          className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
        >
          Cancel
        </button>
        <button
          onClick={() => {
            setError(null);
            if (typeof ddnsTtl === "string") {
              setError(`DDNS TTL override ${ddnsTtl}. Leave blank to inherit.`);
              return;
            }
            const missing = missingRequiredCustomFields(
              cfDefs,
              shownCustomFields,
              cfInherited,
            );
            if (missing.length > 0) {
              setError(requiredFieldsMessage(missing));
              return;
            }
            mutation.mutate();
          }}
          // Held until the custom-field reads answer: the request sends the
          // defaults, so an early press would store a field's default over
          // the value the block chain gives (#5082).
          disabled={
            !effectiveNetwork || !blockId || mutation.isPending || cfPending
          }
          title={
            cfPending ? "Waiting for the custom fields to load" : undefined
          }
          className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
        >
          {mutation.isPending ? "Creating…" : "Create"}
        </button>
      </div>
    </Modal>
  );
}

// ─── Add Address Modal ────────────────────────────────────────────────────────

const IP_STATUS_OPTIONS = [
  "available",
  "allocated",
  "reserved",
  "dhcp",
  "static_dhcp",
  "deprecated",
  "discovered",
] as const;

// Allocate IP's Type / Status: only what its requests accept (#1422).
// "Next available" posts /subnets/{id}/next and "Specific IP" posts
// /subnets/{id}/addresses, and both refuse (422) a status outside
// IP_STATUSES_OPERATOR_SETTABLE | {"dhcp"} (backend models/ipam.py). So
// "discovered", which the nmap "Stamp alive hosts" action stamps, is not
// offered here. The inline status edit and Edit address go through the
// update endpoint, which takes every status, and keep IP_STATUS_OPTIONS.
const ALLOCATE_STATUS_OPTIONS = [
  "available",
  "allocated",
  "reserved",
  "dhcp",
  "static_dhcp",
  "deprecated",
] as const;

// ``dhcp`` / ``static_dhcp`` describe addresses a DHCP server owns, so with
// ``core.dhcp`` off they are not offered as CHOICES (#2130). An address that
// already carries one still shows it: callers pass its stored value through
// ``withStoredValue`` / the ``known`` fallback below, so it stays the current
// value and an unrelated edit does not change it.
const DHCP_ONLY_STATUSES = new Set(["dhcp", "static_dhcp"]);
function statusChoices<T extends string>(
  options: readonly T[],
  dhcpOn: boolean,
): readonly T[] {
  return dhcpOn ? options : options.filter((s) => !DHCP_ONLY_STATUSES.has(s));
}

// Double-click-to-change status badge on the IP table (sibling of
// InlineEditableText). Swallows single clicks so it doesn't open the row
// detail; commit on select, Escape/blur cancels. Disabled on read-only rows.
function InlineStatusSelect({
  status,
  disabled = false,
  onSave,
}: {
  status: string;
  disabled?: boolean;
  onSave: (next: string) => void;
}) {
  const [editing, setEditing] = useState(false);
  const dhcpOn = useModuleOn("core.dhcp");
  if (disabled) return <StatusBadge status={status} />;
  if (editing) {
    const choices: readonly string[] = statusChoices(IP_STATUS_OPTIONS, dhcpOn);
    const opts = choices.includes(status) ? choices : [status, ...choices];
    return (
      <select
        autoFocus
        value={status}
        aria-label="Status"
        onClick={(e) => e.stopPropagation()}
        onChange={(e) => {
          const v = e.target.value;
          setEditing(false);
          if (v && v !== status) onSave(v);
        }}
        onBlur={() => setEditing(false)}
        onKeyDown={(e) => {
          if (
            e.key === "Escape" &&
            !e.nativeEvent.isComposing &&
            e.keyCode !== 229
          ) {
            e.preventDefault();
            setEditing(false);
          }
        }}
        className="rounded border bg-background px-1 py-0.5 text-xs"
      >
        {opts.map((s) => (
          <option key={s} value={s}>
            {s}
          </option>
        ))}
      </select>
    );
  }
  const enterEdit = (e: React.MouseEvent) => {
    e.stopPropagation();
    setEditing(true);
  };
  return (
    <span
      onClick={enterEdit}
      onDoubleClick={enterEdit}
      title="Click to pick a different status for this address; it is saved as soon as you choose."
      className="cursor-pointer"
    >
      <StatusBadge status={status} />
    </span>
  );
}

// IP allocate/edit/delete cascades into DNS via ``_sync_dns_record``
// (auto A + PTR) and can land a DHCP static when ``status='static_dhcp'``.
// Every mutation that invalidates ``["addresses", ...]`` below also
// invalidates ``["dns-records"]`` / ``["dns-group-records"]`` /
// ``["dns-zones"]`` so a PTR created from IPAM appears in the Windows
// reverse zone's record list immediately instead of after a full page
// reload. Partial keys match hierarchically in react-query, so the
// unkeyed variants catch every per-zone and per-group query in one pass.

export function AddAddressModal({
  subnetId,
  presetRange,
  nextAvailable = true,
  onlyInSets = false,
  onClose,
}: {
  subnetId: string;
  /** True for an address-set delegate whose sets the console cannot list
   * (#5207): the server hands it only addresses inside its own sets, so an
   * empty Next available means none of those is free here, not a full
   * subnet. */
  onlyInSets?: boolean;
  /** False for a holder the server refuses ``POST /subnets/{id}/next`` to (a
   * grant scoped to this one subnet, #3902): the dialog opens in Specific IP
   * and Next available is disabled with the reason. */
  nextAvailable?: boolean;
  /** When set (e.g. operator clicked a "free range" gap row), the
   * modal opens locked to manual mode with the address pre-filled to
   * the start of the range and a row of quick-pick buttons for first
   * / next / last / random within the range. */
  presetRange?: { startIpInt: number; endIpInt: number } | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [mode, setMode] = useState<"manual" | "next">(
    presetRange || !nextAvailable ? "manual" : "next",
  );
  const [address, setAddress] = useState(
    presetRange ? intToIpv4(presetRange.startIpInt) : "",
  );
  const [hostname, setHostname] = useState("");
  const [mac, setMac] = useState("");
  // DHCPv6 DUID (#3900) — keys a static_dhcp IPv6 reservation instead of a MAC.
  const [duid, setDuid] = useState("");
  const [description, setDescription] = useState("");
  const [ipStatus, setIpStatus] = useState("allocated");
  const [role, setRole] = useState<string>("");
  // #5022 - optional built-in icon; null = automatic.
  const [icon, setIcon] = useState<string | null>(null);
  const [reservedUntil, setReservedUntil] = useState<string>("");
  const [customFields, setCustomFields] = useState<Record<string, unknown>>({});
  const [tagRows, setTagRows] = useState<TagRow[]>([]);
  const [dnsZoneId, setDnsZoneId] = useState<string>("");
  // #2469 — the pre-fill below may re-pick while zones are still arriving;
  // it stops the moment the operator chooses (None included).
  const [dnsZoneTouched, setDnsZoneTouched] = useState(false);
  // Issue #25 — split-horizon publishing. Extra zone UUIDs to
  // publish beyond the singular primary. Only surfaced when the
  // subnet has ``dns_split_horizon`` on (effective).
  const [extraZoneIds, setExtraZoneIds] = useState<string[]>([]);
  // Issue #472 — let the operator create a scope inline when none exists yet,
  // instead of sending them off to the DHCP Pools tab and back.
  const [showCreateScope, setShowCreateScope] = useState(false);
  const [aliases, setAliases] = useState<
    { name: string; record_type: "CNAME" | "A" }[]
  >([]);
  const [error, setError] = useState<string | null>(null);
  // #6120 — what the save also changed on a DHCP reservation.
  const [savedNote, setSavedNote] = useState<string | null>(null);
  const [pendingWarnings, setPendingWarnings] = useState<
    CollisionWarning[] | null
  >(null);
  // #516 — set once the IP row is created but the chained DHCP reservation
  // failed (partial success). The row already exists, so re-submitting would
  // collide; the footer switches from "Allocate" to "Close".
  const [addressCreated, setAddressCreated] = useState(false);
  // Only a reservation is made on a scope (the static_dhcp branch of the
  // mutation below). A "dhcp" row records an address the DHCP server
  // leases, and nothing takes a scope for it, so the no-scope notice is
  // not shown for one (#1306). Edit address draws the same line (#867).
  // #1629 — there is no scope *picker* any more: since #1628 the server
  // syncs the reservation onto the subnet's sole matching scope and
  // warns instead of guessing when there are several, so the dialog
  // sends no scope and the old picker (which no request carried) is gone.
  const needsDhcpScope = ipStatus === "static_dhcp";

  // Scopes load unconditionally (cheap) so we can do the dynamic-pool
  // check + pool warnings even before the user flips to ``static_dhcp``.
  // #1068 — DHCP can be switched off wholesale; these reads 404 then.
  // ``ready`` matters: ``enabled`` answers true while the module set is
  // still loading, so without it each of these fires once on a hard
  // reload before the real state is known.
  const { enabled: dhcpFeature, ready: dhcpFeatureReady } = useFeatureModules();
  const dhcpOn = dhcpFeatureReady && dhcpFeature("core.dhcp");
  const tenantUser = useTenantUser();
  const { data: dhcpScopes = [], error: dhcpScopesError } = useQuery({
    queryKey: ["dhcp-scopes-subnet", subnetId],
    queryFn: () => dhcpApi.listScopesBySubnet(subnetId),
    enabled: dhcpOn && !tenantUser,
  });
  const poolQueries = useQueries({
    queries: dhcpScopes.map((sc) => ({
      queryKey: ["dhcp-pools", sc.id],
      queryFn: () => dhcpApi.listPools(sc.id),
      staleTime: 60_000,
    })),
  });
  const allPools = poolQueries.flatMap((q) => q.data ?? []);
  // #6494 — the pools this reader cannot be shown: a range may be DHCP's.
  const poolsUnknown =
    dhcpOn &&
    (tenantUser || !!dhcpScopesError || poolQueries.some((q) => q.isError));

  // Which dynamic pool does the manually-entered IP fall in, if any?
  // In-pool allocation is allowed (#631) — the server returns a soft,
  // force-overridable collision warning — so this drives an amber advisory,
  // not a hard block, telling the operator to also pin a static reservation.
  const typedDynamicPool = (() => {
    if (mode !== "manual" || !address) return null;
    const ipInt = ipStringToInt(address);
    if (!Number.isFinite(ipInt)) return null;
    const covering = poolCovering(
      allPools.map((pool) => ({
        pool,
        type: pool.pool_type,
        startInt: ipStringToInt(pool.start_ip),
        endInt: ipStringToInt(pool.end_ip),
      })),
      ipInt,
    );
    return covering?.type === "dynamic" ? covering.pool : null;
  })();

  // Preview the IP the backend would hand out on "next available";
  // ``address: null`` when the subnet is exhausted. On IPv6 the subnet's
  // allocation policy picks, and the response names the strategy that
  // did: a ``random`` pick is drawn again on commit, so its address is
  // not the one the dialog allocates and is not shown as such (#1307).
  const {
    data: nextPreview,
    isFetching: previewFetching,
    error: nextPreviewError,
  } = useQuery({
    queryKey: ["next-ip-preview", subnetId],
    queryFn: () => ipamApi.previewNextIp(subnetId, "sequential"),
    enabled: mode === "next",
    refetchOnMount: "always",
    staleTime: 0,
    // The dialog mounts afresh on every open: a kept copy would offer the
    // address the last open just allocated until the re-read answers (#3866).
    gcTime: 0,
  });

  const {
    data: cfDefs = [],
    isFetching: cfDefsFetching,
    isError: cfDefsFailed,
  } = useQuery({
    queryKey: ["custom-fields", "ip_address"],
    queryFn: () => customFieldsApi.list("ip_address"),
    enabled: !tenantUser,
    // Defaults are pre-filled and sent: re-read them on open, so a default
    // another client changed is not sent as it was (#4308).
    staleTime: 0,
    refetchOnMount: "always",
  });
  // What the Custom Fields section shows, defaults included, is what the
  // request sends (#1303). Allocate waits for the re-read (#5082); if it
  // failed, the copy held may be stale, so only typed values are sent.
  const shownCustomFields = cfDefsFailed
    ? customFields
    : withCustomFieldDefaults(cfDefs, customFields);

  // Fetch effective DNS for this subnet to know which zones are available
  // Always re-read on open: Edit Subnet can have moved the primary zone since
  // the last read, and the dialog sends what it shows (#3078).
  const {
    data: effectiveDns,
    isFetching: effectiveFetching,
    error: effectiveDnsError,
  } = useQuery({
    queryKey: ["effective-dns-subnet", subnetId],
    queryFn: () => ipamApi.getEffectiveSubnetDns(subnetId),
    // Refused to every tenant user (#6027).
    enabled: !tenantUser,
    staleTime: 0,
    refetchOnMount: "always",
  });
  // The alias routes refuse every tenant user (#5977).
  const tenantRefusal = useTenantRefusal();
  // Issue #25 — split-horizon mode flips the modal into multi-zone
  // picker rendering. Read straight off the subnet row.
  const { data: subnetDetailForSplit } = useQuery({
    queryKey: ["subnet", subnetId],
    queryFn: () => ipamApi.getSubnet(subnetId),
    staleTime: 30_000,
  });
  const splitHorizon = subnetDetailForSplit?.dns_split_horizon ?? false;
  // A DUID only identifies a DHCPv6 client, so the field belongs to an IPv6
  // subnet / address (#3900).
  const isV6Target =
    mode === "manual" && address
      ? address.includes(":")
      : (subnetDetailForSplit?.network ?? "").includes(":");
  const showDuid = ipStatus === "static_dhcp" && isV6Target;

  // Load zones from all effective group IDs
  // #2135 — no zone reads while core.dns is off, so no zone picker either.
  const dnsOn = useModuleOn("core.dns");
  const zoneGroupIds: string[] = effectiveDns?.dns_group_ids ?? [];
  const zoneQueries = useQueries({
    queries: (zoneGroupIds as string[]).map((gId: string) => ({
      queryKey: ["dns-zones", gId],
      queryFn: () => dnsApi.listZones(gId, undefined, subnetId),
      // Re-read on open as well: the subnet's primary zone may be one created
      // since the cached list was taken, and the pick must not settle on
      // another zone before the list holds it (#4028, as #3078).
      staleTime: 0,
      refetchOnMount: "always" as const,
      enabled: dnsOn,
    })),
  });
  const allGroupZones: DNSZone[] = zoneQueries
    .flatMap((q: { data?: DNSZone[] }) => q.data ?? [])
    .filter((z: DNSZone) => zoneKindForName(z.name) !== "reverse");

  // When the block/subnet has an explicit primary zone and/or additional
  // zones, restrict the picker to just those. Falling back to every zone in
  // the group only happens when the admin picked a group without pinning
  // specific zones.
  const explicitZoneIds = [
    ...(effectiveDns?.dns_zone_id ? [effectiveDns.dns_zone_id] : []),
    ...(effectiveDns?.dns_additional_zone_ids ?? []),
  ];
  const availableZones: DNSZone[] =
    explicitZoneIds.length > 0
      ? allGroupZones.filter((z: DNSZone) => explicitZoneIds.includes(z.id))
      : allGroupZones;
  // The extra-zones list labels a twin of the chosen zone apart from it
  // (#5148); ZoneOptions labels the select the same way.
  const extraZoneLabel = useZoneLabeler(availableZones);

  // Pre-select the primary zone (dns_zone_id), or the first zone when the
  // subnet pins no primary. The zones of a subnet can come from several DNS
  // groups, each its own request, so the primary may arrive after another
  // group's zones (#2469): wait for it (falling back to the first zone only
  // once every group has answered) and re-pick when it lands, until the
  // operator has chosen.
  const primaryZoneId = effectiveDns?.dns_zone_id;
  const zonesSettled = zoneQueries.every(
    (q: { isLoading: boolean; isFetching: boolean }) =>
      !q.isLoading && !q.isFetching,
  );
  // The pick is not final while zones are still on their way or the subnet's
  // DNS is being re-read over a cached copy: Allocate waits (#3080).
  // The first read counts too: until it lands there are no zones to pick and
  // no primary, and "needs a DNS zone" would be a guess (#4860).
  const zonesPending = dnsOn && (effectiveFetching || !zonesSettled);
  useEffect(() => {
    if (dnsZoneTouched || availableZones.length === 0) return;
    const target =
      primaryZoneId &&
      availableZones.some((z: DNSZone) => z.id === primaryZoneId)
        ? primaryZoneId
        : !primaryZoneId || zonesSettled
          ? availableZones[0].id
          : null;
    if (target && target !== dnsZoneId) setDnsZoneId(target);
  }, [availableZones.length, primaryZoneId, zonesSettled, dnsZoneTouched]); // eslint-disable-line react-hooks/exhaustive-deps

  // #3903: the zone the address will be published in. The zone list needs a
  // type-level read on DNS zones, which a grant scoped to the subnet lacks, so
  // `availableZones` can be empty while the subnet's own effective DNS (which
  // that grant reads) names the zone. An untouched pick sends no zone, which
  // the server reads as that zone (#2466).
  const publishZoneId = dnsZoneTouched
    ? dnsZoneId
    : dnsZoneId || effectiveDns?.dns_zone_id || "";
  // #6879 — "None" picked: published nowhere, so no extra zone goes with it.
  const noDnsZone = dnsZoneTouched && !dnsZoneId;
  const zoneListUnreadable =
    dnsOn &&
    zonesSettled &&
    availableZones.length === 0 &&
    !!effectiveDns?.dns_zone_id;

  const mutation = useMutation({
    mutationFn: async (force: boolean) => {
      assertBoxesComplete();
      // "None (no DNS record)" is sent as "" — an absent / null zone means
      // "use the subnet's effective zone" to the API (#2466). "" goes out only
      // when the operator picked None (#3080): an untouched, still-empty pick
      // is no choice at all, so it is left to the subnet's own zone.
      const zoneParam = dnsZoneId || (dnsZoneTouched ? "" : undefined);
      const cleanedAliases = aliases
        .map((a) => ({ ...a, name: a.name.trim() }))
        .filter((a) => a.name.length > 0);
      // Local datetime input is naive (browser TZ); convert to ISO
      // before sending so the API stores an absolute instant. Empty
      // string means "no TTL" — don't send the field at all.
      const reservedIso =
        ipStatus === "reserved" && reservedUntil
          ? new Date(reservedUntil).toISOString()
          : undefined;
      const roleParam = role || undefined;
      const created =
        mode === "next"
          ? await ipamApi.nextAddress(subnetId, {
              hostname,
              status: ipStatus,
              mac_address: mac || undefined,
              duid: showDuid && duid.trim() ? duid.trim() : undefined,
              description: description || undefined,
              custom_fields: shownCustomFields,
              tags: tagRowsToRecord(tagRows),
              dns_zone_id: zoneParam,
              extra_zone_ids:
                !noDnsZone && extraZoneIds.length ? extraZoneIds : undefined,
              aliases: cleanedAliases.length ? cleanedAliases : undefined,
              role: roleParam as IPRole | undefined,
              reserved_until: reservedIso,
              icon: icon ?? undefined,
              force,
            })
          : await ipamApi.createAddress({
              subnet_id: subnetId,
              address,
              hostname,
              mac_address: mac || undefined,
              duid: showDuid && duid.trim() ? duid.trim() : undefined,
              description: description || undefined,
              status: ipStatus,
              custom_fields: shownCustomFields,
              tags: tagRowsToRecord(tagRows),
              dns_zone_id: zoneParam,
              extra_zone_ids:
                !noDnsZone && extraZoneIds.length ? extraZoneIds : undefined,
              aliases: cleanedAliases.length ? cleanedAliases : undefined,
              role: roleParam as IPRole | undefined,
              reserved_until: reservedIso,
              icon: icon ?? undefined,
              force,
            });
      // #1628 — the backend now creates the DHCP reservation server-side
      // when the row is a ``static_dhcp`` reservation
      // (``sync_static_for_ipam_row``), so there is no chained
      // ``createStatic`` call anymore. When the server could not mirror
      // the row (no scope, several scopes, a conflicting reservation),
      // the response carries ``dhcp_static_warning`` instead.
      // #516 — the address IS already created at this point; an
      // unmirrored reservation must NOT surface as "Failed to allocate
      // address" (the row exists, so re-submitting collides). Report it
      // as a partial success instead.
      // #6120 — the same field also says what the save changed on a
      // reservation that was there already; that is not a failure.
      const changed = created.dhcp_static_changed
        ? (created.dhcp_static_warning ?? null)
        : null;
      const staticError = changed
        ? null
        : (created.dhcp_static_warning ?? null);
      return { created, staticError, changed };
    },
    onSuccess: ({ staticError, changed }) => {
      // The row is saved: "click again to save anyway" is over (#6945).
      setPendingWarnings(null);
      qc.invalidateQueries({ queryKey: ["addresses", subnetId] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
      qc.invalidateQueries({ queryKey: ["dns-group-records"] });
      qc.invalidateQueries({ queryKey: ["dns-zones"] });
      qc.invalidateQueries({ queryKey: ["subnet-aliases", subnetId] });
      qc.invalidateQueries({ queryKey: ["subnets"] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      if (staticError) {
        // Address created, reservation not mirrored — keep the modal open
        // so the operator sees this; the row already exists (don't
        // re-submit).
        setAddressCreated(true);
        setError(
          // The warning already ends in a full stop — don't add a
          // second one (#1629 walk).
          `Address allocated, but the DHCP reservation was not created: ${staticError.replace(/\.\s*$/, "")}. ` +
            "The address row was created — close this and edit the row once the cause is fixed.",
        );
        return;
      }
      if (changed) {
        setSavedNote(changed);
        return;
      }
      onClose();
    },
    onError: (err: unknown) => {
      const warnings = parseCollisionWarnings(err);
      if (warnings && warnings.length > 0) {
        setPendingWarnings(warnings);
        setError(null);
        return;
      }
      // Use the shared unwrapper so a FastAPI 422 validation body (a
      // ``detail: [{msg, loc, …}]`` array) renders as its readable message
      // instead of raw JSON (e.g. a rejected hostname).
      setError(formatApiError(err, "Failed to allocate address"));
    },
  });

  // Any edit to a collision-relevant field clears the pending warning —
  // the user has changed the assignment, so the prior warning may no
  // longer apply and the next submit should re-run the check fresh.
  useEffect(() => {
    setPendingWarnings(null);
  }, [hostname, mac, dnsZoneId, address]);

  // Hostname is required here; only surface the inline reason once the
  // operator has typed something (empty is already blocked by canSubmit).
  const selectedZone = availableZones.find((z: DNSZone) => z.id === dnsZoneId);
  // The hostname plus its zone must fit a DNS name (#2072).
  const hostnameErr = hostname.trim()
    ? (hostnameError(hostname) ??
      (selectedZone ? nameInZoneError(hostname, selectedZone.name) : null))
    : null;

  const canSubmit =
    !!hostname.trim() &&
    !hostnameErr &&
    !zonesPending &&
    !cfDefsFetching &&
    (mode === "next" ? !!nextPreview?.address : !!address);

  // Compute preview FQDN
  const fqdnPreview =
    hostname && selectedZone
      ? `${hostname}.${selectedZone.name.replace(/\.$/, "")}`
      : null;

  if (savedNote)
    return (
      <SavedNoticeModal
        title="Address saved"
        notes={[savedNote]}
        onClose={onClose}
      />
    );

  return (
    <Modal title="Allocate IP Address" onClose={onClose}>
      <div className="space-y-3">
        <div className="flex gap-2">
          {(["next", "manual"] as const).map((m) => (
            <button
              key={m}
              {...(m === "next" && !nextAvailable
                ? { disabled: true, title: NEEDS_NEXT_ADDRESS }
                : {})}
              aria-pressed={mode === m}
              onClick={() => {
                // Carry the "next available" IP into the Specific-IP field so
                // switching modes doesn't drop the operator on an empty input.
                // Only seed when the field is empty (don't clobber a typed
                // value) and there's no preset-range pre-fill in play.
                if (
                  m === "manual" &&
                  !presetRange &&
                  !address &&
                  nextPreview?.address
                ) {
                  setAddress(nextPreview.address);
                }
                setMode(m);
              }}
              className={cn(
                "flex-1 rounded-md border px-3 py-1.5 text-sm",
                mode === m
                  ? "bg-primary text-primary-foreground border-primary"
                  : "hover:bg-muted",
                m === "next" &&
                  !nextAvailable &&
                  "cursor-not-allowed opacity-50",
              )}
            >
              {m === "next" ? "Next available" : "Specific IP"}
            </button>
          ))}
        </div>
        {mode === "next" && (
          <div className="rounded-md border bg-muted/30 px-3 py-2 text-xs">
            {previewFetching && !nextPreview ? (
              <span className="text-muted-foreground">
                Finding next available IP…
              </span>
            ) : nextPreview?.address && nextPreview.strategy === "random" ? (
              <>
                <span className="text-muted-foreground">Next available:</span>{" "}
                <span className="font-medium">picked when you allocate</span>
                <span className="ml-2 text-muted-foreground">
                  (by this subnet's IPv6 allocation policy; skips dynamic DHCP
                  pools)
                </span>
              </>
            ) : nextPreview?.address ? (
              <>
                <span className="text-muted-foreground">Next available:</span>{" "}
                <span className="font-mono text-sm font-semibold text-emerald-600 dark:text-emerald-400">
                  {nextPreview.address}
                </span>
                <span className="ml-2 text-muted-foreground">
                  (skips dynamic DHCP pools)
                </span>
              </>
            ) : (
              <span className="text-destructive">
                <ListEmpty error={nextPreviewError} what="the next free IP">
                  {onlyInSets
                    ? "No free IP in an address set you may write in this subnet. Your grant covers only the addresses of its own set, which may not be in this subnet."
                    : "No free IPs in this subnet (all in use or inside a dynamic pool)."}
                </ListEmpty>
              </span>
            )}
          </div>
        )}
        {mode === "manual" && (
          <Field label="IP Address">
            {presetRange && (
              <div className="mb-2 rounded-md border border-emerald-400/40 bg-emerald-500/[0.06] px-3 py-2 text-xs">
                <div className="mb-1 text-emerald-700 dark:text-emerald-400">
                  Allocating from {poolsUnknown ? "the" : "free"} range{" "}
                  <span className="font-mono">
                    {intToIpv4(presetRange.startIpInt)} –{" "}
                    {intToIpv4(presetRange.endIpInt)}
                  </span>{" "}
                  ({presetRange.endIpInt - presetRange.startIpInt + 1}{" "}
                  {poolsUnknown ? "not allocated in IPAM" : "free"})
                </div>
                <div className="flex flex-wrap gap-1">
                  <button
                    type="button"
                    onClick={() =>
                      setAddress(intToIpv4(presetRange.startIpInt))
                    }
                    className="rounded border px-2 py-0.5 text-[11px] hover:bg-accent"
                  >
                    First
                  </button>
                  <button
                    type="button"
                    onClick={() => setAddress(intToIpv4(presetRange.endIpInt))}
                    className="rounded border px-2 py-0.5 text-[11px] hover:bg-accent"
                  >
                    Last
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const span =
                        presetRange.endIpInt - presetRange.startIpInt + 1;
                      const pick =
                        presetRange.startIpInt +
                        Math.floor(Math.random() * span);
                      setAddress(intToIpv4(pick));
                    }}
                    className="rounded border px-2 py-0.5 text-[11px] hover:bg-accent"
                  >
                    Random
                  </button>
                </div>
              </div>
            )}
            <input
              className={inputCls}
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="e.g. 10.0.1.42"
              autoFocus
            />
            {typedDynamicPool && (
              <p className="mt-1 rounded-md border border-amber-500/50 bg-amber-500/10 px-2 py-1 text-xs text-amber-700 dark:text-amber-400">
                {address} is inside the dynamic DHCP pool{" "}
                <span className="font-mono">
                  {typedDynamicPool.start_ip}–{typedDynamicPool.end_ip}
                </span>
                {typedDynamicPool.name ? ` (${typedDynamicPool.name})` : ""}.
                Allowed, but the DHCP server may also lease it — add a matching
                static reservation on the scope so it isn't handed to another
                client.
              </p>
            )}
          </Field>
        )}
        <Field label="Hostname *">
          <input
            className={inputCls}
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            placeholder="Required"
            autoFocus={mode === "next"}
          />
          {hostnameErr && (
            <p className="mt-1 text-xs text-destructive">{hostnameErr}</p>
          )}
          {isDefaultGatewayHostnameInput(hostname) &&
            availableZones.length > 0 && <GatewayHostnameNote />}
        </Field>
        {dnsOn && tenantUser && (
          <Field label="DNS Zone">
            <p className="py-1 text-xs text-muted-foreground">
              DNS zones are not available to tenant users.
            </p>
          </Field>
        )}
        {zoneListUnreadable && (
          <Field label="DNS Zone">
            <p className="py-1 text-xs text-muted-foreground">
              <Globe2 className="mr-1 inline h-3 w-3" />
              Published in this subnet&apos;s DNS zone. Your permissions do not
              list DNS zones, so its name is not shown.
            </p>
          </Field>
        )}
        {/* DNS zone selector — only shown when zones are available */}
        {availableZones.length > 0 && (
          <Field label="DNS Zone">
            {(control) =>
              availableZones.length === 1 ? (
                <p
                  {...control}
                  role="group"
                  className="text-xs text-muted-foreground py-1"
                >
                  <Globe2 className="inline h-3 w-3 mr-1" />
                  {availableZones[0].name.replace(/\.$/, "")}
                  {fqdnPreview && (
                    <span className="ml-2 font-mono text-emerald-600 dark:text-emerald-400">
                      → {fqdnPreview}
                    </span>
                  )}
                </p>
              ) : (
                <div className="space-y-1">
                  <select
                    {...control}
                    className={inputCls}
                    value={dnsZoneId}
                    onChange={(e) => {
                      setDnsZoneId(e.target.value);
                      setDnsZoneTouched(true);
                    }}
                  >
                    <ZoneOptions
                      zones={availableZones}
                      primaryId={effectiveDns?.dns_zone_id}
                      additionalIds={
                        effectiveDns?.dns_additional_zone_ids ?? []
                      }
                      noneOption="None (no DNS record)"
                    />
                  </select>
                  {fqdnPreview && (
                    <p className="text-xs font-mono text-emerald-600 dark:text-emerald-400">
                      → {fqdnPreview}
                    </p>
                  )}
                </div>
              )
            }
          </Field>
        )}
        {/* Issue #25 — extra-zone picker for split-horizon publishing.
            Only surfaced when the subnet opted in + at least 2 zones are
            available (otherwise there's nothing to fan out to). */}
        {splitHorizon && availableZones.length > 1 && (
          <Field label="Also publish in (extra zones)">
            {noDnsZone ? (
              <p className="py-1 text-xs text-muted-foreground">
                Not available with DNS Zone None: the address is published in no
                zone.
              </p>
            ) : (
              <div className="space-y-1 rounded border bg-muted/20 p-2">
                {availableZones
                  .filter((z) => z.id !== dnsZoneId)
                  .map((z) => {
                    const checked = extraZoneIds.includes(z.id);
                    return (
                      <label
                        key={z.id}
                        className="flex items-center gap-2 text-xs cursor-pointer"
                      >
                        <input
                          type="checkbox"
                          className="h-3.5 w-3.5"
                          checked={checked}
                          onChange={(e) => {
                            setExtraZoneIds((prev) =>
                              e.target.checked
                                ? [...prev, z.id]
                                : prev.filter((id) => id !== z.id),
                            );
                          }}
                        />
                        <Globe2 className="h-3 w-3 text-muted-foreground" />
                        <span className="font-mono">
                          {extraZoneLabel(z).replace(/\.(?= \(|$)/, "")}
                        </span>
                      </label>
                    );
                  })}
                <p className="pt-1 text-[11px] text-muted-foreground">
                  Each checked zone publishes its own A/AAAA record. Useful for
                  split-horizon deployments where the same hostname must resolve
                  through both internal and external resolvers.
                </p>
              </div>
            )}
          </Field>
        )}
        <div className="grid grid-cols-2 gap-2">
          <Field label="MAC Address">
            <input
              className={inputCls}
              value={mac}
              onChange={(e) => setMac(e.target.value)}
              placeholder="e.g. aa:bb:cc:dd:ee:ff"
            />
          </Field>
          {showDuid && (
            <Field label="DHCPv6 DUID (optional with a MAC)">
              <input
                className={`${inputCls} font-mono`}
                value={duid}
                onChange={(e) => setDuid(e.target.value)}
                placeholder="e.g. 00:01:00:01:2a:3b:4c:5d:aa:bb:cc:dd:ee:ff"
              />
            </Field>
          )}
          <Field label="Type / Status">
            <select
              className={inputCls}
              value={ipStatus}
              onChange={(e) => setIpStatus(e.target.value)}
            >
              {statusChoices(ALLOCATE_STATUS_OPTIONS, dhcpOn).map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <div className="grid grid-cols-2 gap-2">
          <Field label="Role">
            <select
              className={inputCls}
              value={role}
              onChange={(e) => setRole(e.target.value)}
            >
              <option value="">— None —</option>
              {IP_ROLE_OPTIONS.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            {role === "vrrp" || role === "vip" || role === "anycast" ? (
              <p className="mt-1 text-[11px] text-amber-700 dark:text-amber-400">
                Shared-by-design role — MAC collision warnings are suppressed
                for this IP.
              </p>
            ) : null}
          </Field>
          <Field label="Icon">
            <IconField value={icon} onChange={setIcon} />
          </Field>
          {ipStatus === "reserved" ? (
            <Field label="Reserved until">
              <input
                type="datetime-local"
                className={inputCls}
                value={reservedUntil}
                onChange={(e) => setReservedUntil(e.target.value)}
              />
              <p className="mt-1 text-[11px] text-muted-foreground">
                Optional TTL. The reservation sweep returns this IP to{" "}
                <em>available</em> after this time.
              </p>
            </Field>
          ) : (
            <div />
          )}
        </div>
        {dhcpOn && needsDhcpScope && tenantUser && (
          <p className="text-xs text-muted-foreground">
            DHCP scopes are not available to tenant users. Whether this subnet
            has one is not known here; the server says if it cannot make the
            reservation.
          </p>
        )}
        {dhcpOn && needsDhcpScope && dhcpScopesError && (
          <p className="text-xs text-muted-foreground">
            <ListReadError
              error={dhcpScopesError}
              what="this subnet's DHCP scopes"
            />{" "}
            Whether it has one is not known here; the server says if it cannot
            make the reservation.
          </p>
        )}
        {dhcpOn &&
          needsDhcpScope &&
          !tenantUser &&
          !dhcpScopesError &&
          dhcpScopes.length === 0 && (
            <div className="rounded-md border bg-amber-500/10 border-amber-500/40 px-3 py-2 text-xs">
              No DHCP scope exists for this subnet — a reservation needs one, so
              the server will create the address without one and say so.
              <button
                type="button"
                onClick={() => setShowCreateScope(true)}
                className="ml-1 font-medium text-primary underline hover:no-underline"
              >
                Create a scope
              </button>{" "}
              first if you want the reservation now.
              {showCreateScope && (
                <CreateScopeModal
                  subnetId={subnetId}
                  onClose={() => setShowCreateScope(false)}
                />
              )}
            </div>
          )}
        {needsDhcpScope && !mac && (
          <p className="text-xs text-amber-600">
            MAC address required to create a static DHCP reservation.
          </p>
        )}
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional"
          />
        </Field>
        {dnsOn && tenantUser && (
          <Field label="DNS Aliases">
            <p className="py-1 text-xs text-muted-foreground">
              DNS aliases are not available to tenant users.
            </p>
          </Field>
        )}
        {dnsOn && !tenantRefusal && (
          <Field label="DNS Aliases">
            <div className="space-y-1.5">
              <p className="text-[11px] text-muted-foreground -mt-0.5">
                Extra records pointing to this IP. CNAMEs point to{" "}
                <span className="font-mono">{hostname || "<hostname>"}</span>; A
                records point to the IP. Withdrawn while the IP is an orphan and
                back when it is restored; deleted when the IP is purged.
                {!publishZoneId && !zonesPending && !effectiveDnsError && (
                  <span className="ml-1 text-amber-600">
                    {noDnsZone
                      ? "Not with DNS Zone None: pick a zone, or add them later."
                      : "Requires a DNS zone on this subnet."}
                  </span>
                )}
                {effectiveDnsError && (
                  <span className="ml-1 text-amber-600">
                    <ListReadError
                      error={effectiveDnsError}
                      what="this subnet's DNS settings"
                    />
                  </span>
                )}
              </p>
              {aliases.map((a, idx) => (
                <div key={idx} className="flex items-center gap-2">
                  <select
                    className={cn(inputCls, "w-24")}
                    value={a.record_type}
                    onChange={(e) =>
                      setAliases((prev) =>
                        prev.map((x, i) =>
                          i === idx
                            ? {
                                ...x,
                                record_type: e.target.value as "CNAME" | "A",
                              }
                            : x,
                        ),
                      )
                    }
                  >
                    <option value="CNAME">CNAME</option>
                    <option value="A">A</option>
                  </select>
                  <input
                    className={cn(inputCls, "flex-1 min-w-0")}
                    placeholder="alias (e.g. www, mail)"
                    value={a.name}
                    onChange={(e) =>
                      setAliases((prev) =>
                        prev.map((x, i) =>
                          i === idx ? { ...x, name: e.target.value } : x,
                        ),
                      )
                    }
                  />
                  <button
                    type="button"
                    onClick={() =>
                      setAliases((prev) => prev.filter((_, i) => i !== idx))
                    }
                    className="flex-shrink-0 rounded p-1 text-muted-foreground hover:text-destructive"
                    title="Remove alias"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
              ))}
              <button
                type="button"
                onClick={() =>
                  setAliases((prev) => [
                    ...prev,
                    { name: "", record_type: "CNAME" },
                  ])
                }
                className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:opacity-40"
                {...disabledBecause(
                  !hostname || !publishZoneId,
                  !hostname
                    ? "Enter a hostname first."
                    : effectiveDnsError
                      ? "This subnet's DNS zone could not be read."
                      : "Pick a DNS zone first; aliases are published there.",
                )}
              >
                <Plus className="h-3 w-3" /> Add alias
              </button>
            </div>
          </Field>
        )}
        <CustomFieldsSection
          definitions={cfDefs}
          values={shownCustomFields}
          onChange={(k, v) => setCustomFields((prev) => ({ ...prev, [k]: v }))}
        />
        <TagsField rows={tagRows} onChange={setTagRows} />
        {error && (
          <p role="alert" className="text-xs text-destructive">
            {error}
          </p>
        )}
        {pendingWarnings && (
          <CollisionWarningBanner warnings={pendingWarnings} />
        )}
        <div className="flex justify-end gap-2 pt-2">
          {addressCreated ? (
            // Partial success — the IP row exists; only offer Close so the
            // operator can't re-submit into a collision (#516).
            <button
              onClick={onClose}
              className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90"
            >
              Close
            </button>
          ) : (
            <>
              <button
                onClick={onClose}
                className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
              >
                Cancel
              </button>
              <button
                onClick={() => {
                  setError(null);
                  mutation.mutate(pendingWarnings != null);
                }}
                disabled={!canSubmit || mutation.isPending}
                title={
                  zonesPending
                    ? "Waiting for the subnet's DNS zones to load"
                    : cfDefsFetching
                      ? "Waiting for the custom fields to load"
                      : undefined
                }
                className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
              >
                {mutation.isPending
                  ? "Allocating…"
                  : pendingWarnings
                    ? "Allocate anyway"
                    : "Allocate"}
              </button>
            </>
          )}
        </div>
      </div>
    </Modal>
  );
}

// ─── Colored breadcrumb pills ─────────────────────────────────────────────────

type PillVariant = "space" | "block" | "subnet";

const PILL_STYLES: Record<PillVariant, string> = {
  space:
    "bg-blue-100 text-blue-700 dark:bg-blue-900/40 dark:text-blue-300 hover:bg-blue-200 dark:hover:bg-blue-800/50",
  block:
    "bg-violet-100 text-violet-700 dark:bg-violet-900/40 dark:text-violet-300 hover:bg-violet-200 dark:hover:bg-violet-800/50",
  subnet:
    "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300 cursor-default",
};

interface BreadcrumbItem {
  label: string;
  variant: PillVariant;
  onClick?: () => void;
}

export function BreadcrumbPills({ items }: { items: BreadcrumbItem[] }) {
  // Compress if more than 4 items
  let visible = items;
  if (items.length > 4) {
    visible = [
      items[0],
      { label: "…", variant: items[1].variant },
      ...items.slice(-2),
    ];
  }
  return (
    <div className="mb-2 flex min-w-0 flex-wrap items-center gap-1">
      {visible.map((item, i) => (
        <span key={i} className="contents">
          {item.label === "…" ? (
            <span className="px-1 text-xs text-muted-foreground/60">…</span>
          ) : (
            <button
              onClick={item.onClick}
              disabled={!item.onClick}
              title={item.label}
              className={cn(
                "max-w-full min-w-0 truncate rounded-full px-2 py-0.5 text-xs font-medium transition-colors",
                // The last step is off because it is here, not refused (#6809).
                "disabled:cursor-default disabled:opacity-100",
                PILL_STYLES[item.variant],
              )}
            >
              {item.label}
            </button>
          )}
          {i < visible.length - 1 &&
            item.label !== "…" &&
            visible[i + 1]?.label !== "…" && (
              <ChevronRight className="h-3 w-3 flex-shrink-0 text-muted-foreground/40" />
            )}
        </span>
      ))}
    </div>
  );
}

// ─── Sync dropdown — DNS / DHCP / All ────────────────────────────────────────
//
// Replaces the per-surface "Sync DNS" button with a single ``[Sync ▾]`` menu
// at the subnet level, where the subnet may have both a DNS zone AND one or
// more DHCP scopes attached. DHCP + "All" entries are gated on
// ``hasDhcp`` — blocks/spaces don't carry scopes and keep the old single
// button. Closes on outside click via a mousedown listener on the document.
// #996 — was a local copy of the open-state + outside-mousedown +
// keyboard dance. The DNS zone detail needed the same shape and a third
// copy was about to be written, so the behaviour moved to the shared
// ``HeaderMenu`` under components/ui/ and this became a description of
// the items. Behaviourally identical, plus the keyboard handling the
// local copy never had.
// The IP table's columns. ``pool`` reads DHCP pool membership, so with
// ``core.dhcp`` off it is dropped altogether — header, filter and cell
// (#2130). Every consumer takes this list, so they cannot disagree.
const ADDRESS_COLUMNS = [
  "address",
  "hostname",
  "mac",
  "description",
  "tags",
  "status",
  "pool",
  "dns",
] as const;
/** #7563 — a status change leaves a DHCP reservation in place for a user who
 *  may not delete reservations. While the rights are unread, the dialogs keep
 *  warning of the delete. */
function keepsReservations(perms: ReturnType<typeof usePermissions>): boolean {
  return !perms.unanswered && !perms.can("delete", "dhcp_static");
}

// ``dns`` reads the DNS sync state, so it goes with ``core.dns`` (#2135).
function addressColumns(dhcpOn: boolean, dnsOn: boolean) {
  return ADDRESS_COLUMNS.filter(
    (c) => (dhcpOn || c !== "pool") && (dnsOn || c !== "dns"),
  );
}

function SyncMenu({
  onSyncDns,
  onSyncDhcp,
  onSyncAll,
  hasDhcp,
  hasDns,
  dnsGate,
  dhcpGate,
}: {
  // #2571 — props spread onto the DNS item when the caller may not sync it.
  dnsGate?: { disabled?: boolean; title?: string };
  // #2699 — DHCP and All run `POST /dhcp/servers/{id}/sync-leases`, a
  // superadmin route whatever the caller's grants.
  dhcpGate?: { disabled?: boolean; title?: string };
  onSyncDns: () => void;
  onSyncDhcp: () => void;
  onSyncAll: () => void;
  hasDhcp: boolean;
  hasDns: boolean;
}) {
  return (
    <HeaderMenu
      label="Sync"
      icon={RefreshCw}
      title="Sync IPAM with DNS and/or DHCP servers"
      items={[
        ...(hasDns
          ? [
              {
                key: "dns",
                label: "DNS",
                icon: Globe2,
                onSelect: onSyncDns,
                ...dnsGate,
              },
            ]
          : []),
        ...(hasDhcp
          ? [
              {
                key: "dhcp",
                label: "DHCP",
                icon: Server,
                onSelect: onSyncDhcp,
                ...dhcpGate,
              },
              // "All" is DHCP + the DNS drift: with DNS off it is just DHCP.
              ...(hasDns
                ? [
                    {
                      key: "all",
                      label: "All",
                      icon: RefreshCw,
                      separatorBefore: true,
                      onSelect: onSyncAll,
                      ...dhcpGate,
                    },
                  ]
                : []),
            ]
          : []),
      ]}
    />
  );
}

// ─── Tools dropdown — alphabetical bundle of low-frequency subnet ops ───────
//
// IP-discovery reconciliation modal (issue #23). Reads the per-subnet
// reconciliation report (last sweep) into three buckets and offers a
// "Discover now" trigger that queues an on-demand sweep. The sweep is
// async (Celery), so after triggering we tell the operator to Refresh
// in a moment rather than blocking on it.
const SWEEP_STOPPED_BECAUSE: Record<string, string> = {
  interrupted: "the worker stopped or the sweep failed",
  do_not_probe: "the subnet is marked Do not probe",
  discovery_disabled: "IP discovery was turned off",
  subnet_missing: "the subnet was deleted",
  subnet_resized: "the subnet was resized",
};

// #6268 — the latest sweep did not finish. It wrote nothing, so the buckets
// below rest on what was seen before it.
function UnfinishedSweepNotice({
  sweep,
  everSwept,
}: {
  sweep: NonNullable<SubnetReconciliation["unfinished_sweep"]>;
  everSwept: boolean;
}) {
  const at = new Date(sweep.at).toLocaleString();
  if (sweep.reason === "too_large" || sweep.reason === "ipv6") {
    return (
      <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
        This subnet is not swept:{" "}
        {sweep.reason === "ipv6"
          ? "IPv6 subnets cannot be swept"
          : "it is larger than a /20"}
        . Allocated but not seen cannot be relied on: it may list addresses that
        nothing has looked at.
      </p>
    );
  }
  if (sweep.reason === "running") {
    return (
      <p className="rounded-md border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs text-sky-700 dark:text-sky-300">
        A sweep has been running since {at}. Its results show here when it
        finishes.
      </p>
    );
  }
  const why = SWEEP_STOPPED_BECAUSE[sweep.reason] ?? sweep.reason;
  return (
    <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
      {sweep.reason === "interrupted"
        ? `The sweep started at ${at} did not finish: ${why}.`
        : `The last sweep was stopped at ${at}: ${why}.`}{" "}
      Nothing from it was recorded.{" "}
      {everSwept
        ? "Allocated but not seen cannot be relied on: it may list addresses that nothing has looked at since the last complete sweep."
        : "Allocated but not seen cannot be relied on: no sweep has finished, so it may list addresses that nothing has looked at."}
    </p>
  );
}

function ReconciliationModal({
  subnet,
  canDiscover,
  canEdit,
  onClose,
}: {
  subnet: Subnet;
  /** #4117 — the sweep route takes write on subnets (type level); the
   *  report itself is a read. */
  canDiscover: boolean;
  /** Whether any address row of this subnet offers Edit (#5928). */
  canEdit: boolean;
  onClose: () => void;
}) {
  const {
    data: report,
    isLoading,
    refetch,
    isFetching,
  } = useQuery({
    queryKey: ["subnet-reconciliation", subnet.id],
    queryFn: () => ipamApi.getReconciliation(subnet.id),
  });
  const tenantRefusal = useTenantRefusal();
  const [note, setNote] = useState<string | null>(null);
  const discover = useMutation({
    mutationFn: () => ipamApi.triggerDiscovery(subnet.id),
    onSuccess: (r) =>
      setNote(
        r.status === "queued"
          ? "Sweep queued — it runs in the background. Refresh to see results; a large subnet, or one queued behind others, takes a few minutes."
          : "Couldn't queue the sweep (task broker unreachable).",
      ),
    onError: (e) => setNote(formatApiError(e, "Failed to queue the sweep")),
  });

  const buckets: {
    key: keyof SubnetReconciliation["counts"];
    title: string;
    hint: string;
    rows: ReconciliationEntry[];
    tone: string;
  }[] = report
    ? [
        {
          key: "in_ipam_not_seen",
          title: "Allocated but not seen",
          hint: "Tracked as allocated/reserved/static but nothing answered within the stale window.",
          rows: report.in_ipam_not_seen,
          tone: "text-amber-600 dark:text-amber-400",
        },
        {
          key: "discovered_not_allocated",
          title: "Discovered, not allocated",
          hint: canEdit
            ? "Live on the wire but never formally allocated. Promote via Edit, or leave as a heads-up."
            : "Live on the wire but never formally allocated.",
          rows: report.discovered_not_allocated,
          tone: "text-sky-600 dark:text-sky-400",
        },
        {
          key: "status_mismatch",
          title: "Marked available but active",
          hint: "IPAM says these are free, but a host is answering. Likely a silent squatter.",
          rows: report.status_mismatch,
          tone: "text-rose-600 dark:text-rose-400",
        },
      ]
    : [];

  return (
    <Modal title={`Reconciliation — ${subnet.network}`} onClose={onClose} wide>
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-2">
          <p className="text-xs text-muted-foreground">
            {report?.last_discovery_at
              ? `Last complete sweep: ${new Date(report.last_discovery_at).toLocaleString()}`
              : "No sweep has finished yet for this subnet."}
          </p>
          <div className="flex items-center gap-2">
            <HeaderButton
              icon={RefreshCw}
              onClick={() => refetch()}
              disabled={isFetching}
            >
              Refresh
            </HeaderButton>
            <HeaderButton
              icon={Radar}
              variant="primary"
              onClick={() => discover.mutate()}
              disabled={discover.isPending}
              {...permissionGate(
                !tenantRefusal && canDiscover,
                tenantRefusal ?? NEEDS_SUBNET_WRITE,
              )}
            >
              {discover.isPending ? "Queuing…" : "Discover now"}
            </HeaderButton>
          </div>
        </div>
        {note && (
          <p className="rounded-md border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs text-sky-700 dark:text-sky-300">
            {note}
          </p>
        )}
        {isLoading && (
          <p className="text-sm text-muted-foreground">Loading report…</p>
        )}
        {report?.unfinished_sweep && (
          <UnfinishedSweepNotice
            sweep={report.unfinished_sweep}
            everSwept={!!report.last_discovery_at}
          />
        )}
        {!!report?.not_probed && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
            {countNoun(report.not_probed, "address", "addresses")} could not be
            pinged in the last sweep, so{" "}
            {report.not_probed === 1 ? "it is" : "they are"} not listed under
            Allocated but not seen.
          </p>
        )}
        {report && (
          <div className="space-y-4">
            {buckets.map((b) => (
              <section key={b.key}>
                <div className="mb-1 flex items-baseline gap-2">
                  <h4 className={cn("text-sm font-semibold", b.tone)}>
                    {b.title}
                  </h4>
                  <span className="text-xs text-muted-foreground">
                    {report.counts[b.key]}
                  </span>
                </div>
                <p className="mb-1.5 text-[11px] text-muted-foreground">
                  {b.hint}
                </p>
                {b.rows.length === 0 ? (
                  <p className="text-xs text-muted-foreground italic">None.</p>
                ) : (
                  <div className="overflow-x-auto rounded-md border">
                    <table className="w-full min-w-[480px] text-xs">
                      <thead className="bg-muted/50 text-left text-muted-foreground">
                        <tr>
                          <th className="px-2 py-1 font-medium">Address</th>
                          <th className="px-2 py-1 font-medium">Status</th>
                          <th className="px-2 py-1 font-medium">Hostname</th>
                          <th className="px-2 py-1 font-medium">MAC</th>
                          <th className="px-2 py-1 font-medium">Last seen</th>
                        </tr>
                      </thead>
                      <tbody>
                        {b.rows.map((r) => (
                          <tr key={r.id} className="border-t">
                            <td className="px-2 py-1 font-mono">{r.address}</td>
                            <td className="px-2 py-1">{r.status}</td>
                            <td className="px-2 py-1">{r.hostname || "—"}</td>
                            <td className="px-2 py-1 font-mono">
                              {r.mac_address || "—"}
                            </td>
                            <td className="px-2 py-1">
                              {r.last_seen_at
                                ? `${new Date(r.last_seen_at).toLocaleString()}${
                                    r.last_seen_method
                                      ? ` (${r.last_seen_method})`
                                      : ""
                                  }`
                                : "never"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            ))}
          </div>
        )}
      </div>
    </Modal>
  );
}

// #1155 — why a header write control is disabled for this caller: the
// tooltip ``permissionGate`` puts on it in place of its own.
const NEEDS_SPACE_WRITE = "Requires write permission on IP spaces";
const NEEDS_BLOCK_WRITE = "Requires write permission on IP blocks";
const NEEDS_SUBNET_WRITE = "Requires write permission on subnets";
const NEEDS_ADDRESS_SEARCH = "Requires read permission on IP addresses";
const NEEDS_ADDRESS_READ_TO_EDIT =
  "Opening an address's edit form needs read permission on IP addresses";
const NEEDS_ADDRESS_WRITE =
  "Requires write permission on this subnet or on an address set in it";
// A scan is started with write and watched with read: a role holding only
// write would start one it cannot see (#3279).
const NEEDS_NMAP_WRITE =
  "Requires write and read permission on nmap scans (read shows the result)";
const NEEDS_ADDRESS_DELETE =
  "Requires delete permission on subnets, and write on this subnet or on an address set in it";
const NEEDS_DNS_SYNC =
  "Requires read permission on subnets and IP addresses, and write permission on subnets";
// A block's and a space's Sync DNS ask the same of their own type (#3334).
const NEEDS_BLOCK_DNS_SYNC =
  "Requires read permission on IP blocks and IP addresses, and write permission on IP blocks";
const NEEDS_SPACE_DNS_SYNC =
  "Requires read permission on IP spaces and IP addresses, and write permission on IP spaces";
const NEEDS_NEXT_ADDRESS =
  "Requires write permission on subnets, or on an address set in this subnet (a grant on this one subnet allows a specific IP only)";
const NEEDS_SUBNET_DELETE = "Requires delete permission on subnets";
const NEEDS_BLOCK_DELETE = "Requires delete permission on IP blocks";
const NEEDS_SPACE_DELETE = "Requires delete permission on IP spaces";
const NEEDS_ORPHAN_PURGE = "Requires delete and write permission on subnets";

/** Gate for a block's / space's selection Delete (n) (#3884): delete on
 *  subnets when a subnet is ticked, delete on IP blocks when a block is. */
function selectionDeleteGateFor(
  perms: { can: (action: string, type: string) => boolean },
  hasSubnets: boolean,
  hasBlocks: boolean,
) {
  const subnetsOk = !hasSubnets || perms.can("delete", "subnet");
  const blocksOk = !hasBlocks || perms.can("delete", "ip_block");
  if (subnetsOk && blocksOk) return {};
  return permissionGate(
    false,
    !subnetsOk && !blocksOk
      ? `${NEEDS_SUBNET_DELETE}, and delete permission on IP blocks`
      : !subnetsOk
        ? NEEDS_SUBNET_DELETE
        : NEEDS_BLOCK_DELETE,
  );
}

// The IPAM router's gate for an address delete and Bulk delete
// (``DELETE /addresses/{id}``, ``POST /addresses/bulk-delete``): any ``delete``
// grant on ``subnet`` or on an address set, scoped or not (the
// ``_ADDRESS_SET_ROUTES`` / ``_SUBNET_ADDRESS_ROUTES`` admits,
// ``has_any_grant_for``, #103 / #5338). The handler then wants write on the row AND a
// delete grant covering it: delete on its subnet, or on an address set that
// contains it. This is the coarse test; a row's own delete is decided by
// ``permitsDeleteIp`` where the subnet's sets are known.
// Clean Orphans is not on that allow-list: it takes ``delete`` on ``subnet``.
// Pre-parsed address-set bounds (BigInt, IPv4 + IPv6), so a per-row
// membership test does not re-parse the same strings on every render.
type SetRanges = {
  contiguous: Array<{ lo: bigint; hi: bigint }>;
  explicit: Set<bigint>;
};

function buildSetRanges(
  sets: Array<{
    range_kind: string;
    start_address: string | null;
    end_address: string | null;
    explicit_addresses: string[];
  }>,
): SetRanges {
  const contiguous: Array<{ lo: bigint; hi: bigint }> = [];
  const explicit = new Set<bigint>();
  for (const s of sets) {
    if (s.range_kind === "explicit") {
      for (const raw of s.explicit_addresses) {
        const v = ipToBigInt(raw);
        if (v !== null) explicit.add(v);
      }
      continue;
    }
    if (!s.start_address || !s.end_address) continue;
    let lo = ipToBigInt(s.start_address);
    let hi = ipToBigInt(s.end_address);
    if (lo === null || hi === null) continue;
    if (lo > hi) [lo, hi] = [hi, lo];
    contiguous.push({ lo, hi });
  }
  return { contiguous, explicit };
}

function addressInSetRanges(ranges: SetRanges, address: string): boolean {
  const ip = ipToBigInt(address);
  if (ip === null) return false;
  if (ranges.explicit.has(ip)) return true;
  for (const { lo, hi } of ranges.contiguous) {
    if (ip >= lo && ip <= hi) return true;
  }
  return false;
}

function canDeleteInIpam(perms: {
  can: (action: string, type: string, id?: string | null) => boolean;
  hasAnyGrantFor: (action: string, type: string) => boolean;
}): boolean {
  return (
    perms.hasAnyGrantFor("delete", "subnet") ||
    perms.hasAnyGrantFor("delete", "address_set")
  );
}

// Collapses Clean Orphans / Merge / Resize / Scan with nmap / Split into a
// single dropdown so the subnet header doesn't accumulate a row of 9+ buttons
// as we add features. Items are alphabetical to make discovery predictable —
// operators don't have to scan a custom ordering.
//
// #996 — the open/close behaviour now comes from the shared ``HeaderMenu``
// instead of a fourth hand-rolled copy of it, so this is just the item list
// plus the AI gate. That also gives it the keyboard navigation the local
// copy never had.
function ToolsMenu({
  can,
  onBulkAllocate,
  onCleanOrphans,
  onMerge,
  onReconcile,
  onResize,
  onScan,
  onSplit,
  onAskAi,
}: {
  /** #1155 — which of the writing tools the caller's grants will pass;
   *  the rest stay listed, disabled, with the reason as their tooltip.
   *  Reconcile opens a review and Ask AI reads, so neither is gated (the
   *  review gates its own "Discover now", #4117). */
  can: { allocate: boolean; reshape: boolean; scan: boolean; purge: boolean };
  onBulkAllocate: () => void;
  onCleanOrphans: () => void;
  onMerge: () => void;
  onReconcile: () => void;
  onResize: () => void;
  onScan: () => void;
  onSplit: () => void;
  // Optional "Ask AI about this" entry — demoted here from a header
  // primary action (no persona defended its prominence, #465). Only
  // rendered when an AI provider is configured.
  onAskAi?: () => void;
}) {
  const aiAvailable = useAiAvailable();
  // #3279 — every nmap route answers "Feature 'tools.nmap' is disabled."
  // with the module off, so the entry is not offered at all.
  const nmapOn = useModuleOn("tools.nmap");
  // The nmap routes refuse every tenant user (#5977).
  const tenantRefusal = useTenantRefusal();
  const reshape = permissionGate(can.reshape, NEEDS_SUBNET_WRITE);
  return (
    <HeaderMenu
      label="Tools"
      icon={Wrench}
      title="Subnet tools — scan, clean, reshape"
      items={[
        {
          key: "bulk-allocate",
          label: "Bulk allocate…",
          icon: Layers,
          onSelect: onBulkAllocate,
          ...permissionGate(can.allocate, NEEDS_NEXT_ADDRESS),
        },
        {
          key: "clean-orphans",
          label: "Clean Orphans",
          icon: Trash2,
          onSelect: onCleanOrphans,
          ...permissionGate(can.purge, NEEDS_ORPHAN_PURGE),
        },
        {
          key: "merge",
          label: "Merge…",
          icon: GitMerge,
          onSelect: onMerge,
          ...reshape,
        },
        {
          key: "reconcile",
          label: "Reconcile (IP discovery)",
          icon: Radar,
          onSelect: onReconcile,
        },
        {
          key: "resize",
          label: "Resize…",
          icon: Maximize2,
          onSelect: onResize,
          ...reshape,
        },
        ...(nmapOn
          ? [
              {
                key: "scan",
                label: "Scan with nmap",
                icon: Radar,
                onSelect: onScan,
                ...permissionGate(
                  !tenantRefusal && can.scan,
                  tenantRefusal ?? NEEDS_NMAP_WRITE,
                ),
              },
            ]
          : []),
        {
          key: "split",
          label: "Split…",
          icon: Scissors,
          onSelect: onSplit,
          ...reshape,
        },
        ...(onAskAi && aiAvailable
          ? [
              {
                key: "ask-ai",
                label: "Ask AI about this…",
                icon: Sparkles,
                iconClassName: "text-primary",
                separatorBefore: true,
                onSelect: onAskAi,
              },
            ]
          : []),
      ]}
    />
  );
}

// Generic header overflow menu — gives the Block / Space headers the same
// "secondary actions live behind a Tools ▾ dropdown" grammar the Subnet header
// uses, instead of a flat row of buttons (#465 level-invariant toolbar).
//
// #996 — now a thin adapter over the shared ``HeaderMenu`` rather than a
// local copy of the open-state + outside-mousedown dance. This file alone
// carried THREE of those (this, ``SyncMenu``, and ``ToolsMenu`` above) and
// the DNS zone detail was about to make a fourth, which is what turned
// "extract SyncMenu" into "there is a primitive and everything uses it".
// Renamed off ``HeaderMenu`` because the shared primitive owns that name.
//
// The ``| null`` item shape and ``onClick`` naming are kept so its call
// site is untouched: it builds the list with an inline conditional that
// reads better as ``cond ? {...} : null`` than as a spread. Entries with no
// handler are dropped, and a menu left with nothing renders nothing.
function ActionsMenu({
  label = "Tools",
  items,
}: {
  label?: string;
  items: Array<{
    label: string;
    icon?: LucideIcon;
    onClick?: () => void;
    title?: string;
    disabled?: boolean;
  } | null>;
}) {
  return (
    <HeaderMenu
      label={label}
      icon={Wrench}
      items={items.flatMap((it) =>
        it && it.onClick
          ? [
              {
                key: it.label,
                label: it.label,
                icon: it.icon,
                title: it.title,
                disabled: it.disabled,
                onSelect: it.onClick,
              },
            ]
          : [],
      )}
    />
  );
}

// ─── IP <-> int helpers + pool-boundary row type ────────────────────────────
//
// IPv4-only utilities for interleaving pool markers with IP rows in the
// subnet IP list. IPv6 pool markers are out of scope until the IPv6
// allocation story lands.

function ipStringToInt(ip: string): number {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n) || n < 0 || n > 255))
    return NaN;
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}

// Parse a dotted IPv4 quad to its 32-bit BigInt value, or null if malformed.
function ipv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let acc = 0n;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    acc = (acc << 8n) | BigInt(n);
  }
  return acc;
}

// Parse any IPv4 or IPv6 literal to its integer value as a BigInt, mirroring
// Python's ``int(ipaddress.ip_address(...))`` so the client-side address-set
// membership test matches the backend gate (``_user_can_write_ip``) exactly.
// Handles ``::`` zero-run expansion and embedded IPv4-mapped suffixes
// (e.g. ``::ffff:192.0.2.10``). Returns null on truly-unparseable input so
// callers can fail closed.
function ipToBigInt(ip: string): bigint | null {
  const raw = ip.trim();
  if (raw === "") return null;
  // Strip a zone id (``fe80::1%eth0``) — not significant for containment.
  const addr = raw.includes("%") ? raw.slice(0, raw.indexOf("%")) : raw;

  if (!addr.includes(":")) {
    return ipv4ToBigInt(addr);
  }

  // IPv6. Split off an optional trailing embedded IPv4 quad and fold it into
  // two 16-bit groups.
  let head = addr;
  const tailGroups: string[] = [];
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = ipv4ToBigInt(tail);
    if (v4 === null) return null;
    tailGroups.push(((v4 >> 16n) & 0xffffn).toString(16));
    tailGroups.push((v4 & 0xffffn).toString(16));
    head = addr.slice(0, lastColon + 1); // keep trailing ':' for split
  }

  // Expand the ``::`` zero run (at most one allowed).
  const doubleColonCount = (head.match(/::/g) ?? []).length;
  if (doubleColonCount > 1) return null;

  let groups: string[];
  if (doubleColonCount === 1) {
    const [left, right] = head.split("::");
    const leftGroups = left === "" ? [] : left.split(":");
    const rightGroups =
      right === "" ? [] : right.split(":").filter((g) => g !== "");
    const known = leftGroups.length + rightGroups.length + tailGroups.length;
    const missing = 8 - known;
    if (missing < 0) return null;
    groups = [
      ...leftGroups,
      ...Array(missing).fill("0"),
      ...rightGroups,
      ...tailGroups,
    ];
  } else {
    // No ``::`` — head may carry a trailing ':' from the embedded-v4 split.
    const trimmed = head.endsWith(":") ? head.slice(0, -1) : head;
    const headGroups = trimmed === "" ? [] : trimmed.split(":");
    groups = [...headGroups, ...tailGroups];
  }

  if (groups.length !== 8) return null;
  let acc = 0n;
  for (const g of groups) {
    if (g === "" || !/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    acc = (acc << 16n) | BigInt(parseInt(g, 16));
  }
  return acc;
}

function intToIpv4(n: number): string {
  return [
    (n >>> 24) & 0xff,
    (n >>> 16) & 0xff,
    (n >>> 8) & 0xff,
    n & 0xff,
  ].join(".");
}

type PoolMeta = {
  id: string;
  name: string;
  pool_type: string;
  start_ip: string;
  end_ip: string;
  _start: number;
  _end: number;
};

type AddressOrPoolRow =
  | { kind: "ip"; addr: IPAddress }
  | {
      kind: "pool-boundary";
      pool: PoolMeta;
      boundary: "start" | "end";
    }
  // Visual marker between two non-adjacent IPAM rows (eg .10 and .12,
  // showing .11 is unallocated). Subtle by design — it's a heads-up
  // for "you deleted something and might have missed the hole", not
  // a primary navigation aid. Skipped inside dynamic DHCP pools where
  // gaps are owned by the DHCP server and aren't operator-allocatable.
  | {
      kind: "gap";
      startIpInt: number;
      endIpInt: number;
    };

// ─── Subnet Detail Panel (right pane) ────────────────────────────────────────

// The check behind "Allocate IP" in one subnet: write on the subnet, or on an
// address set in it (#103), as the allocation routes ask. Shared by the header
// button and the tree's right-click item (#6807).
function useAllocateRight(subnetId: string) {
  const tenantUser = useTenantUser();
  const perms = usePermissions();
  // Address sets on this subnet (#103). Fetched here (not just inside the
  // Address Sets panel) because the IP table's per-row gray-out derives
  // editability from "does the operator hold write/admin on a set whose
  // range contains this IP?" — computed client-side from these rows.
  // #3762 — address sets are a feature module; while it is off the list route
  // answers 404, the tab goes, and "no sets" (nothing widens write access).
  const addressSetsOn = useModuleOn("ipam.address_sets");
  const {
    data: addressSetsData,
    error: addressSetsError,
    isLoading: setsLoading,
  } = useQuery({
    queryKey: ["address-sets", subnetId],
    queryFn: () => addressSetsApi.list({ subnet_id: subnetId }),
    enabled: addressSetsOn && !tenantUser,
  });
  const addressSets = useMemo(
    () => (addressSetsOn ? (addressSetsData ?? []) : []),
    [addressSetsOn, addressSetsData],
  );

  // Subnet-wide write gate (one lookup, reused for every row).
  const subnetWritable = perms.can("write", "subnet", subnetId);
  // Address sets the operator may write (holds write/admin on the row id).
  // Empty until ``perms`` resolves — fail-closed, like ``subnetWritable``.
  const writableSets = addressSets.filter((s) =>
    perms.can("write", "address_set", s.id),
  );
  // #5207 — the set list answers 403 to a delegate holding ``write`` (not
  // ``admin``) on its set: the list route asks ``read`` on address sets. Its
  // sets cannot be found then, but the allocation routes still admit it
  // (``_ADDRESS_SET_ROUTES``) and check each address against its set, so the
  // grant itself opens the control and the server refuses an IP outside it.
  // Nothing readable maps the grant's set to its subnet, so this opens the
  // control in every subnet; the dialog then says which addresses it may take.
  // A tenant user is refused the list too and is not asked for it (#6316).
  const setDelegateUnlisted =
    addressSetsOn &&
    (tenantUser || isRefused(addressSetsError)) &&
    perms.hasAnyGrantFor("write", "address_set");
  const canAllocate =
    subnetWritable || writableSets.length > 0 || setDelegateUnlisted;
  return {
    addressSetsOn,
    addressSets,
    subnetWritable,
    writableSets,
    setDelegateUnlisted,
    canAllocate,
    // The sets that could still grant it have not answered yet.
    checking: setsLoading && !canAllocate,
  };
}

// #6807 — mounted only while the menu is open, so a tree of subnets does not
// read every subnet's address sets.
function AllocateIpMenuItem({
  subnetId,
  onSelect,
}: {
  subnetId: string;
  onSelect: () => void;
}) {
  const { canAllocate, checking } = useAllocateRight(subnetId);
  return (
    <ContextMenuItem
      onSelect={onSelect}
      {...permissionGate(canAllocate, NEEDS_ADDRESS_WRITE)}
      {...(checking ? { title: PERMISSIONS_CHECKING } : {})}
    >
      Allocate IP
    </ContextMenuItem>
  );
}

export function SubnetDetail({
  subnet,
  spaceName,
  block,
  blockAncestors,
  highlightAddressId,
  onSelectSpace,
  onSelectBlock,
  onSubnetEdited,
  onSubnetDeleted,
  openAllocate = false,
  onAllocateOpened,
}: {
  subnet: Subnet;
  spaceName?: string;
  block?: IPBlock;
  blockAncestors?: IPBlock[];
  highlightAddressId?: string | null;
  onSelectSpace?: () => void;
  onSelectBlock?: (b: IPBlock) => void;
  onSubnetEdited: (updated: Subnet) => void;
  onSubnetDeleted?: () => void;
  // #6807 — the tree's "Allocate IP" asks for this subnet's dialog.
  openAllocate?: boolean;
  onAllocateOpened?: () => void;
}) {
  const tenantUser = useTenantUser();
  const qc = useQueryClient();
  // #2135 — everything DNS on this panel (zone-name reads, the DNS column,
  // the Sync DNS entries, the Aliases tab) goes with core.dns.
  const dnsOn = useModuleOn("core.dns");
  // #516 — id→name map for the subnet's DNS zones so IPDetailModal can show
  // real zone names instead of "—" (its zoneNameById prop was never passed).
  const subnetDnsGroupIds = useMemo(
    () => subnet.dns_group_ids ?? [],
    [subnet.dns_group_ids],
  );
  const subnetZonesQuery = useQuery({
    queryKey: ["dns-zones", "subnet-detail", subnet.id, subnetDnsGroupIds],
    queryFn: async () => {
      const lists = await Promise.all(
        subnetDnsGroupIds.map((gid) =>
          dnsApi.listZones(gid, undefined, subnet.id),
        ),
      );
      return lists.flat();
    },
    enabled: dnsOn && !tenantUser && subnetDnsGroupIds.length > 0,
  });
  const zoneNameById = useMemo(() => {
    const m: Record<string, string> = {};
    for (const z of subnetZonesQuery.data ?? []) m[z.id] = z.name;
    return m;
  }, [subnetZonesQuery.data]);
  // Effective do-not-probe verdict (#722). Resolved server-side because
  // an ancestor block or space can suppress a subnet whose own flag is
  // false — the case the badge most needs to catch.
  const probePolicyQuery = useQuery({
    queryKey: ["subnet-probe-policy", subnet.id],
    queryFn: () => ipamApi.getSubnetProbePolicy(subnet.id),
    staleTime: 30_000,
  });
  const probePolicy = probePolicyQuery.data;
  const [showAddModal, setShowAddModal] = useState(false);
  // Optional seed for ``AddAddressModal`` — set when the operator clicks
  // a gap-marker row so the modal opens in manual mode constrained to
  // that contiguous free range.
  const [addModalRange, setAddModalRange] = useState<{
    startIpInt: number;
    endIpInt: number;
  } | null>(null);
  useEffect(() => {
    if (!openAllocate) return;
    setAddModalRange(null);
    setShowAddModal(true);
    onAllocateOpened?.();
  }, [openAllocate, onAllocateOpened]);
  const [showEditSubnet, setShowEditSubnet] = useState(false);
  const [showResizeSubnet, setShowResizeSubnet] = useState(false);
  const [showReconcile, setShowReconcile] = useState(false);
  const [showSplitSubnet, setShowSplitSubnet] = useState(false);
  const [showMergeSubnet, setShowMergeSubnet] = useState(false);
  // Scan-the-whole-subnet trigger from the Tools menu. Re-uses the
  // existing NmapScanModal with the subnet CIDR + subnet_sweep preset
  // pre-filled so the operator just hits "Start scan".
  const [showSubnetScan, setShowSubnetScan] = useState(false);
  // Bulk-allocate (range + name template) from the Tools menu.
  const [showBulkAllocate, setShowBulkAllocate] = useState(false);
  const [showDnsSync, setShowDnsSync] = useState(false);
  const [showDhcpSync, setShowDhcpSync] = useState(false);
  const [showSyncAll, setShowSyncAll] = useState(false);
  const [showOrphans, setShowOrphans] = useState(false);
  // Search-landing highlight — ``highlightAddressId`` is passed down
  // by IPAMPage, which captured it from ``location.state`` before
  // calling ``selectSubnet`` (selectSubnet triggers
  // ``setSearchParams(..., { replace: true })`` which silently drops
  // ``location.state``, so we can't lazy-read it here).
  const { register: registerHighlightRow, isActive: isHighlightedRow } =
    useRowHighlight(highlightAddressId ?? null);

  // Lightweight drift count for the banner — cheap enough to refetch on
  // every subnet detail load. Invalidated when the user applies a sync,
  // so the banner clears without a manual refresh.
  const { data: dnsDriftSummary } = useQuery({
    queryKey: ["dns-sync-summary", subnet.id],
    queryFn: () => ipamApi.dnsSyncSummary(subnet.id),
    refetchOnMount: "always",
    enabled: dnsOn && !tenantUser,
  });
  // Effective-permission self-introspection (#449). Drives gray-out of
  // edit affordances on addresses the operator can't write — the server
  // is always the real gate (403 on the mutation), this only hides the
  // affordance. Fail-closed: ``can`` returns false while loading.
  const perms = usePermissions();

  // #6807 — the right to allocate here, asked as the tree's right-click item
  // asks it.
  const {
    addressSetsOn,
    addressSets,
    subnetWritable,
    writableSets,
    setDelegateUnlisted,
    canAllocate,
  } = useAllocateRight(subnet.id);
  // Stable cache key for the memo below: the ``perms.can`` closure is a fresh
  // identity every render, so we can't depend on ``writableSets`` directly
  // (it re-allocates each render and would defeat the memo). Hash the writable
  // sets' ids + bounds into a string instead so re-parsing only happens when
  // the writable set membership or its ranges actually change.
  const writableSetsKey = writableSets
    .map(
      (s) =>
        `${s.id}|${s.range_kind}|${s.start_address ?? ""}|${s.end_address ?? ""}|${s.explicit_addresses.join(",")}`,
    )
    .join(";");

  // Pre-parse every writable address set's bounds once (BigInt, IPv4+IPv6),
  // so per-row ``ipInWritableSet`` checks don't re-parse the same strings on
  // every render (was O(IPs × sets × parse) per render). Mirrors the backend
  // gate (``_user_can_write_ip``): contiguous = ``lo <= ip <= hi`` on the
  // integer value, explicit = exact integer membership — both computed via
  // ``ipToBigInt`` so the client and server agree for IPv4 and IPv6 alike.
  const writableRanges = useMemo(
    () => buildSetRanges(writableSets),
    // ``writableSets`` is intentionally read inside but keyed via the stable
    // ``writableSetsKey`` string so the memo only re-runs on real changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [writableSetsKey],
  );

  // True when the operator may edit the given IP: subnet-write, OR the IP
  // falls inside a writable address set's range. Unparseable input fails
  // closed (no set match) as a last resort, consistent with the backend
  // skipping unparseable bounds.
  const ipInWritableSet = (address: string): boolean =>
    addressInSetRanges(writableRanges, address);

  // The full per-IP write decision used by gray-out + checkbox + menu.
  // Editing an existing address and bulk edit are routes the server admits to
  // a grant scoped to this one subnet (#5338): its handlers check the grant
  // against the address's subnet, as the create does. The allocation tools
  // (next free, bulk allocate, import) are not on that list (#3902), so
  // ``subnetTypeWritable`` still gates those.
  const subnetTypeWritable = perms.can("write", "subnet");
  const permitsWriteIp = (address: string): boolean =>
    subnetWritable || ipInWritableSet(address);

  // The Edit dialog starts with a read of the address by id, which the server
  // answers to a type-level ``ip_address`` read, or to a read scoped to this
  // one subnet when the caller has no type-level subnet read (#5206, #3058).
  // A type-level subnet read alone lists the rows but cannot open one (#5700),
  // so the controls that open the dialog say which grant is missing instead.
  const canReadAddressById =
    perms.can("read", "ip_address") ||
    (!perms.can("read", "subnet") && perms.can("read", "subnet", subnet.id));
  const editFormGate = permissionGate(
    canReadAddressById,
    NEEDS_ADDRESS_READ_TO_EDIT,
  );

  // The same for removing the row: delete on this subnet (type-level or
  // scoped to it, #5338), or a delete grant on an address set that contains
  // the address (the server asks the same).
  const subnetDeletable = perms.can("delete", "subnet", subnet.id);
  const deletableSets = addressSets.filter((s) =>
    perms.can("delete", "address_set", s.id),
  );
  const deletableSetsKey = deletableSets
    .map(
      (s) =>
        `${s.id}|${s.range_kind}|${s.start_address ?? ""}|${s.end_address ?? ""}|${s.explicit_addresses.join(",")}`,
    )
    .join(";");
  const deletableRanges = useMemo(
    () => buildSetRanges(deletableSets),
    // Keyed by ``deletableSetsKey`` for the reason ``writableRanges`` is.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [deletableSetsKey],
  );
  const permitsDeleteIp = (address: string): boolean =>
    subnetDeletable || addressInSetRanges(deletableRanges, address);

  // #1155 — the header's write actions, each on the check the server makes
  // for it, so a read-only operator is not handed a form that ends in
  // "Permission denied":
  //   * Edit — write on THIS subnet (PUT /subnets/{id} takes a grant scoped
  //     to it, #2438); the reshaping tools (resize / split / merge / clean
  //     orphans) change the subnet itself and ask for write on subnets at
  //     the type level, which is what their routes still want;
  //   * Allocate IP, Bulk allocate, Import addresses — write on this subnet
  //     or on an address set in it (#103), as the allocation routes do;
  //   * Scan with nmap — the nmap scan permission.
  const canWriteSubnets = perms.can("write", "subnet");
  // Edit asks what ``PUT /subnets/{id}`` asks, and that route takes a grant
  // scoped to this one subnet (#2438, #2569). The reshaping tools below keep
  // the type-level ask: the server still refuses them to a scoped holder.
  const canEditSubnet = perms.can("write", "subnet", subnet.id);
  // Next available, Bulk allocate and Import: not on a scoped grant's list.
  const canAllocateBulk =
    subnetTypeWritable || writableSets.length > 0 || setDelegateUnlisted;
  const canScan =
    perms.can("write", "manage_nmap_scans") &&
    perms.can("read", "manage_nmap_scans");
  // #2571 — DNS sync: the drift preview reads the subnet and its addresses
  // and the commit is write on subnets, all at the type level (a grant scoped
  // to one subnet reaches neither, #2497; #3058).
  // Tenant users are refused the sync and discovery routes (#5977).
  const tenantRefusal = useTenantRefusal();
  const canDnsSync =
    !tenantRefusal &&
    perms.can("read", "subnet") &&
    perms.can("read", "ip_address") &&
    canWriteSubnets;
  const dnsSyncGate = permissionGate(
    canDnsSync,
    tenantRefusal ?? NEEDS_DNS_SYNC,
  );
  // #2699 — the lease sync behind Sync > DHCP / All takes a superadmin.
  const dhcpSyncGate = permissionGate(perms.isSuperadmin, NEEDS_SUPERADMIN);
  // A row's Delete, the orphan purge and Bulk delete are deletes: the router
  // gate wants ``delete``, the handler write on the row and delete on its
  // subnet or an address set holding it (#3409), see ``permitsDeleteIp``.
  // Clean Orphans asks its own, below.

  const [editingAddress, setEditingAddress] = useState<IPAddress | null>(null);
  const [viewingAddress, setViewingAddress] = useState<IPAddress | null>(null);
  // #1287 — re-provision a lease-mirror row onto a static address.
  const [reprovisionAddr, setReprovisionAddr] = useState<IPAddress | null>(
    null,
  );
  const [scanFromDetail, setScanFromDetail] = useState<IPAddress | null>(null);
  const [showFilters, setShowFilters] = useState(false);
  // Per-user sticky toggle to hide the protocol-padding rows (network /
  // broadcast) that auto-pad every subnet table. Operator-set "reserved"
  // allocations stay visible — they are real entries, not padding.
  const [hideReserved, setHideReserved] = useSessionState<boolean>(
    "ipam-hide-reserved",
    false,
  );
  // "Hide free ranges" (#2137): a per-subnet session override of the subnet's
  // own setting / default rule. Keyed by subnet id so flipping it on one
  // subnet does not leak to the next; absent = follow the setting.
  // #5022 - per-user toggle for the icon column (remembered by the browser).
  const [showIcons, setShowIcons] = useLocalBoolPref(SHOW_ICONS_KEY, true);
  const [freeRangeOverride, setFreeRangeOverride] = useSessionState<
    Record<string, boolean>
  >("ipam-hide-free-ranges", {});
  const hideFreeRanges =
    freeRangeOverride[subnet.id] ?? !resolveShowFreeRanges(subnet);
  // Rows the "Hide network/broadcast" toggle removes. Defined once so the
  // Select-all `selectable` set can exclude exactly what the table hides —
  // otherwise Select-all would pick hidden rows and a bulk delete/edit would
  // hit addresses the operator can't see (#465 review).
  const isPaddingRow = (a: { status: string }) =>
    a.status === "network" || a.status === "broadcast";
  // Surfaced banner for a rejected inline edit (collision 409 / static_dhcp
  // needs-MAC 422 / DHCP-lease 409 / RBAC 403) — without it the cell silently
  // reverts on refetch and the operator thinks the edit saved.
  // It and a refused Restore (``actionError``) name no address, so each is kept
  // with the subnet it was said about and shown on that one only (#6876).
  const [inlineEditError, setInlineEditError] = useState<{
    subnetId: string;
    text: string;
  } | null>(null);
  // #516 — surface delete/purge/restore failures (403/409/etc.) instead of
  // silently swallowing them.
  const [actionError, setActionError] = useState<{
    subnetId: string;
    text: string;
  } | null>(null);
  // #6120 — what an inline edit or a restore changed on the reservation, or
  // (#6492) why an inline edit made none.
  const [reservationNote, setReservationNote] = useState<string | null>(null);
  const noteReservationChange = (row: IPAddress) => {
    if (row.dhcp_static_warning) setReservationNote(row.dhcp_static_warning);
  };
  // #7396 — a status pick that deletes the DHCP reservation is asked first.
  const [statusAsk, setStatusAsk] = useState<{
    addr: IPAddress;
    status: string;
  } | null>(null);
  // Inline (double-click) edits of hostname / description / status on the IP
  // table.
  const inlineEditMut = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<IPAddress> }) =>
      ipamApi.updateAddress(id, data),
    onMutate: () => ({ subnetId: subnet.id }),
    onSuccess: (row, { data }) => {
      noteReservationChange(row);
      // #6482 — a refused reservation is not left as Static DHCP: say why the
      // status did not take.
      if (data.status === "static_dhcp" && row.status !== data.status)
        setReservationNote(row.dhcp_static_warning ?? null);
      setInlineEditError(null);
      qc.invalidateQueries({ queryKey: ["addresses"] });
      // A status edit moves the subnet's and its blocks' counts (#3325).
      qc.invalidateQueries({ queryKey: ["subnets"] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      // A static assignment's hostname / MAC mirror onto its address, so the
      // statics lists cache the same object (#3076).
      qc.invalidateQueries({ queryKey: ["dhcp-statics"] });
    },
    onError: (e, _vars, sent) =>
      setInlineEditError({
        subnetId: sent?.subnetId ?? subnet.id,
        text: formatApiError(e),
      }),
  });
  const [activeSubnetTab, setActiveSubnetTab] = useState<
    "addresses" | "dhcp" | "aliases" | "nat" | "trend" | "address-sets" | "bgp"
  >("addresses");
  const subnetTabsId = useId();
  const { enabled: featureEnabled } = useFeatureModules();
  // #2100 — NAT mappings are a feature module; while it is off the subnet's
  // NAT tab, the per-address NAT badges and the mappings modal all go.
  // The DHCP Pools, Aliases, Address Sets, NAT and BGP tabs show only routes
  // that refuse a tenant user, so they are not offered one (#6027).
  const natOn = useModuleOn("ipam.nat") && !tenantUser;
  const [natModalIp, setNatModalIp] = useState<IPAddress | null>(null);
  const [selectedIpIds, setSelectedIpIds] = useState<Set<string>>(new Set());
  // Shift-click range select. ``onChange`` doesn't carry shiftKey, so we
  // stash both the modifier state (set in ``onClick`` which fires first)
  // and the previously-clicked id, then read both from ``onChange`` to
  // do range vs. single toggle. Cleared after each toggle.
  const lastClickedIpIdRef = useRef<string | null>(null);
  const shiftDownAtClickRef = useRef(false);
  const [showBulkEdit, setShowBulkEdit] = useState(false);
  const [showBulkDelete, setShowBulkDelete] = useState(false);

  type FilterMode = "contains" | "begins" | "ends" | "regex";
  const [colFilters, setColFilters] = useState({
    address: "",
    hostname: "",
    mac: "",
    description: "",
    tags: "",
    status: "",
    dns: "",
    pool: "",
  });
  // Chip-based tag filter (issue #104 phase 5b). Distinct from
  // ``colFilters.tags`` (freetext substring) so power-users keep
  // their fuzzy match while operators get the chip + autocomplete
  // path. Both AND together when populated.
  const [addressTagFilters, setAddressTagFilters] = useState<string[]>([]);
  const [filterModes, setFilterModes] = useState<Record<string, FilterMode>>(
    {},
  );
  // Client-side sort of the IP table (issue #519). ``null`` = the API's
  // native inet order (which also keeps DHCP-pool / gap boundary rows
  // meaningful; those are suppressed under any custom sort).
  const [sortState, setSortState] = useState<AddressSortState | null>(null);
  const onSort = (key: AddressSortKey) =>
    setSortState((prev) => cycleSort(prev, key));
  // Row-window reveal (issue #517) — the table paints at most
  // ADDRESS_ROW_CAP rows until the operator opts into the full list.
  const [showAllAddressRows, setShowAllAddressRows] = useState(false);
  // #517: render EITHER the mobile card list OR the desktop table — never
  // both. Previously both were always in the DOM (one CSS-hidden), doubling
  // the mounted element count on a busy subnet. Matches the ``sm`` (640px)
  // Tailwind breakpoint the table's ``sm:table`` / ``sm:hidden`` used.
  const isMobile = useMediaQuery("(max-width: 639px)");

  // Clear column filters whenever the viewed subnet changes
  useEffect(() => {
    setColFilters({
      address: "",
      hostname: "",
      mac: "",
      description: "",
      tags: "",
      status: "",
      dns: "",
      pool: "",
    });
    setFilterModes({});
    setShowFilters(false);
    setAddressTagFilters([]);
    setSelectedIpIds(new Set());
    setSortState(null);
    setShowAllAddressRows(false);
    // A refusal that answered after its subnet was left stays for it.
    setInlineEditError((m) => (m?.subnetId === subnet.id ? m : null));
    setActionError((m) => (m?.subnetId === subnet.id ? m : null));
  }, [subnet.id]);

  const {
    data: addresses,
    isLoading,
    error: addressesError,
  } = useQuery({
    queryKey: ["addresses", subnet.id],
    queryFn: () => ipamApi.listAddresses(subnet.id),
  });

  // #6881 — the banner and the DNS column are the server's judgement of these
  // addresses and of this subnet's DNS settings: read both again once either
  // has changed, whichever save changed it.
  const dnsSettings = JSON.stringify([
    subnet.dns_zone_id,
    subnet.dns_group_ids,
    subnet.dns_inherit_settings,
    subnet.dns_additional_zone_ids,
  ]);
  const dnsReadFor = useRef(new Map<string, [unknown, string]>());
  useEffect(() => {
    if (!addresses) return;
    const was = dnsReadFor.current.get(subnet.id);
    dnsReadFor.current.set(subnet.id, [addresses, dnsSettings]);
    if (was && (was[0] !== addresses || was[1] !== dnsSettings)) {
      qc.invalidateQueries({ queryKey: ["dns-sync-summary", subnet.id] });
      qc.invalidateQueries({
        queryKey: ["dns-sync-preview", "subnet", subnet.id],
      });
    }
  }, [qc, subnet.id, addresses, dnsSettings]);

  // Per-IP DNS sync state derived from the same drift report the sync modal
  // uses. Refreshed alongside addresses; stale-while-revalidate is fine since
  // the column is informational.

  // Network discovery cross-reference — one batched call per subnet
  // returns ``{ip_id: NetworkContextEntry[]}``. Drives the "Network"
  // column; absent IPs render an em-dash. Slightly long stale time
  // because FDB tables only refresh on a 5-min poll cadence anyway,
  // so per-keystroke refetching adds zero value.
  const { data: subnetNetworkContext } = useQuery({
    queryKey: ["subnet-network-context", subnet.id],
    queryFn: () => networkApi.getSubnetNetworkContext(subnet.id),
    enabled: !tenantUser,
    staleTime: 30_000,
  });

  // DHCP pool membership — derive which pool (if any) each IP falls within.
  // #1068 — DHCP can be switched off wholesale; these reads 404 then.
  // ``ready`` matters: ``enabled`` answers true while the module set is
  // still loading, so without it each of these fires once on a hard
  // reload before the real state is known.
  const { enabled: dhcpFeature, ready: dhcpFeatureReady } = useFeatureModules();
  const dhcpOn = dhcpFeatureReady && dhcpFeature("core.dhcp");
  // A DHCP tab left selected when the module goes off (or a restored
  // selection) falls back to the address list rather than a blank pane.
  useEffect(() => {
    if (dhcpFeatureReady && !dhcpOn && activeSubnetTab === "dhcp")
      setActiveSubnetTab("addresses");
  }, [dhcpFeatureReady, dhcpOn, activeSubnetTab]);
  // Same for the Address Sets tab (#3762).
  useEffect(() => {
    if (
      dhcpFeatureReady &&
      !addressSetsOn &&
      activeSubnetTab === "address-sets"
    )
      setActiveSubnetTab("addresses");
  }, [dhcpFeatureReady, addressSetsOn, activeSubnetTab]);
  // Same for the Aliases tab (#2135): its records are DNS records.
  useEffect(() => {
    if (dhcpFeatureReady && !dnsOn && activeSubnetTab === "aliases")
      setActiveSubnetTab("addresses");
  }, [dhcpFeatureReady, dnsOn, activeSubnetTab]);
  // The scope list takes read on "dhcp_scope", which the IPAM Editor lacks:
  // not asked of a user without it (#3466), whom it would refuse on every
  // opening of the subnet (and so of every IP detail opened from it).
  const canReadScopes = perms.can("read", "dhcp_scope");
  const { data: dhcpScopes = [], isError: scopesFailed } = useQuery({
    queryKey: ["dhcp-scopes-subnet", subnet.id],
    queryFn: () => dhcpApi.listScopesBySubnet(subnet.id),
    enabled: dhcpOn && !tenantUser && canReadScopes,
  });
  const allPoolQueries = useQueries({
    queries: dhcpScopes.map((sc) => ({
      queryKey: ["dhcp-pools", sc.id],
      queryFn: () => dhcpApi.listPools(sc.id),
      staleTime: 60_000,
    })),
  });
  const allPools = allPoolQueries.flatMap((q) => q.data ?? []);
  // #6494 — with DHCP on but the pools not readable, an address the table
  // would call free may be the DHCP server's, so the table does not say it.
  const poolsUnknown =
    dhcpFeatureReady &&
    dhcpFeature("core.dhcp") &&
    (tenantUser ||
      !canReadScopes ||
      scopesFailed ||
      allPoolQueries.some((q) => q.isError));
  const freeWord = poolsUnknown ? "not allocated in IPAM" : "free";

  // Manual refresh — bust every query the subnet panel consumes. Broad
  // keys (``dhcp-pools``, ``dhcp-leases``) match all per-scope variants
  // by prefix and are cheap to re-run.
  const refreshSubnet = () => {
    qc.invalidateQueries({ queryKey: ["addresses", subnet.id] });
    qc.invalidateQueries({ queryKey: ["dhcp-scopes-subnet", subnet.id] });
    qc.invalidateQueries({ queryKey: ["dhcp-pools"] });
    qc.invalidateQueries({ queryKey: ["dhcp-leases"] });
    qc.invalidateQueries({ queryKey: ["dns-sync-summary", subnet.id] });
    qc.invalidateQueries({
      queryKey: ["dns-sync-preview", "subnet", subnet.id],
    });
    qc.invalidateQueries({ queryKey: ["effective-dns-subnet", subnet.id] });
    qc.invalidateQueries({ queryKey: ["subnet-aliases", subnet.id] });
  };

  // #522#3: precompute each pool's integer [start,end] bounds ONCE per
  // ``allPools`` change instead of re-parsing ``start_ip`` / ``end_ip``
  // for every pool on every row on every render. ``ipPoolInfo`` then just
  // does an int range compare. IPv4-only, matching the prior code.
  const poolBounds = useMemo(
    () =>
      allPools
        .map((p) => ({
          type: p.pool_type,
          name: p.name || p.pool_type,
          startInt: ipStringToInt(p.start_ip),
          endInt: ipStringToInt(p.end_ip),
        }))
        .filter(
          (p) => Number.isFinite(p.startInt) && Number.isFinite(p.endInt),
        ),
    [allPools],
  );

  function ipPoolInfo(addr: IPAddress): { type: string; name: string } | null {
    const ipInt = ipStringToInt(String(addr.address));
    if (!Number.isFinite(ipInt)) return null;
    const p = poolCovering(poolBounds, ipInt);
    return p ? { type: p.type, name: p.name } : null;
  }

  // What the DHCP Pool column reads. A static reservation sits outside every
  // dynamic pool (validation forbids overlap), so the range match never hits
  // it; it is labelled for what it is.
  function ipPoolLabel(addr: IPAddress): string {
    if (addr.status === "static_dhcp")
      return addr.static_assignment_id ? "Reservation" : "No reservation";
    return ipPoolInfo(addr)?.name ?? "";
  }

  const { data: dnsDrift } = useQuery({
    queryKey: ["dns-sync-preview", "subnet", subnet.id],
    queryFn: () => ipamApi.dnsSyncPreview(subnet.id),
    staleTime: 30_000,
    enabled: dnsOn && !tenantUser,
  });
  const outOfSyncIpIds = new Set<string>([
    ...(dnsDrift?.missing.map((m) => m.ip_id) ?? []),
    ...(dnsDrift?.mismatched.map((m) => m.ip_id) ?? []),
    // Sync DNS is about to delete these records, so the row is not "in sync"
    // (#2101). ``ip_id`` is null for records whose address is gone.
    ...(dnsDrift?.stale.flatMap((s) => (s.ip_id ? [s.ip_id] : [])) ?? []),
    // A CNAME holds the name, so its record is not published (#6205).
    ...(dnsDrift?.blocked?.map((b) => b.ip_id) ?? []),
  ]);
  // Sync DNS applies nothing for these, so the row says why instead.
  const heldReasons = new Map(
    dnsDrift?.blocked?.map((b) => [b.ip_id, b.reason]),
  );
  const subnetHasDnsZone = !!(
    dnsDrift?.forward_zone_id ||
    dnsDrift?.reverse_zone_id ||
    dnsDrift?.reverse_zone_names?.length
  );

  function ipDnsState(addr: IPAddress): IpDnsState {
    return classifyIpDnsState({
      status: addr.status,
      hostname: addr.hostname,
      subnetHasDnsZone,
      hasForwardZone: !!dnsDrift?.forward_zone_id,
      outOfSync: outOfSyncIpIds.has(addr.id),
    });
  }

  function applyFilter(
    value: string,
    filter: string,
    mode: FilterMode = "contains",
  ): boolean {
    if (!filter) return true;
    const v = value.toLowerCase();
    const f = filter.toLowerCase();
    if (mode === "begins") return v.startsWith(f);
    if (mode === "ends") return v.endsWith(f);
    if (mode === "regex") {
      try {
        return new RegExp(filter, "i").test(value);
      } catch {
        return true;
      }
    }
    return v.includes(f);
  }

  // #517: memoize the filtered list so a keystroke in an unrelated field
  // (or any parent re-render) doesn't re-scan every address. Keyed on the
  // raw list + the filter inputs + the DNS drift report (which drives the
  // ``dns`` column filter via ``ipDnsState``).
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const filteredAddresses = useMemo(
    () =>
      addresses?.filter((a) => {
        const cf = colFilters;
        const fm = filterModes;
        if (!applyFilter(a.address, cf.address, fm.address)) return false;
        // The column shows the full name; the short one matches too (#6638).
        if (
          !applyFilter(
            displayHost(a.hostname, a.fqdn),
            cf.hostname,
            fm.hostname,
          ) &&
          !applyFilter(a.hostname ?? "", cf.hostname, fm.hostname)
        )
          return false;
        // MAC column filters either the MAC itself (with punctuation stripped
        // so ``00:11`` and ``0011`` both match) or the OUI vendor name, so
        // "apple" / "cisco" work when the operator knows the maker but not
        // the prefix. Vendor only matches when OUI lookup is enabled and the
        // row carries a vendor value.
        // Not in Regex mode's expression, where ``.`` and ``-`` mean something
        // else: that one is tried on the MAC as shown, then without its
        // punctuation (#6638).
        const macNorm = (a.mac_address ?? "").replace(/[:\-.]/g, "");
        const macFilter =
          fm.mac === "regex" ? cf.mac : cf.mac.replace(/[:\-.]/g, "");
        const macHit =
          (fm.mac === "regex" &&
            applyFilter(a.mac_address ?? "", cf.mac, fm.mac)) ||
          applyFilter(macNorm, macFilter, fm.mac);
        const vendorHit = applyFilter(a.vendor ?? "", cf.mac, fm.mac);
        if (cf.mac && !macHit && !vendorHit) return false;
        if (!applyFilter(a.description ?? "", cf.description, fm.description))
          return false;
        if (cf.tags) {
          // Tag filter matches either `key`, `value`, or `key=value`. Clicking a
          // chip in the row fills in the exact `key=value` form for an exact hit.
          const t = (a.tags as Record<string, unknown> | null) ?? {};
          const entries = Object.entries(t).map(
            ([k, v]) => `${k}=${v == null ? "" : String(v)}`,
          );
          const hay = [
            ...Object.keys(t),
            ...Object.values(t).map((v) => (v == null ? "" : String(v))),
            ...entries,
          ].join("\n");
          if (!applyFilter(hay, cf.tags, fm.tags)) return false;
        }
        if (
          addressTagFilters.length > 0 &&
          !matchesAllTagChips(
            (a.tags as Record<string, unknown> | null) ?? {},
            addressTagFilters,
          )
        )
          return false;
        if (!applyFilter(ipPoolLabel(a), cf.pool, fm.pool)) return false;
        if (cf.status && a.status !== cf.status) return false;
        if (cf.dns && ipDnsState(a) !== cf.dns) return false;
        return true;
      }),
    [
      addresses,
      colFilters,
      filterModes,
      addressTagFilters,
      dnsDrift,
      subnetHasDnsZone,
      // The pools are read after the addresses.
      colFilters.pool ? poolBounds : null,
    ],
  );
  const hasActiveFilter =
    Object.values(colFilters).some(Boolean) || addressTagFilters.length > 0;

  // #519: apply the client-side column sort. ``null`` keeps the API's
  // native inet order (the default, and the only order in which the
  // pool-boundary + gap marker rows below make sense).
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const sortedAddresses = useMemo(() => {
    if (!filteredAddresses || !sortState) return filteredAddresses;
    const { key, dir } = sortState;
    const mul = dir === "asc" ? 1 : -1;
    const strOf = (a: IPAddress): string => {
      switch (key) {
        case "hostname":
          return (a.fqdn || a.hostname || "").toLowerCase();
        case "mac":
          return (a.mac_address || a.vendor || "").toLowerCase();
        case "description":
          return (a.description || "").toLowerCase();
        case "status":
          return a.status || "";
        case "dns":
          return ipDnsState(a);
        default:
          return "";
      }
    };
    // Precompute one sort key per row so the comparator does no parsing
    // (``Date.parse`` / ``ipToBigInt``) — O(n) key extraction instead of
    // the O(n log n) parsing a comparator-side parse would cost on a large
    // subnet. ``num`` carries the last_seen epoch, ``ip`` the address as an
    // integer of either family (#6638), ``str`` the string key.
    const decorated = filteredAddresses.map((addr) => {
      let num: number | null = null;
      let str = "";
      let ip: bigint | null = null;
      if (key === "last_seen") {
        // Unknown sorts with never seen: its stamp says nothing (#6155).
        num =
          addr.last_seen_at && !addr.seen_unknown_reason
            ? Date.parse(addr.last_seen_at)
            : null;
      } else if (key === "address") {
        ip = ipToBigInt(String(addr.address));
        str = String(addr.address);
      } else {
        str = strOf(addr);
      }
      return { addr, num, ip, str };
    });
    // Directional compare (a<b ⇒ negative). ``last_seen`` nulls always
    // sort last irrespective of direction (handled before the mul).
    decorated.sort((a, b) => {
      if (key === "last_seen") {
        if (a.num === null && b.num === null) return 0;
        if (a.num === null) return 1;
        if (b.num === null) return -1;
        return mul * (a.num - b.num);
      }
      if (key === "address") {
        if (a.ip !== null && b.ip !== null)
          return a.ip === b.ip ? 0 : mul * (a.ip < b.ip ? -1 : 1);
        return mul * a.str.localeCompare(b.str);
      }
      return mul * a.str.localeCompare(b.str);
    });
    return decorated.map((d) => d.addr);
  }, [filteredAddresses, sortState, dnsDrift, subnetHasDnsZone]);

  // Interleave DHCP pool boundary markers with the IP rows so the user
  // can see where a pool begins / ends, even when no IPs are assigned
  // inside it yet. Dynamic pools are the important case (they can't be
  // manually allocated); static / excluded pools are shown for parity.
  // IPv4-only — matches the existing ``ipPoolInfo`` helper.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const tableRows = useMemo<AddressOrPoolRow[]>(() => {
    if (!sortedAddresses) return [] as AddressOrPoolRow[];
    // Under a custom column sort the inet-order-dependent pool-boundary
    // and gap marker rows no longer make sense, so render a plain list of
    // IP rows (pool membership still shows per-row via ``ipPoolInfo``).
    if (sortState) {
      const flat = sortedAddresses.map(
        (addr) => ({ kind: "ip", addr }) as AddressOrPoolRow,
      );
      return hideReserved
        ? flat.filter((r) => r.kind !== "ip" || !isPaddingRow(r.addr))
        : flat;
    }
    const rows: AddressOrPoolRow[] = [];
    const sortedPools = [...allPools]
      .map((p) => ({
        ...p,
        _start: ipStringToInt(p.start_ip),
        _end: ipStringToInt(p.end_ip),
      }))
      .filter((p) => Number.isFinite(p._start) && Number.isFinite(p._end))
      .sort((a, b) => a._start - b._start);

    const started = new Set<string>();
    const ended = new Set<string>();

    // Emit every pool-boundary marker that resolves at or before ``ipInt``,
    // interleaved by the marker's own IP position. When several pools resolve
    // at the same address crossing (e.g. two dynamic pools with no allocated
    // IP between them), emitting all starts then all ends would render
    // ``START a, START b, END a, END b``; sorting the events by position keeps
    // it ``START a, END a, START b, END b`` — each pool's END precedes the next
    // pool's START. (Since ``_start <= _end`` for a pool, its start always
    // sorts before its end, so a pool opened in this same batch is closed in
    // order too.)
    const emitBoundariesUpTo = (ipInt: number) => {
      type BoundaryEvent = {
        pos: number;
        pool: (typeof sortedPools)[number];
        boundary: "start" | "end";
      };
      const events: BoundaryEvent[] = [];
      for (const p of sortedPools) {
        if (!started.has(p.id) && p._start <= ipInt) {
          events.push({ pos: p._start, pool: p, boundary: "start" });
        }
        if (!ended.has(p.id) && p._end < ipInt) {
          events.push({ pos: p._end, pool: p, boundary: "end" });
        }
      }
      events.sort((a, b) =>
        a.pos !== b.pos ? a.pos - b.pos : a.boundary === "end" ? -1 : 1,
      );
      for (const e of events) {
        rows.push({
          kind: "pool-boundary",
          pool: e.pool,
          boundary: e.boundary,
        });
        if (e.boundary === "start") started.add(e.pool.id);
        else ended.add(e.pool.id);
      }
    };

    // Helper for the gap detector: a gap fully inside a dynamic pool
    // is suppressed because those slots belong to the DHCP server, not
    // to IPAM allocation. Reserved/excluded pools still surface gaps
    // since the operator can manually allocate inside them.
    const gapBounds = sortedPools.map((p) => ({
      type: p.pool_type,
      startInt: p._start,
      endInt: p._end,
    }));
    const gapInsideDynamicPool = (s: number, e: number) =>
      poolCovering(gapBounds, s, e)?.type === "dynamic";

    let prevIpInt: number | null = null;
    for (const addr of sortedAddresses) {
      const ipInt = ipStringToInt(String(addr.address));
      if (!Number.isFinite(ipInt)) {
        rows.push({ kind: "ip", addr });
        prevIpInt = null;
        continue;
      }
      emitBoundariesUpTo(ipInt);

      // Gap detection between the previous IP and this one. Skipped
      // when a pool boundary just got emitted (the boundary already
      // signals the discontinuity) or when the gap falls inside a
      // dynamic pool (DHCP-owned, not operator-allocatable).
      //
      // Also skipped whenever a filter is active: gaps are computed from the
      // *filtered* list, so a filter that hides allocated rows would fabricate
      // a clickable "N free" range over addresses that are actually in use —
      // and the allocate modal it opens would then collide (#501).
      if (
        !hasActiveFilter &&
        !hideFreeRanges &&
        prevIpInt !== null &&
        ipInt - prevIpInt > 1
      ) {
        const lastWasPool = rows[rows.length - 1]?.kind === "pool-boundary";
        const gapStart = prevIpInt + 1;
        const gapEnd = ipInt - 1;
        if (!lastWasPool && !gapInsideDynamicPool(gapStart, gapEnd)) {
          rows.push({ kind: "gap", startIpInt: gapStart, endIpInt: gapEnd });
        }
      }

      rows.push({ kind: "ip", addr });
      prevIpInt = ipInt;
    }
    // Close out any pools still open, then emit markers for pools that
    // sit entirely past the last assigned IP so the range is still
    // visible.
    for (const p of sortedPools) {
      if (started.has(p.id) && !ended.has(p.id)) {
        rows.push({ kind: "pool-boundary", pool: p, boundary: "end" });
        ended.add(p.id);
      }
    }
    for (const p of sortedPools) {
      if (!started.has(p.id)) {
        rows.push({ kind: "pool-boundary", pool: p, boundary: "start" });
        rows.push({ kind: "pool-boundary", pool: p, boundary: "end" });
      }
    }
    if (hideReserved)
      return rows.filter((r) => r.kind !== "ip" || !isPaddingRow(r.addr));
    return rows;
  }, [
    sortedAddresses,
    sortState,
    allPools,
    hasActiveFilter,
    hideReserved,
    hideFreeRanges,
  ]);

  // #517: window the painted rows. Every op that walks the data
  // (select-all, shift-range, filtering) still uses the full ``tableRows``
  // / ``filteredAddresses`` — only the DOM output is capped.
  const visibleRows = useMemo(
    () =>
      showAllAddressRows ? tableRows : tableRows.slice(0, ADDRESS_ROW_CAP),
    [tableRows, showAllAddressRows],
  );
  const hiddenRowCount = tableRows.length - visibleRows.length;

  const [decommissionAddr, setDecommissionAddr] = useState<IPAddress | null>(
    null,
  );
  const [confirmDeleteAddr, setConfirmDeleteAddr] = useState<IPAddress | null>(
    null,
  );
  const [confirmPurgeAddr, setConfirmPurgeAddr] = useState<IPAddress | null>(
    null,
  );
  // A refused delete / purge is read inside the confirm that stays open, as an
  // announced line: the banner above sits behind the aria-modal dialog, which
  // a screen reader treats as inert (#4218).
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const deleteAddr = useMutation({
    mutationFn: (id: string) => ipamApi.deleteAddress(id), // soft-delete → orphan
    onMutate: () => setDeleteError(null),
    onSuccess: () => {
      setConfirmDeleteAddr(null);
      qc.invalidateQueries({ queryKey: ["addresses", subnet.id] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
      qc.invalidateQueries({ queryKey: ["dns-group-records"] });
      qc.invalidateQueries({ queryKey: ["dns-zones"] });
      qc.invalidateQueries({ queryKey: ["subnets"] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
    },
    onError: (e) =>
      setDeleteError(formatApiError(e, "Failed to delete address.")),
  });

  const purgeAddr = useMutation({
    mutationFn: (id: string) => ipamApi.deleteAddress(id, true), // permanent
    onMutate: () => setDeleteError(null),
    onSuccess: () => {
      // Purge can be triggered from either modal: the orphan-row trash
      // icon (``confirmPurgeAddr``) or the allocated-row delete-modal's
      // "Delete Permanently" button (``confirmDeleteAddr``). Clear both
      // so whichever one is open closes cleanly.
      setConfirmPurgeAddr(null);
      setConfirmDeleteAddr(null);
      qc.invalidateQueries({ queryKey: ["addresses", subnet.id] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
      qc.invalidateQueries({ queryKey: ["dns-group-records"] });
      qc.invalidateQueries({ queryKey: ["dns-zones"] });
      qc.invalidateQueries({ queryKey: ["subnets"] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
    },
    onError: (e) =>
      setDeleteError(formatApiError(e, "Failed to purge address.")),
  });

  const restoreAddr = useMutation({
    mutationFn: (id: string) =>
      ipamApi.updateAddress(id, { status: "allocated" }),
    onMutate: () => ({ subnetId: subnet.id }),
    onSuccess: (row) => {
      noteReservationChange(row);
      qc.invalidateQueries({ queryKey: ["addresses", subnet.id] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
      qc.invalidateQueries({ queryKey: ["dns-group-records"] });
      qc.invalidateQueries({ queryKey: ["dns-zones"] });
      qc.invalidateQueries({ queryKey: ["subnets"] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
    },
    onError: (e, _id, sent) =>
      setActionError({
        subnetId: sent?.subnetId ?? subnet.id,
        text: formatApiError(e, "Failed to restore address."),
      }),
  });

  // Non-editable statuses (infrastructure or orphaned addresses)
  const isReadOnly = (status: string) =>
    status === "network" || status === "broadcast" || status === "orphan";

  return (
    <div className="flex flex-1 flex-col overflow-hidden">
      {actionError?.subnetId === subnet.id && (
        <div
          role="alert"
          className="flex items-start justify-between gap-3 border-b border-destructive/40 bg-destructive/5 px-6 py-2 text-xs text-destructive"
        >
          <span>{actionError.text}</span>
          <button
            type="button"
            onClick={(e) => {
              handOffFocusOnRemove(e.currentTarget);
              setActionError(null);
            }}
            className="shrink-0 font-medium hover:underline"
          >
            Dismiss
          </button>
        </div>
      )}
      <DualServedBanner subnetId={subnet.id} enabled={dhcpOn} />
      {/* Header */}
      <div className="border-b">
        {/* Top bar: breadcrumb + actions */}
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-6 pt-3 pb-2">
          <div className="min-w-[12rem] flex-1">
            {spaceName &&
              (() => {
                const crumbs: BreadcrumbItem[] = [
                  {
                    label: spaceName,
                    variant: "space",
                    onClick: onSelectSpace,
                  },
                  ...(blockAncestors ?? []).map(
                    (b): BreadcrumbItem => ({
                      label: b.network + (b.name ? ` (${b.name})` : ""),
                      variant: "block",
                      onClick: onSelectBlock
                        ? () => onSelectBlock(b)
                        : undefined,
                    }),
                  ),
                  ...(block
                    ? [
                        {
                          label:
                            block.network +
                            (block.name ? ` (${block.name})` : ""),
                          variant: "block" as const,
                          onClick: onSelectBlock
                            ? () => onSelectBlock(block)
                            : undefined,
                        },
                      ]
                    : []),
                  {
                    label:
                      subnet.network + (subnet.name ? ` (${subnet.name})` : ""),
                    variant: "subnet",
                  },
                ];
                return <BreadcrumbPills items={crumbs} />;
              })()}
          </div>
          {/* #996 — already the target shape (Refresh + three menus + a
              primary), so no regrouping needed here; ``flex-wrap`` is the
              other half of that issue's fix, so a narrow window moves the
              actions to a second line instead of clipping the last one. */}
          <div className="flex max-w-full shrink-0 flex-wrap items-center justify-end gap-2">
            <HeaderButton
              icon={RefreshCw}
              onClick={refreshSubnet}
              title="Refresh address list, DHCP scopes, and DNS drift status"
            >
              Refresh
            </HeaderButton>
            <SyncMenu
              hasDhcp={dhcpOn && dhcpScopes.length > 0}
              hasDns={dnsOn}
              dnsGate={dnsSyncGate}
              dhcpGate={dhcpSyncGate}
              onSyncDns={() => setShowDnsSync(true)}
              onSyncDhcp={() => setShowDhcpSync(true)}
              onSyncAll={() => setShowSyncAll(true)}
            />
            <SubnetImportExportButton
              subnet={subnet}
              canImport={canAllocateBulk}
              onCommitted={() => {
                qc.invalidateQueries({ queryKey: ["addresses"] });
                qc.invalidateQueries({ queryKey: ["subnets"] });
                qc.invalidateQueries({ queryKey: ["blocks"] });
              }}
            />
            <PopulateFromDnsButton
              scope={{ subnet_id: subnet.id }}
              label={subnet.network}
              canWrite={canAllocate}
              onCommitted={() => {
                qc.invalidateQueries({ queryKey: ["addresses"] });
                qc.invalidateQueries({ queryKey: ["subnets"] });
                qc.invalidateQueries({ queryKey: ["blocks"] });
              }}
            />
            <ToolsMenu
              can={{
                allocate: canAllocateBulk,
                reshape: canWriteSubnets,
                scan: canScan,
                // Clean Orphans takes ``delete`` on ``subnet``: an
                // address-set grant does not reach it, as it does a row's
                // Delete (#3409).
                purge: canWriteSubnets && perms.can("delete", "subnet"),
              }}
              onBulkAllocate={() => setShowBulkAllocate(true)}
              onCleanOrphans={() => setShowOrphans(true)}
              onMerge={() => setShowMergeSubnet(true)}
              onReconcile={() => setShowReconcile(true)}
              onResize={() => setShowResizeSubnet(true)}
              onScan={() => setShowSubnetScan(true)}
              onSplit={() => setShowSplitSubnet(true)}
              onAskAi={() =>
                askAI({
                  context: [
                    `Subnet ${subnet.network}`,
                    subnet.name ? `name: ${subnet.name}` : null,
                    subnet.description
                      ? `description: ${subnet.description}`
                      : null,
                    spaceName ? `space: ${spaceName}` : null,
                    block ? `block: ${block.network}` : null,
                    subnet.vlan_id != null ? `VLAN: ${subnet.vlan_id}` : null,
                    subnet.gateway ? `gateway: ${subnet.gateway}` : null,
                    `utilization: ${(subnet.utilization_percent ?? 0).toFixed(1)}%`,
                    `${subnet.allocated_ips ?? 0} of ${subnet.total_ips ?? 0} IPs allocated`,
                    `subnet_id: ${subnet.id}`,
                  ]
                    .filter(Boolean)
                    .join(", "),
                  prompt:
                    "Tell me about this subnet — utilisation, recent changes, and anything I should worry about.",
                })
              }
            />
            <ServicesUsingButton
              kind="subnet"
              resourceId={subnet.id}
              label={subnet.network}
            />
            <HeaderButton
              icon={Pencil}
              onClick={() => setShowEditSubnet(true)}
              {...permissionGate(canEditSubnet, NEEDS_SUBNET_WRITE)}
            >
              Edit
            </HeaderButton>
            <HeaderButton
              variant="primary"
              icon={Plus}
              onClick={() => setShowAddModal(true)}
              {...permissionGate(canAllocate, NEEDS_ADDRESS_WRITE)}
            >
              Allocate IP
            </HeaderButton>
          </div>
        </div>

        {/* Identity row */}
        <div className="flex items-center gap-3 px-6 pb-2">
          <span className="font-mono text-xl font-bold tracking-tight">
            {subnet.network}
          </span>
          <StatusBadge status={subnet.status} />
          {subnet.kind === "multicast" && (
            <span
              className="inline-flex items-center rounded px-2 py-0.5 text-[11px] font-medium uppercase tracking-wider bg-violet-100 text-violet-700 dark:bg-violet-950/30 dark:text-violet-400"
              title="Multicast subnet — addresses are stream identities, managed under /network/multicast"
            >
              multicast
            </span>
          )}
          {subnet.is_cgnat && (
            <span
              className="inline-flex items-center rounded px-2 py-0.5 text-[11px] font-medium uppercase tracking-wider bg-amber-100 text-amber-700 dark:bg-amber-950/30 dark:text-amber-400"
              title="CGNAT space (RFC 6598, 100.64.0.0/10) — carrier-grade NAT, also the range overlays like Tailscale allocate. Not publicly routable; double-check before using for a normal on-prem LAN."
            >
              CGNAT
            </span>
          )}
          {/* Fragile-device probe suppression (#722). Resolved, not the
              subnet's own flag: a suppressing ancestor is exactly the
              case an operator would otherwise miss. */}
          {probePolicy?.do_not_probe && (
            <span
              className="inline-flex items-center rounded bg-rose-100 px-2 py-0.5 text-[11px] font-medium uppercase tracking-wider text-rose-700 dark:bg-rose-950/30 dark:text-rose-400"
              title={
                (probePolicy.inherited
                  ? `Probes suppressed by ${probePolicy.scope ?? "a parent scope"}`
                  : "Probes suppressed on this subnet") +
                (probePolicy.reason ? ` — ${probePolicy.reason}` : "") +
                ". Discovery sweeps, nmap and the reachability tools refuse targets in here."
              }
            >
              do not probe
            </span>
          )}
          {subnet.name && (
            <span className="text-sm text-muted-foreground">{subnet.name}</span>
          )}
        </div>

        {/* Stats row */}
        <div className="flex flex-wrap items-center gap-x-8 gap-y-1 border-t bg-muted/30 px-6 py-2 text-sm">
          {subnet.gateway && (
            <div className="flex items-center gap-1.5">
              <span className="text-xs text-muted-foreground">Gateway</span>
              <span className="font-mono text-xs font-medium">
                {subnet.gateway}
              </span>
            </div>
          )}
          {subnet.vlan?.router_name && (
            <div className="flex items-center gap-1.5">
              <span className="text-xs text-muted-foreground">Router</span>
              <span className="text-xs font-medium">
                {subnet.vlan.router_name}
              </span>
            </div>
          )}
          {subnet.vlan ? (
            <div className="flex items-center gap-1.5">
              <span className="text-xs text-muted-foreground">VLAN</span>
              <span className="text-xs font-medium">
                {subnet.vlan.vlan_id}
                {subnet.vlan.name && (
                  <span className="ml-1 text-muted-foreground">
                    ({subnet.vlan.name})
                  </span>
                )}
              </span>
            </div>
          ) : subnet.vlan_id != null ? (
            <div className="flex items-center gap-1.5">
              <span className="text-xs text-muted-foreground">VLAN</span>
              <span
                className="text-xs font-medium"
                title={`Legacy tag${canEditSubnet ? " — assign a Router/VLAN from the Edit modal to manage" : ""}`}
              >
                {subnet.vlan_id}
              </span>
            </div>
          ) : null}
          {subnet.vxlan_id != null && (
            <div className="flex items-center gap-1.5">
              <span className="text-xs text-muted-foreground">VXLAN</span>
              <span className="text-xs font-medium font-mono">
                {subnet.vxlan_id}
              </span>
            </div>
          )}
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-muted-foreground">Total IPs</span>
            <span className="text-xs font-medium">
              {subnetSizeLabel(subnet.total_ips, subnet.network)}
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-muted-foreground">Allocated</span>
            <span className="text-xs font-medium">
              <UsedIps
                allocated={subnet.allocated_ips}
                total={subnet.total_ips}
              />
            </span>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs text-muted-foreground">Utilization</span>
            <UtilizationBar
              percent={subnet.utilization_percent}
              uncountable={isUncountable(subnet.total_ips)}
            />
          </div>
          {(() => {
            const { prov, keep } = splitProvenance(subnet.custom_fields);
            return (
              <>
                {Object.keys(prov).length > 0 && (
                  <div className="flex items-center gap-1.5">
                    <span className="text-xs text-muted-foreground">
                      Source
                    </span>
                    <ImportedChip
                      fields={prov}
                      kind="subnet"
                      id={subnet.id}
                      writable={canEditSubnet}
                      onUpdated={(u) => onSubnetEdited(u as Subnet)}
                    />
                  </div>
                )}
                {Object.entries(keep).map(([k, v]) => (
                  <div key={k} className="flex items-center gap-1.5">
                    <span className="text-xs text-muted-foreground">{k}</span>
                    <span className="text-xs font-medium">
                      {customFieldDisplay(v)}
                    </span>
                  </div>
                ))}
              </>
            );
          })()}
        </div>

        {/* #6157 — a zone of this subnet the DNS server does not have. */}
        {dnsOn && (
          <WarningNotes
            notes={dnsDriftSummary?.zone_warnings}
            className="rounded-none border-x-0 border-b-0 px-6"
          />
        )}

        {/* DNS drift banner — only shows when records exist out-of-sync
            with IPAM's expected state. Clicking opens the Sync DNS modal.
            The banner clears on its own once the user applies a sync. */}
        {dnsOn && dnsDriftSummary && dnsDriftSummary.has_drift && (
          <div className="border-t border-amber-500/40 bg-amber-500/10 px-6 py-2 text-xs">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-amber-900 dark:text-amber-200">
                <AlertTriangle className="h-3.5 w-3.5 flex-shrink-0" />
                <span>
                  {dnsDriftSummary.total} DNS record
                  {dnsDriftSummary.total === 1 ? "" : "s"} out of sync
                  {dnsDriftSummary.stale > 0 &&
                    ` · ${dnsDriftSummary.stale} stale`}
                  {dnsDriftSummary.mismatched > 0 &&
                    ` · ${dnsDriftSummary.mismatched} mismatched`}
                  {dnsDriftSummary.missing > 0 &&
                    ` · ${dnsDriftSummary.missing} missing`}
                  {!!dnsDriftSummary.blocked &&
                    ` · ${dnsDriftSummary.blocked} held by a CNAME`}
                  {!!dnsDriftSummary.reverse_zones_to_create?.length &&
                    ` · Sync DNS also creates ${
                      dnsDriftSummary.reverse_zones_to_create.length === 1
                        ? `reverse zone ${dnsDriftSummary.reverse_zones_to_create[0]}`
                        : `${dnsDriftSummary.reverse_zones_to_create.length} reverse zones`
                    }`}
                </span>
              </div>
              <button
                onClick={() => setShowDnsSync(true)}
                {...dnsSyncGate}
                className="flex items-center gap-1 rounded-md border border-amber-500/50 bg-amber-500/20 px-2 py-0.5 text-xs font-medium text-amber-900 hover:bg-amber-500/30 disabled:cursor-not-allowed disabled:opacity-50 dark:text-amber-200"
              >
                <Globe2 className="h-3 w-3" />
                Open Sync DNS
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Tabs: Addresses | DHCP | Aliases — bulk actions appear inline when IPs selected */}
      <div className="border-b bg-card px-4">
        <div className="flex items-center gap-1">
          <div
            className="flex items-center gap-1"
            {...tabListProps("Subnet sections", { manual: true })}
          >
            <button
              {...tabProps(
                subnetTabsId,
                "addresses",
                activeSubnetTab === "addresses",
              )}
              onClick={() => setActiveSubnetTab("addresses")}
              className={cn(
                "px-3 py-2 text-xs font-medium border-b-2 -mb-px transition-colors",
                activeSubnetTab === "addresses"
                  ? "border-primary text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
            >
              IP Addresses
            </button>
            {dhcpOn && !tenantUser && (
              <button
                {...tabProps(subnetTabsId, "dhcp", activeSubnetTab === "dhcp")}
                onClick={() => setActiveSubnetTab("dhcp")}
                className={cn(
                  "px-3 py-2 text-xs font-medium border-b-2 -mb-px transition-colors",
                  activeSubnetTab === "dhcp"
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                DHCP Pools
              </button>
            )}
            {dnsOn && !tenantUser && (
              <button
                {...tabProps(
                  subnetTabsId,
                  "aliases",
                  activeSubnetTab === "aliases",
                )}
                onClick={() => setActiveSubnetTab("aliases")}
                className={cn(
                  "px-3 py-2 text-xs font-medium border-b-2 -mb-px transition-colors",
                  activeSubnetTab === "aliases"
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                Aliases
              </button>
            )}
            {addressSetsOn && !tenantUser && (
              <button
                {...tabProps(
                  subnetTabsId,
                  "address-sets",
                  activeSubnetTab === "address-sets",
                )}
                onClick={() => setActiveSubnetTab("address-sets")}
                className={cn(
                  "px-3 py-2 text-xs font-medium border-b-2 -mb-px transition-colors",
                  activeSubnetTab === "address-sets"
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
                title="Named, RBAC-scoped slices of this subnet's address space"
              >
                Address Sets
              </button>
            )}
            {natOn && (
              <button
                {...tabProps(subnetTabsId, "nat", activeSubnetTab === "nat")}
                onClick={() => setActiveSubnetTab("nat")}
                className={cn(
                  "px-3 py-2 text-xs font-medium border-b-2 -mb-px transition-colors",
                  activeSubnetTab === "nat"
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
                title="NAT mappings whose internal or external IP falls inside this subnet"
              >
                NAT
              </button>
            )}
            <button
              {...tabProps(subnetTabsId, "trend", activeSubnetTab === "trend")}
              onClick={() => setActiveSubnetTab("trend")}
              className={cn(
                "px-3 py-2 text-xs font-medium border-b-2 -mb-px transition-colors",
                activeSubnetTab === "trend"
                  ? "border-primary text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
              title="Utilization over time"
            >
              Trend
            </button>
            {featureEnabled("network.looking_glass") && !tenantUser && (
              <button
                {...tabProps(subnetTabsId, "bgp", activeSubnetTab === "bgp")}
                onClick={() => setActiveSubnetTab("bgp")}
                className={cn(
                  "px-3 py-2 text-xs font-medium border-b-2 -mb-px transition-colors",
                  activeSubnetTab === "bgp"
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
                title="BGP routes learned for this subnet's CIDR"
              >
                BGP
              </button>
            )}
          </div>
          {activeSubnetTab === "addresses" && selectedIpIds.size > 0 && (
            <div className="ml-auto flex items-center gap-2 py-1">
              <span className="text-xs font-medium text-muted-foreground">
                {selectedIpIds.size} {selectedIpIds.size === 1 ? "IP" : "IPs"}{" "}
                selected
              </span>
              <button
                onClick={() => setShowBulkEdit(true)}
                className="flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1 text-xs hover:bg-accent"
              >
                <Pencil className="h-3 w-3" />
                Bulk edit
              </button>
              <button
                onClick={() => setShowBulkDelete(true)}
                className="flex items-center gap-1.5 rounded-md border border-destructive/40 bg-background px-2.5 py-1 text-xs text-destructive hover:bg-destructive/10 disabled:opacity-40"
                {...permissionGate(
                  canAllocate && (subnetDeletable || deletableSets.length > 0),
                  NEEDS_ADDRESS_DELETE,
                )}
              >
                <Trash2 className="h-3 w-3" />
                Bulk delete
              </button>
              <button
                onClick={(e) => {
                  handOffFocusOnRemove(e.currentTarget);
                  setSelectedIpIds(new Set());
                }}
                className="rounded-md p-1 text-muted-foreground hover:text-foreground"
                title="Clear selection"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>
      </div>

      {activeSubnetTab === "dhcp" && dhcpOn && (
        <div className="flex-1 overflow-auto">
          <DHCPSubnetPanel subnetId={subnet.id} />
        </div>
      )}

      {activeSubnetTab === "aliases" && dnsOn && (
        <div className="flex-1 overflow-auto">
          <AliasesSubnetPanel subnetId={subnet.id} canAdd={canAllocate} />
        </div>
      )}

      {natOn && activeSubnetTab === "nat" && (
        <div className="flex-1 overflow-auto">
          <NatSubnetPanel subnetId={subnet.id} />
        </div>
      )}

      {activeSubnetTab === "bgp" && (
        <div className="flex-1 overflow-auto">
          <BgpSubnetPanel subnetId={subnet.id} />
        </div>
      )}

      {activeSubnetTab === "trend" && (
        <div className="flex-1 overflow-auto p-4">
          <SubnetUtilizationHistory subnetId={subnet.id} />
        </div>
      )}

      {activeSubnetTab === "address-sets" && addressSetsOn && (
        <div className="flex-1 overflow-auto">
          <AddressSetsSubnetPanel subnet={subnet} />
        </div>
      )}

      {/* IP Address table */}
      {activeSubnetTab === "addresses" && (
        <div className="flex-1 overflow-auto">
          {isLoading ? (
            <p className="p-6 text-sm text-muted-foreground">
              Loading addresses…
            </p>
          ) : !addresses?.length ? (
            <div className="flex flex-col items-center justify-center py-16 text-center">
              <Network className="mb-3 h-10 w-10 text-muted-foreground/30" />
              <p className="text-sm text-muted-foreground">
                <ListEmpty
                  error={addressesError}
                  what="this subnet's addresses"
                >
                  No IP addresses allocated yet.
                </ListEmpty>
              </p>
              {!addressesError && (
                <button
                  onClick={() => setShowAddModal(true)}
                  {...permissionGate(canAllocate, NEEDS_ADDRESS_WRITE)}
                  className="mt-3 flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Allocate first IP
                </button>
              )}
            </div>
          ) : (
            <>
              {poolsUnknown && (
                <p className="px-4 py-2 text-xs text-muted-foreground">
                  This subnet&apos;s DHCP pools are not visible to your role, so
                  an address that is not allocated in IPAM may belong to DHCP.
                </p>
              )}
              <div className="mb-2 flex items-center gap-2 px-1 max-md:flex-wrap">
                <div className="min-w-0 flex-1 max-md:basis-full">
                  <TagFilterChips
                    value={addressTagFilters}
                    onChange={setAddressTagFilters}
                    placeholder="Filter addresses by tag — try env or env:prod…"
                    aria-label="Filter addresses by tag"
                  />
                </div>
                <label className="flex flex-shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap text-xs text-muted-foreground hover:text-foreground">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5"
                    checked={hideReserved}
                    onChange={(e) => setHideReserved(e.target.checked)}
                  />
                  Hide network/broadcast
                </label>
                <label className="flex flex-shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap text-xs text-muted-foreground hover:text-foreground">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5"
                    checked={hideFreeRanges}
                    onChange={(e) =>
                      setFreeRangeOverride((prev) => ({
                        ...prev,
                        [subnet.id]: e.target.checked,
                      }))
                    }
                  />
                  Hide free ranges
                </label>
                <label className="flex flex-shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap text-xs text-muted-foreground hover:text-foreground">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5"
                    checked={showIcons}
                    onChange={(e) => setShowIcons(e.target.checked)}
                  />
                  Show icons
                </label>
              </div>
              {inlineEditError?.subnetId === subnet.id && (
                <div
                  role="alert"
                  className="mb-2 flex items-start gap-2 rounded border border-destructive/40 bg-destructive/10 px-2 py-1.5 text-xs text-destructive"
                >
                  <span className="flex-1">{inlineEditError.text}</span>
                  <button
                    type="button"
                    onClick={(e) => {
                      handOffFocusOnRemove(e.currentTarget);
                      setInlineEditError(null);
                    }}
                    aria-label="Dismiss error"
                    className="shrink-0 rounded px-1 leading-none hover:bg-destructive/20"
                  >
                    ×
                  </button>
                </div>
              )}
              {/* No nested overflow wrapper — Chrome/WebKit treat
                  ``overflow-x: auto`` as establishing a Y-scroll
                  context too (CSS spec: paired axis can't be
                  ``visible`` when the other isn't), which would
                  defeat the sticky thead by anchoring it to a
                  non-scrolling intermediate parent. The outer
                  ``flex-1 overflow-auto`` handles both axes. */}
              {/* Mobile "on-call mode" — the 10-column table is unusable on a
                  phone, so under sm we render each IP as a tappable card with
                  the triage essentials (address · status · host · seen). The
                  full table takes over at sm+. Pool/gap marker rows are skipped
                  on mobile. #517: gated on a JS breakpoint (not just
                  ``sm:hidden``) so the desktop path never mounts these cards. */}
              {isMobile && (
                <div className="space-y-1.5 px-1 pb-2">
                  {visibleRows.filter((r) => r.kind === "ip").length === 0 && (
                    <p className="px-2 py-3 text-xs text-muted-foreground">
                      No addresses to show.
                    </p>
                  )}
                  {visibleRows.map((row) => {
                    if (row.kind !== "ip") return null;
                    const addr = row.addr;
                    const host = displayHost(addr.hostname, addr.fqdn);
                    return (
                      <button
                        key={`m-${addr.id}`}
                        type="button"
                        onClick={() => setViewingAddress(addr)}
                        className="flex w-full flex-col gap-1 rounded-md border bg-card p-2.5 text-left active:bg-muted/50"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-sm font-medium">
                            {addr.address}
                          </span>
                          <StatusTag status={addr.status} />
                        </div>
                        <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                          <span className="truncate">
                            {host || (
                              <span className="text-muted-foreground/40">
                                no hostname
                              </span>
                            )}
                          </span>
                          <SeenDot
                            lastSeenAt={addr.last_seen_at}
                            lastSeenMethod={addr.last_seen_method}
                            unknownReason={addr.seen_unknown_reason}
                            withLabel
                          />
                        </div>
                      </button>
                    );
                  })}
                  {hiddenRowCount > 0 && (
                    <button
                      type="button"
                      onClick={() => setShowAllAddressRows(true)}
                      className="w-full rounded-md border border-dashed py-2 text-xs text-muted-foreground hover:bg-muted/40"
                    >
                      Show {hiddenRowCount.toLocaleString()} more…
                    </button>
                  )}
                </div>
              )}

              {!isMobile && (
                <table className="w-full min-w-[640px] text-sm">
                  {/* Sticky header — pinned to the parent
                      ``flex-1 overflow-auto`` scroll container so the
                      column headers stay visible while scrolling a
                      long IP list. ``bg-card`` is an opaque base so
                      the muted overlay on the <tr> doesn't let body
                      rows bleed through as the user scrolls. */}
                  <thead className="sticky top-0 z-10 bg-card">
                    <tr className="border-b bg-muted/40 text-xs">
                      <th className="w-8 px-2 py-2">
                        {(() => {
                          const selectable = (filteredAddresses ?? []).filter(
                            (a: IPAddress) =>
                              a.status !== "network" &&
                              a.status !== "broadcast" &&
                              !a.auto_from_lease &&
                              // Never select a row the table is currently hiding.
                              !(hideReserved && isPaddingRow(a)) &&
                              // Only rows the caller can actually write — matches
                              // the per-row checkbox gate so a delegated operator
                              // (address sets, #103) can't select rows a bulk op
                              // would then partially 403 (#514).
                              permitsWriteIp(a.address),
                          );
                          const allSelected =
                            selectable.length > 0 &&
                            selectable.every((a: IPAddress) =>
                              selectedIpIds.has(a.id),
                            );
                          return (
                            <input
                              type="checkbox"
                              checked={allSelected}
                              aria-label="Select all"
                              onChange={(e) => {
                                if (e.target.checked) {
                                  setSelectedIpIds(
                                    new Set(
                                      selectable.map((a: IPAddress) => a.id),
                                    ),
                                  );
                                } else {
                                  setSelectedIpIds(new Set());
                                }
                              }}
                            />
                          );
                        })()}
                      </th>
                      {showIcons && (
                        <th className="w-8 px-2 py-2">
                          <span className="sr-only">Icon</span>
                        </th>
                      )}
                      {addressColumns(dhcpOn, dnsOn).map((col) => {
                        const label =
                          col === "mac"
                            ? "MAC"
                            : col === "dns"
                              ? "DNS"
                              : col === "pool"
                                ? "DHCP Pool"
                                : col;
                        // #519: address / hostname / mac / description /
                        // status / dns are client-sortable. tags + pool are
                        // not (composite / order-dependent).
                        const sortKey = (
                          {
                            address: "address",
                            hostname: "hostname",
                            mac: "mac",
                            description: "description",
                            status: "status",
                            dns: "dns",
                          } as Record<string, AddressSortKey | undefined>
                        )[col];
                        return (
                          <th
                            key={col}
                            className="px-4 py-2 text-left font-medium"
                          >
                            <span className="inline-flex items-center gap-1">
                              {sortKey ? (
                                <SortLabel
                                  label={label}
                                  sortKey={sortKey}
                                  state={sortState}
                                  onSort={onSort}
                                />
                              ) : (
                                <span className="capitalize">{label}</span>
                              )}
                              <button
                                onClick={() => setShowFilters((v) => !v)}
                                title={`Filter by ${label}`}
                                className={cn(
                                  "rounded p-0.5 hover:bg-accent",
                                  colFilters[col]
                                    ? "text-primary"
                                    : showFilters
                                      ? "text-primary/40"
                                      : "text-muted-foreground/30 hover:text-muted-foreground",
                                )}
                              >
                                <Filter className="h-2.5 w-2.5" />
                              </button>
                            </span>
                          </th>
                        );
                      })}
                      <th
                        className="px-4 py-2 text-center font-medium"
                        title="Alive: green = seen <24h, amber = 24h–7d, red = >7d, grey = never"
                      >
                        <SortLabel
                          label="Seen"
                          sortKey="last_seen"
                          state={sortState}
                          onSort={onSort}
                        />
                      </th>
                      <th className="px-4 py-2 text-left font-medium">
                        Network
                      </th>
                      <th className="px-4 py-2 text-right">
                        {hasActiveFilter && (
                          <button
                            onClick={(e) => {
                              handOffFocusOnRemove(e.currentTarget);
                              setColFilters({
                                address: "",
                                hostname: "",
                                mac: "",
                                description: "",
                                tags: "",
                                status: "",
                                dns: "",
                                pool: "",
                              });
                              setFilterModes({});
                              setAddressTagFilters([]);
                            }}
                            title="Clear all filters"
                            className="rounded p-0.5 text-primary hover:text-destructive"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        )}
                      </th>
                    </tr>
                    {showFilters && (
                      <tr className="border-b bg-muted/10 text-xs">
                        <td />
                        {showIcons && <td />}
                        {addressColumns(dhcpOn, dnsOn).map((col) => (
                          <td key={col} className="px-2 py-1">
                            {col === "status" ? (
                              <select
                                value={colFilters.status}
                                onChange={(e) =>
                                  setColFilters((p) => ({
                                    ...p,
                                    status: e.target.value,
                                  }))
                                }
                                className="w-full rounded border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                              >
                                <option value="">All</option>
                                {/* The usual ones, and whatever else a row
                                    here carries (#6638). */}
                                {[
                                  ...new Set([
                                    "allocated",
                                    "available",
                                    "reserved",
                                    "deprecated",
                                    "discovered",
                                    "dhcp",
                                    "static_dhcp",
                                    "network",
                                    "broadcast",
                                    "orphan",
                                    ...(addresses?.map((a) => a.status) ?? []),
                                  ]),
                                ].map((s) => (
                                  <option key={s} value={s}>
                                    {s}
                                  </option>
                                ))}
                              </select>
                            ) : col === "dns" ? (
                              <select
                                value={colFilters.dns}
                                onChange={(e) =>
                                  setColFilters((p) => ({
                                    ...p,
                                    dns: e.target.value,
                                  }))
                                }
                                className="w-full rounded border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                              >
                                <option value="">All</option>
                                <option value="in-sync">In sync</option>
                                <option value="out-of-sync">Out of sync</option>
                                <option value="forward-skipped">
                                  Forward DNS skipped
                                </option>
                                <option value="n/a">N/A</option>
                              </select>
                            ) : (
                              <div className="flex items-center">
                                <input
                                  type="text"
                                  value={colFilters[col]}
                                  onChange={(e) =>
                                    setColFilters((p) => ({
                                      ...p,
                                      [col]: e.target.value,
                                    }))
                                  }
                                  placeholder="Filter…"
                                  aria-label="Filter"
                                  className="w-full min-w-0 rounded-l border border-r-0 bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                                />
                                <FilterModePicker
                                  value={filterModes[col] ?? "contains"}
                                  onChange={(m) =>
                                    setFilterModes((p) => ({ ...p, [col]: m }))
                                  }
                                />
                              </div>
                            )}
                          </td>
                        ))}
                        {/* Network column has no filter input yet — operators
                            can still filter via the per-device pages. */}
                        <td />
                        <td />
                      </tr>
                    )}
                  </thead>
                  <tbody className={zebraBodyCls}>
                    {filteredAddresses?.length === 0 && (
                      <tr>
                        <td
                          colSpan={12}
                          className="px-4 py-6 text-center text-sm text-muted-foreground"
                        >
                          No addresses match the active filters.
                        </td>
                      </tr>
                    )}
                    {visibleRows.map((row, rowIdx) => {
                      if (row.kind === "pool-boundary") {
                        const pool = row.pool;
                        const isDynamic = pool.pool_type === "dynamic";
                        const tint = isDynamic
                          ? "bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 border-y border-cyan-500/30"
                          : pool.pool_type === "reserved"
                            ? "bg-violet-500/10 text-violet-700 dark:text-violet-300 border-y border-violet-500/30"
                            : "bg-zinc-500/10 text-zinc-700 dark:text-zinc-300 border-y border-zinc-500/30";
                        const arrow = row.boundary === "start" ? "▼" : "▲";
                        const label =
                          row.boundary === "start"
                            ? `Start of ${pool.pool_type} pool`
                            : `End of ${pool.pool_type} pool`;
                        const anchorIp =
                          row.boundary === "start"
                            ? pool.start_ip
                            : pool.end_ip;
                        return (
                          <tr key={`pool-${pool.id}-${row.boundary}-${rowIdx}`}>
                            <td
                              colSpan={12}
                              className={cn("px-4 py-1.5", tint)}
                            >
                              <span className="mr-2 font-mono text-xs">
                                {arrow}
                              </span>
                              <span className="text-xs font-semibold uppercase tracking-wide">
                                {label}
                              </span>
                              {pool.name && (
                                <span className="ml-2 text-xs">
                                  — {pool.name}
                                </span>
                              )}
                              <span className="ml-2 font-mono text-xs opacity-80">
                                {anchorIp}
                              </span>
                              <span className="ml-3 text-[11px] opacity-70">
                                range {pool.start_ip} – {pool.end_ip}
                              </span>
                            </td>
                          </tr>
                        );
                      }
                      if (row.kind === "gap") {
                        const count = row.endIpInt - row.startIpInt + 1;
                        const startIp = intToIpv4(row.startIpInt);
                        const endIp = intToIpv4(row.endIpInt);
                        const label =
                          count === 1 ? startIp : `${startIp} – ${endIp}`;
                        return (
                          <tr
                            key={`gap-${row.startIpInt}-${row.endIpInt}`}
                            aria-label={`${count} unallocated IP${count === 1 ? "" : "s"} between rows`}
                            className={
                              canAllocate
                                ? "cursor-pointer hover:bg-emerald-500/[0.10]"
                                : undefined
                            }
                            onClick={() => {
                              if (!canAllocate) return;
                              setAddModalRange({
                                startIpInt: row.startIpInt,
                                endIpInt: row.endIpInt,
                              });
                              setShowAddModal(true);
                            }}
                            title={
                              canAllocate
                                ? poolsUnknown
                                  ? `Allocate an IP from this range (${count} not allocated in IPAM)`
                                  : `Allocate an IP from this free range (${count} available)`
                                : `${count} ${freeWord}`
                            }
                          >
                            <td
                              colSpan={12}
                              className="border-y border-dashed border-emerald-400/30 bg-emerald-500/[0.04] px-4 py-0.5 text-[11px] text-emerald-700/80 dark:border-emerald-500/30 dark:text-emerald-300/70"
                            >
                              <span className="font-mono">{label}</span>
                              <span className="ml-2 opacity-70">
                                · {count} {freeWord}
                              </span>
                              {canAllocate && (
                                <span className="ml-2 opacity-60">
                                  · click to allocate
                                </span>
                              )}
                            </td>
                          </tr>
                        );
                      }
                      const addr = row.addr;
                      const dnsState = ipDnsState(addr);
                      const systemRow =
                        addr.status === "network" ||
                        addr.status === "broadcast" ||
                        !!addr.auto_from_lease;
                      const rowSelected = selectedIpIds.has(addr.id);
                      // RBAC gate (#103/#449): subnet-write OR the IP falls
                      // inside an address set the operator can write. The
                      // server is the real gate — this only hides affordances.
                      const permitsWrite = permitsWriteIp(addr.address);
                      const canEdit =
                        !systemRow &&
                        addr.status !== "orphan" &&
                        !isReadOnly(addr.status) &&
                        permitsWrite;
                      return (
                        <ContextMenu key={addr.id}>
                          <ContextMenuTrigger asChild>
                            <tr
                              ref={registerHighlightRow(addr.id)}
                              onClick={() => setViewingAddress(addr)}
                              className={cn(
                                "group/addr border-b last:border-0 hover:bg-muted/20 cursor-pointer",
                                (addr.status === "network" ||
                                  addr.status === "broadcast") &&
                                  "opacity-50",
                                addr.status === "orphan" && "opacity-40",
                                // Gray out rows the operator can't write
                                // (no subnet-write + not in a writable set).
                                // Read stays active (row click → detail).
                                !systemRow &&
                                  addr.status !== "orphan" &&
                                  !permitsWrite &&
                                  "opacity-50",
                                selectedRowClass(rowSelected),
                                isHighlightedRow(addr.id) &&
                                  "spatium-row-highlight",
                              )}
                            >
                              <td
                                className="w-8 px-2 py-2"
                                onClick={(e) => e.stopPropagation()}
                              >
                                {!systemRow && permitsWrite && (
                                  <input
                                    type="checkbox"
                                    checked={rowSelected}
                                    aria-label={`Select ${addr.address}`}
                                    onClick={(e) => {
                                      // ``onClick`` fires before ``onChange``
                                      // and exposes shiftKey; stash it so
                                      // the change handler can decide
                                      // single vs. range toggle.
                                      shiftDownAtClickRef.current = e.shiftKey;
                                    }}
                                    onChange={(e) => {
                                      const newChecked = e.target.checked;
                                      const lastId = lastClickedIpIdRef.current;
                                      const useRange =
                                        shiftDownAtClickRef.current &&
                                        lastId !== null &&
                                        lastId !== addr.id;
                                      shiftDownAtClickRef.current = false;
                                      lastClickedIpIdRef.current = addr.id;

                                      setSelectedIpIds((prev) => {
                                        const next = new Set(prev);
                                        if (useRange) {
                                          // Build the IP-only selectable
                                          // order from the same tableRows
                                          // that drives rendering, so the
                                          // range matches what the user
                                          // sees on screen.
                                          const ids: string[] = [];
                                          for (const r of tableRows) {
                                            if (r.kind !== "ip") continue;
                                            const a = r.addr;
                                            if (
                                              a.status === "network" ||
                                              a.status === "broadcast" ||
                                              a.auto_from_lease ||
                                              // Skip rows the caller can't write so
                                              // a shift-range can't sweep in
                                              // un-writable rows (#514).
                                              !permitsWriteIp(a.address)
                                            )
                                              continue;
                                            ids.push(a.id);
                                          }
                                          const lo = ids.indexOf(lastId!);
                                          const hi = ids.indexOf(addr.id);
                                          if (lo !== -1 && hi !== -1) {
                                            const [s, e2] =
                                              lo < hi ? [lo, hi] : [hi, lo];
                                            for (let i = s; i <= e2; i++) {
                                              if (newChecked) next.add(ids[i]);
                                              else next.delete(ids[i]);
                                            }
                                            return next;
                                          }
                                        }
                                        if (newChecked) next.add(addr.id);
                                        else next.delete(addr.id);
                                        return next;
                                      });
                                    }}
                                  />
                                )}
                              </td>
                              {showIcons && (
                                <td className="w-8 px-2 py-2 text-muted-foreground">
                                  <IconCell
                                    icon={addr.effective_icon}
                                    source={addr.icon_source}
                                  />
                                </td>
                              )}
                              <td className="px-4 py-2 font-mono font-medium">
                                <span className="inline-flex items-center gap-0.5">
                                  {/* The keyboard path to the row's detail
                                      dialog, which a click on the row opens
                                      (#2724). */}
                                  <button
                                    type="button"
                                    onClick={() => setViewingAddress(addr)}
                                    title="View details"
                                    className="font-mono font-medium hover:underline focus-visible:underline focus:outline-none"
                                  >
                                    {addr.address}
                                  </button>
                                  <CopyButton text={addr.address} />
                                </span>
                              </td>
                              <td
                                className={cn(
                                  "px-4 py-2",
                                  breakLongWords(addr.fqdn ?? addr.hostname),
                                )}
                              >
                                <span className="inline-flex items-center gap-1.5">
                                  <InlineEditableText
                                    value={addr.hostname ?? ""}
                                    placeholder="hostname"
                                    disabled={!canEdit}
                                    onSave={(v) =>
                                      inlineEditMut.mutate({
                                        id: addr.id,
                                        data: { hostname: v.trim() || null },
                                      })
                                    }
                                    display={
                                      addr.fqdn ? (
                                        <span className="font-mono text-xs">
                                          {displayHost(
                                            addr.hostname,
                                            addr.fqdn,
                                          )}
                                        </span>
                                      ) : addr.hostname ? (
                                        <span className="text-muted-foreground">
                                          {addr.hostname}
                                        </span>
                                      ) : (
                                        <span className="text-muted-foreground/40">
                                          —
                                        </span>
                                      )
                                    }
                                  />
                                  {(addr.alias_count ?? 0) > 0 && (
                                    <span
                                      className="inline-flex items-center rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-medium text-indigo-700 dark:bg-indigo-900/30 dark:text-indigo-400"
                                      title={`${addr.alias_count} alias${(addr.alias_count ?? 0) === 1 ? "" : "es"}${canEdit ? " — edit IP to view" : ""}`}
                                    >
                                      +{addr.alias_count}{" "}
                                      {addr.alias_count === 1
                                        ? "alias"
                                        : "aliases"}
                                    </span>
                                  )}
                                  {natOn &&
                                    (addr.nat_mapping_count ?? 0) > 0 && (
                                      <button
                                        type="button"
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          setNatModalIp(addr);
                                        }}
                                        className="inline-flex items-center rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 hover:bg-amber-200 dark:bg-amber-900/30 dark:text-amber-400 dark:hover:bg-amber-900/50"
                                        title={`Click to view ${addr.nat_mapping_count} NAT mapping${(addr.nat_mapping_count ?? 0) === 1 ? "" : "s"}`}
                                      >
                                        NAT {addr.nat_mapping_count}
                                      </button>
                                    )}
                                </span>
                              </td>
                              <td className="px-4 py-2 font-mono text-xs">
                                {addr.mac_address ? (
                                  <>
                                    {addr.mac_address}
                                    {addr.is_voip_phone && (
                                      <span
                                        title={
                                          addr.vendor
                                            ? `VoIP phone — ${addr.vendor}`
                                            : "VoIP phone"
                                        }
                                        className="inline-flex"
                                      >
                                        <Phone
                                          className="ml-1 inline h-3 w-3 align-text-bottom text-sky-600 dark:text-sky-400"
                                          aria-label="VoIP phone"
                                        />
                                      </span>
                                    )}
                                    {addr.vendor && (
                                      <span className="ml-1 font-sans text-[11px] text-muted-foreground">
                                        ({addr.vendor})
                                      </span>
                                    )}
                                  </>
                                ) : (
                                  <span className="text-muted-foreground/40">
                                    —
                                  </span>
                                )}
                              </td>
                              <td
                                className={cn(
                                  "px-4 py-2 text-muted-foreground",
                                  breakLongWords(addr.description),
                                )}
                              >
                                <InlineEditableText
                                  value={addr.description ?? ""}
                                  placeholder="description"
                                  disabled={!canEdit}
                                  onSave={(v) =>
                                    inlineEditMut.mutate({
                                      id: addr.id,
                                      data: { description: v.trim() },
                                    })
                                  }
                                  display={
                                    addr.description ? (
                                      // On the text, not the editing
                                      // wrapper: a reader gets it bare.
                                      <span
                                        className={
                                          breakLongWords(addr.description) &&
                                          "line-clamp-2"
                                        }
                                        title={
                                          breakLongWords(addr.description) &&
                                          addr.description
                                        }
                                      >
                                        {addr.description}
                                      </span>
                                    ) : (
                                      <span className="text-muted-foreground/40">
                                        —
                                      </span>
                                    )
                                  }
                                />
                              </td>
                              <td className="px-4 py-2">
                                {(() => {
                                  const t =
                                    (addr.tags as Record<
                                      string,
                                      unknown
                                    > | null) ?? {};
                                  const entries = Object.entries(t);
                                  if (entries.length === 0)
                                    return (
                                      <span className="text-muted-foreground/40">
                                        —
                                      </span>
                                    );
                                  return (
                                    <div className="flex flex-wrap gap-1">
                                      {entries.map(([k, v]) => {
                                        const vStr = v == null ? "" : String(v);
                                        const label = vStr ? `${k}=${vStr}` : k;
                                        return (
                                          <button
                                            key={k}
                                            type="button"
                                            onClick={() => {
                                              setColFilters((p) => ({
                                                ...p,
                                                tags: label,
                                              }));
                                              setShowFilters(true);
                                            }}
                                            title={`Filter by ${label}`}
                                            className="inline-flex max-w-[14rem] items-center truncate rounded border border-sky-200 bg-sky-50 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 hover:border-sky-300 hover:bg-sky-100 dark:border-sky-900/60 dark:bg-sky-900/30 dark:text-sky-300 dark:hover:bg-sky-900/50"
                                          >
                                            {label}
                                          </button>
                                        );
                                      })}
                                    </div>
                                  );
                                })()}
                              </td>
                              <td className="px-4 py-2">
                                <span className="inline-flex items-center">
                                  <InlineStatusSelect
                                    status={addr.status}
                                    disabled={!canEdit}
                                    onSave={(v) => {
                                      if (
                                        addr.static_assignment_id &&
                                        v !== "static_dhcp"
                                      ) {
                                        inlineEditMut.reset();
                                        setStatusAsk({ addr, status: v });
                                      } else
                                        inlineEditMut.mutate({
                                          id: addr.id,
                                          data: { status: v },
                                        });
                                    }}
                                  />
                                  {addr.role ? (
                                    <RoleBadge role={addr.role} />
                                  ) : null}
                                </span>
                              </td>
                              {dhcpOn && (
                                <td className="px-4 py-2">
                                  {(() => {
                                    // See ``ipPoolLabel``.
                                    if (addr.status === "static_dhcp") {
                                      // #6492: the status alone makes no
                                      // reservation.
                                      if (!addr.static_assignment_id)
                                        return (
                                          <span className="inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-medium bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-400">
                                            {ipPoolLabel(addr)}
                                          </span>
                                        );
                                      return (
                                        <span className="inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-medium bg-violet-100 text-violet-800 dark:bg-violet-900/30 dark:text-violet-400">
                                          {ipPoolLabel(addr)}
                                        </span>
                                      );
                                    }
                                    const pi = ipPoolInfo(addr);
                                    if (!pi)
                                      return (
                                        <span className="text-muted-foreground/40">
                                          —
                                        </span>
                                      );
                                    const cls =
                                      pi.type === "dynamic"
                                        ? "bg-cyan-100 text-cyan-800 dark:bg-cyan-900/30 dark:text-cyan-400"
                                        : pi.type === "reserved"
                                          ? "bg-violet-100 text-violet-800 dark:bg-violet-900/30 dark:text-violet-400"
                                          : "bg-zinc-100 text-zinc-600 dark:bg-zinc-800/30 dark:text-zinc-400";
                                    return (
                                      <span
                                        className={`inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-medium ${cls}`}
                                      >
                                        {pi.name}
                                      </span>
                                    );
                                  })()}
                                </td>
                              )}
                              {dnsOn && (
                                <td className="px-4 py-2">
                                  {dnsState === "in-sync" ? (
                                    <span
                                      className="inline-flex items-center gap-1 text-xs text-emerald-600"
                                      title="DNS records match IPAM"
                                    >
                                      <span className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500" />
                                      in sync
                                    </span>
                                  ) : dnsState === "out-of-sync" ? (
                                    <span
                                      className="inline-flex items-center gap-1 text-xs text-amber-600"
                                      title={
                                        heldReasons.get(addr.id) ??
                                        `DNS records are missing or differ${canDnsSync ? " — open Sync DNS to reconcile" : ""}`
                                      }
                                    >
                                      <span className="inline-block h-1.5 w-1.5 rounded-full bg-amber-500" />
                                      out of sync
                                    </span>
                                  ) : dnsState === "forward-skipped" ? (
                                    <span
                                      className="inline-flex items-center gap-1 text-xs text-muted-foreground"
                                      title={gatewayForwardSkippedNote(
                                        permitsWrite,
                                      )}
                                    >
                                      <span className="inline-block h-1.5 w-1.5 rounded-full bg-muted-foreground/50" />
                                      {GATEWAY_FORWARD_SKIPPED_LABEL}
                                    </span>
                                  ) : (
                                    <span className="text-muted-foreground/40">
                                      —
                                    </span>
                                  )}
                                </td>
                              )}
                              {/* Seen — recency dot derived from
                                  ``last_seen_at``. Orthogonal to status:
                                  an ``allocated`` row can still be cold,
                                  a ``discovered`` row can be alive right
                                  now. Tooltip carries exact age + method. */}
                              <td className="px-4 py-2">
                                <SeenDot
                                  lastSeenAt={addr.last_seen_at}
                                  lastSeenMethod={addr.last_seen_method}
                                  unknownReason={addr.seen_unknown_reason}
                                  withLabel
                                />
                              </td>
                              {/* Network discovery — switch / port / VLAN
                                  from the SNMP-discovered FDB. May render
                                  multiple lines for trunk ports / hypervisor
                                  hosts where one MAC is learned across VLANs. */}
                              <td className="px-4 py-2">
                                <NetworkContextCell
                                  entries={
                                    subnetNetworkContext?.[addr.id] ?? []
                                  }
                                />
                              </td>
                              <td
                                className="px-4 py-2 text-right"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <div className="flex items-center justify-end gap-1">
                                  {addr.status === "orphan" ? (
                                    // #2520 — restore / purge / edit / delete are writes:
                                    // a row the operator may not write offers none.
                                    permitsWrite ? (
                                      <>
                                        <button
                                          onClick={() =>
                                            restoreAddr.mutate(addr.id)
                                          }
                                          disabled={restoreAddr.isPending}
                                          className="rounded p-1 text-xs text-muted-foreground hover:text-green-600"
                                          title="Mark this orphaned address as allocated again."
                                          aria-label="Restore (mark as allocated)"
                                        >
                                          <RefreshCw className="h-3.5 w-3.5" />
                                        </button>
                                        <button
                                          onClick={() =>
                                            setConfirmPurgeAddr(addr)
                                          }
                                          className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                                          title="Permanently delete this orphaned address after you confirm. This cannot be undone."
                                          aria-label={`Permanently delete ${addr.address}`}
                                          // #3392 — the purge is a DELETE: as
                                          // the right-click Delete Forever….
                                          {...permissionGate(
                                            permitsDeleteIp(addr.address),
                                            NEEDS_ADDRESS_DELETE,
                                          )}
                                        >
                                          <Trash2 className="h-3.5 w-3.5" />
                                        </button>
                                      </>
                                    ) : null
                                  ) : addr.auto_from_lease ? (
                                    // Mirror of a dynamic DHCP lease — the DHCP
                                    // server owns the state; editing or deleting
                                    // from IPAM would just get overwritten on
                                    // the next pull. Show a lock hint instead.
                                    <span
                                      className="inline-flex items-center rounded p-1 text-muted-foreground/60"
                                      title="Managed by DHCP server — edit the lease or reservation at the source. This row is refreshed by the lease-pull task."
                                    >
                                      <Lock className="h-3.5 w-3.5" />
                                    </span>
                                  ) : !isReadOnly(addr.status) &&
                                    permitsWrite ? (
                                    <>
                                      <button
                                        onClick={() => setEditingAddress(addr)}
                                        className="rounded p-1 text-muted-foreground hover:text-foreground"
                                        title={`Edit ${addr.address}`}
                                        aria-label={`Edit ${addr.address}`}
                                        {...editFormGate}
                                      >
                                        <Pencil className="h-3.5 w-3.5" />
                                      </button>
                                      <button
                                        onClick={() =>
                                          setConfirmDeleteAddr(addr)
                                        }
                                        className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                                        title={`Delete ${addr.address}`}
                                        aria-label={`Delete ${addr.address}`}
                                        // #3409 — DELETE /addresses/{id} takes
                                        // delete, not write.
                                        {...permissionGate(
                                          permitsDeleteIp(addr.address),
                                          NEEDS_ADDRESS_DELETE,
                                        )}
                                      >
                                        <Trash2 className="h-3.5 w-3.5" />
                                      </button>
                                    </>
                                  ) : null}
                                </div>
                              </td>
                            </tr>
                          </ContextMenuTrigger>
                          <ContextMenuContent>
                            <ContextMenuLabel>{addr.address}</ContextMenuLabel>
                            <ContextMenuSeparator />
                            <ContextMenuItem
                              onSelect={() => void copyOrAlert(addr.address)}
                            >
                              Copy IP
                            </ContextMenuItem>
                            {addr.fqdn && (
                              <ContextMenuItem
                                onSelect={() => void copyOrAlert(addr.fqdn!)}
                              >
                                Copy FQDN
                              </ContextMenuItem>
                            )}
                            {addr.mac_address && (
                              <ContextMenuItem
                                onSelect={() =>
                                  void copyOrAlert(addr.mac_address!)
                                }
                              >
                                Copy MAC
                              </ContextMenuItem>
                            )}
                            {canEdit && (
                              <>
                                <ContextMenuSeparator />
                                <ContextMenuItem
                                  onSelect={() => setEditingAddress(addr)}
                                  {...editFormGate}
                                >
                                  Edit…
                                </ContextMenuItem>
                                <ContextMenuItem
                                  destructive
                                  onSelect={() => setConfirmDeleteAddr(addr)}
                                  {...permissionGate(
                                    permitsDeleteIp(addr.address),
                                    NEEDS_ADDRESS_DELETE,
                                  )}
                                >
                                  Delete…
                                </ContextMenuItem>
                                {addr.status !== "orphan" && (
                                  <ContextMenuItem
                                    destructive
                                    onSelect={() => setDecommissionAddr(addr)}
                                    {...permissionGate(
                                      permitsDeleteIp(addr.address),
                                      NEEDS_ADDRESS_DELETE,
                                    )}
                                  >
                                    Decommission host…
                                  </ContextMenuItem>
                                )}
                              </>
                            )}
                            {addr.status === "orphan" && (
                              <>
                                <ContextMenuSeparator />
                                <ContextMenuItem
                                  onSelect={() => restoreAddr.mutate(addr.id)}
                                  {...permissionGate(
                                    permitsWrite,
                                    NEEDS_ADDRESS_WRITE,
                                  )}
                                >
                                  Restore
                                </ContextMenuItem>
                                <ContextMenuItem
                                  destructive
                                  onSelect={() => setConfirmPurgeAddr(addr)}
                                  {...permissionGate(
                                    permitsWrite &&
                                      permitsDeleteIp(addr.address),
                                    NEEDS_ADDRESS_DELETE,
                                  )}
                                >
                                  Delete Forever…
                                </ContextMenuItem>
                              </>
                            )}
                            {addr.auto_from_lease && (
                              <>
                                <ContextMenuSeparator />
                                <ContextMenuItem disabled>
                                  Managed by DHCP — read-only
                                </ContextMenuItem>
                                {perms.isSuperadmin && (
                                  <ContextMenuItem
                                    onSelect={() => setReprovisionAddr(addr)}
                                  >
                                    Re-provision to static…
                                  </ContextMenuItem>
                                )}
                              </>
                            )}
                          </ContextMenuContent>
                        </ContextMenu>
                      );
                    })}
                    {hiddenRowCount > 0 && (
                      <tr>
                        <td colSpan={12} className="px-4 py-2 text-center">
                          <button
                            type="button"
                            onClick={() => setShowAllAddressRows(true)}
                            className="rounded-md border border-dashed px-3 py-1 text-xs text-muted-foreground hover:bg-muted/40"
                            title="Rendering is capped for performance on large subnets"
                          >
                            Show {hiddenRowCount.toLocaleString()} more row
                            {hiddenRowCount === 1 ? "" : "s"}…
                          </button>
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              )}
            </>
          )}
        </div>
      )}

      {showAddModal && (
        <AddAddressModal
          subnetId={subnet.id}
          presetRange={addModalRange}
          nextAvailable={canAllocateBulk}
          onlyInSets={setDelegateUnlisted && !subnetWritable}
          onClose={() => {
            setShowAddModal(false);
            setAddModalRange(null);
          }}
        />
      )}
      {showEditSubnet && (
        <EditSubnetModal
          subnet={subnet}
          onClose={(updated) => {
            setShowEditSubnet(false);
            if (updated) onSubnetEdited(updated);
          }}
          onDeleted={() => {
            setShowEditSubnet(false);
            onSubnetDeleted?.();
          }}
        />
      )}
      {showResizeSubnet && (
        <ResizeSubnetModal
          subnet={subnet}
          onClose={() => setShowResizeSubnet(false)}
          onCommitted={(result) => {
            // Refresh the subnet in-place so the header reflects the new
            // CIDR without remounting the whole view.
            onSubnetEdited(result.subnet);
          }}
        />
      )}
      {showReconcile && (
        <ReconciliationModal
          subnet={subnet}
          canDiscover={canWriteSubnets}
          canEdit={subnetWritable || writableSets.length > 0}
          onClose={() => setShowReconcile(false)}
        />
      )}
      {showSplitSubnet && (
        <SplitSubnetModal
          subnet={subnet}
          onClose={() => setShowSplitSubnet(false)}
          onCommitted={() => {
            qc.invalidateQueries({ queryKey: ["subnets"] });
            qc.invalidateQueries({ queryKey: ["blocks"] });
            // Parent subnet was deleted; bounce back to the space.
            onSubnetDeleted?.();
          }}
        />
      )}
      {showMergeSubnet && (
        <MergeSubnetSiblingPicker
          subnet={subnet}
          onClose={() => setShowMergeSubnet(false)}
          onCommitted={() => {
            qc.invalidateQueries({ queryKey: ["subnets"] });
            qc.invalidateQueries({ queryKey: ["blocks"] });
            onSubnetDeleted?.();
          }}
        />
      )}
      {showSubnetScan && (
        <NmapScanModal
          ip={subnet.network}
          defaultPreset="subnet_sweep"
          title={`Scan subnet — ${subnet.network}${subnet.name ? ` (${subnet.name})` : ""}`}
          onClose={() => setShowSubnetScan(false)}
        />
      )}
      {showBulkAllocate && (
        <BulkAllocateModal
          subnet={subnet}
          onClose={() => setShowBulkAllocate(false)}
          onCommitted={() => {
            qc.invalidateQueries({ queryKey: ["addresses", subnet.id] });
            qc.invalidateQueries({ queryKey: ["subnets"] });
            qc.invalidateQueries({ queryKey: ["blocks"] });
          }}
        />
      )}
      {showDnsSync && (
        <DnsSyncModal
          scope={{ kind: "subnet", id: subnet.id, label: subnet.network }}
          onClose={() => setShowDnsSync(false)}
        />
      )}
      {showDhcpSync && (
        <DhcpSyncModal
          subnetId={subnet.id}
          onClose={() => setShowDhcpSync(false)}
        />
      )}
      {showSyncAll && (
        <SyncAllModal
          subnet={subnet}
          onClose={() => setShowSyncAll(false)}
          onOpenDnsDetails={() => {
            setShowSyncAll(false);
            setShowDnsSync(true);
          }}
        />
      )}
      {showOrphans && (
        <OrphansModal
          subnetId={subnet.id}
          subnetLabel={subnet.network}
          onClose={() => setShowOrphans(false)}
        />
      )}
      {reservationNote && (
        <SavedNoticeModal
          title="Address saved"
          notes={[reservationNote]}
          onClose={() => setReservationNote(null)}
        />
      )}
      {editingAddress && (
        <EditAddressModal
          address={editingAddress}
          onClose={() => setEditingAddress(null)}
        />
      )}
      {reprovisionAddr && (
        <ReprovisionAddressModal
          ip={reprovisionAddr.address}
          mac={reprovisionAddr.mac_address}
          leaseId={reprovisionAddr.dhcp_lease_id}
          onClose={() => setReprovisionAddr(null)}
        />
      )}
      {viewingAddress && (
        <IPDetailModal
          address={viewingAddress}
          subnet={subnet}
          zoneNameById={zoneNameById}
          hasForwardZone={!!dnsDrift?.forward_zone_id}
          canEdit={
            !(
              viewingAddress.status === "network" ||
              viewingAddress.status === "broadcast" ||
              !!viewingAddress.auto_from_lease ||
              viewingAddress.status === "orphan" ||
              isReadOnly(viewingAddress.status)
            ) && permitsWriteIp(viewingAddress.address)
          }
          editFormGate={editFormGate}
          onClose={() => setViewingAddress(null)}
          onEdit={() => {
            const a = viewingAddress;
            setViewingAddress(null);
            setEditingAddress(a);
          }}
          onScan={() => setScanFromDetail(viewingAddress)}
          // #3409 — the detail's Delete is the same DELETE: not offered
          // without delete.
          onDelete={
            viewingAddress && permitsDeleteIp(viewingAddress.address)
              ? () => {
                  const a = viewingAddress;
                  setViewingAddress(null);
                  setConfirmDeleteAddr(a);
                }
              : undefined
          }
          onTagClick={(chip) => {
            // Click-a-tag-to-filter affordance from the issue spec.
            // Dedupe — clicking the same tag twice on consecutive
            // detail-modal opens shouldn't AND a chip with itself.
            setAddressTagFilters((prev) =>
              prev.includes(chip) ? prev : [...prev, chip],
            );
            setViewingAddress(null);
          }}
        />
      )}
      {scanFromDetail && (
        <NmapScanModal
          ip={scanFromDetail.address}
          ipAddressId={scanFromDetail.id}
          onClose={() => setScanFromDetail(null)}
        />
      )}
      {natOn && natModalIp && (
        <NatMappingsForIpModal
          ip={natModalIp}
          onClose={() => setNatModalIp(null)}
        />
      )}
      {decommissionAddr && (
        <DecommissionHostModal
          key={decommissionAddr.id}
          address={decommissionAddr}
          onClose={() => setDecommissionAddr(null)}
        />
      )}
      {confirmDeleteAddr && (
        <DeleteOrOrphanModal
          address={confirmDeleteAddr}
          onOrphan={() => deleteAddr.mutate(confirmDeleteAddr.id)}
          onPurge={() => purgeAddr.mutate(confirmDeleteAddr.id)}
          onClose={() => {
            setConfirmDeleteAddr(null);
            setDeleteError(null);
          }}
          isOrphanPending={deleteAddr.isPending}
          isPurgePending={purgeAddr.isPending}
          error={deleteError}
        />
      )}
      {confirmPurgeAddr && (
        <ConfirmDeleteModal
          title="Permanently Delete"
          message={`Permanently delete ${addressWithHost(confirmPurgeAddr)}? This cannot be undone.`}
          confirmLabel="Delete Forever"
          onConfirm={() => purgeAddr.mutate(confirmPurgeAddr.id)}
          onClose={() => {
            setConfirmPurgeAddr(null);
            setDeleteError(null);
          }}
          isPending={purgeAddr.isPending}
          error={deleteError ?? undefined}
        />
      )}
      <ConfirmModal
        open={statusAsk !== null}
        title={
          keepsReservations(perms)
            ? "Change the status?"
            : "Delete the DHCP reservation?"
        }
        message={
          statusAsk
            ? keepsReservations(perms)
              ? `${addressWithHost(statusAsk.addr)} has a DHCP reservation. You may not delete DHCP reservations, so changing its status to ${statusAsk.status} saves the status only: the reservation stays and is still served.`
              : `${addressWithHost(statusAsk.addr)} has a DHCP reservation. Changing its status to ${statusAsk.status} deletes it, with its description, options and client ID. It does not go to the Trash.`
            : ""
        }
        confirmLabel={
          keepsReservations(perms)
            ? "Change status"
            : "Change status and delete"
        }
        tone={keepsReservations(perms) ? "default" : "destructive"}
        autoFocusCancel
        loading={inlineEditMut.isPending}
        error={inlineEditMut.error ? formatApiError(inlineEditMut.error) : null}
        onConfirm={() => {
          if (statusAsk)
            inlineEditMut.mutate(
              { id: statusAsk.addr.id, data: { status: statusAsk.status } },
              { onSuccess: () => setStatusAsk(null) },
            );
        }}
        onClose={() => {
          setStatusAsk(null);
          inlineEditMut.reset();
        }}
      />
      {showBulkEdit && (
        <BulkEditAddressesModal
          ipIds={[...selectedIpIds]}
          reservationCount={
            (addresses ?? []).filter(
              (a) => selectedIpIds.has(a.id) && a.static_assignment_id,
            ).length
          }
          subnetId={subnet.id}
          onClose={() => setShowBulkEdit(false)}
          onDone={() => {
            setShowBulkEdit(false);
            setSelectedIpIds(new Set());
          }}
        />
      )}
      {showBulkDelete && (
        <BulkDeleteAddressesModal
          ipIds={[...selectedIpIds]}
          addresses={addresses}
          subnetId={subnet.id}
          onClose={() => setShowBulkDelete(false)}
          onDone={() => {
            setShowBulkDelete(false);
            setSelectedIpIds(new Set());
          }}
        />
      )}
    </div>
  );
}

// ─── Edit Subnet Modal ────────────────────────────────────────────────────────

const SUBNET_STATUSES = [
  "active",
  "reserved",
  "deprecated",
  "quarantine",
] as const;

// ─── DNS Sync Modal ──────────────────────────────────────────────────────────

type DnsSyncScope =
  | { kind: "subnet"; id: string; label: string }
  | { kind: "block"; id: string; label: string }
  | { kind: "space"; id: string; label: string };

export function DnsSyncModal({
  scope,
  onClose,
}: {
  scope: DnsSyncScope;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const fetchPreview = () =>
    scope.kind === "subnet"
      ? ipamApi.dnsSyncPreview(scope.id)
      : scope.kind === "block"
        ? ipamApi.dnsSyncPreviewBlock(scope.id)
        : ipamApi.dnsSyncPreviewSpace(scope.id);
  const commitFn = (body: {
    create_for_ip_ids?: string[];
    update_record_ids?: string[];
    delete_stale_record_ids?: string[];
    // #2471 — missing rows left unticked; the API writes none of them.
    skip_records?: { ip_id: string; record_type: string; zone_id: string }[];
  }) =>
    scope.kind === "subnet"
      ? ipamApi.dnsSyncCommit(scope.id, body)
      : scope.kind === "block"
        ? ipamApi.dnsSyncCommitBlock(scope.id, body)
        : ipamApi.dnsSyncCommitSpace(scope.id, body);

  // #516 — reverse (PTR) zones are backfilled as the FIRST step of Apply,
  // NOT on modal open. Creating zones is a WRITE; firing it from a mount
  // effect made this preview-then-commit surface mutate the moment it
  // opened (surprising, and awkward with the #62 approvals story). The
  // backfill is idempotent and still runs before the commit's PTR
  // creation, so drift stays correct — it just happens on the operator's
  // explicit Apply. "missing PTR" rows for a not-yet-created reverse zone
  // are shown in the preview and created (zone + PTR) on commit.
  const backfillFn =
    scope.kind === "subnet"
      ? ipamApi.backfillReverseZonesSubnet
      : scope.kind === "block"
        ? ipamApi.backfillReverseZonesBlock
        : ipamApi.backfillReverseZonesSpace;
  const [backfillResult, setBackfillResult] = useState<{
    created: { subnet: string; zone: string }[];
    skipped: number;
    warnings?: string[];
  } | null>(null);
  const [backfillError, setBackfillError] = useState<string | null>(null);

  const {
    data: cachedOrRead,
    error,
    refetch,
    isFetching,
    isFetchedAfterMount,
  } = useQuery({
    queryKey: ["dns-sync-preview", scope.kind, scope.id],
    queryFn: fetchPreview,
    refetchOnMount: "always",
  });
  // The subnet page reads the same key, so the cache may hold an older report.
  // The ticks are taken from the first one shown (#6070): show only one read
  // since the dialog opened.
  const data = isFetchedAfterMount ? cachedOrRead : undefined;
  // #1840 — a subnet wider than a /24 has a reverse zone per /24; an older
  // API sends only the first one.
  const reverseZoneNames: string[] = data?.reverse_zone_names?.length
    ? data.reverse_zone_names
    : data?.reverse_zone_name
      ? [data.reverse_zone_name]
      : [];

  // The report the operator has looked at, and what they ticked in it. A
  // later read (tab switch, reconnect, Re-check) never changes a tick: rows
  // that appeared, changed or went are named, and Apply waits until the
  // operator has checked them (#6070). See ``dns-sync-selection.ts``.
  const [reviewed, setReviewed] = useState<DnsSyncPreview | null>(null);
  const [selMissing, setSelMissing] = useState<Set<string>>(new Set());
  const [selMismatched, setSelMismatched] = useState<Set<string>>(new Set());
  const [selStale, setSelStale] = useState<Set<string>>(new Set());
  const [result, setResult] = useState<DnsSyncCommitResult | null>(null);

  useEffect(() => {
    if (!data || reviewed) return;
    const ticks = defaultTicks(data);
    setReviewed(data);
    setSelMissing(ticks.missing);
    setSelMismatched(ticks.mismatched);
    setSelStale(ticks.stale);
  }, [data, reviewed]);

  const ticked = keptTicks(data, {
    missing: selMissing,
    mismatched: selMismatched,
    stale: selStale,
  });
  const changes = data && reviewed ? previewChanges(reviewed, data) : null;

  const commitMut = useMutation({
    // The selection is passed in at click time rather than read from this
    // render's closure: React Query refreshes ``mutationFn`` in an effect, so
    // a fast click could otherwise commit an earlier, emptier selection
    // (#2725). The Apply label reads the same state, so the two always agree.
    // The report goes with it: ``skip_records`` must be taken from the rows
    // the operator saw, not from one read while the backfill ran.
    mutationFn: async ({
      preview,
      ...sel
    }: DnsSyncTicks & { preview: DnsSyncPreview }) => {
      // #516 — ensure reverse (PTR) zones exist before creating PTRs.
      // Idempotent; runs here (on Apply) rather than on modal open. A
      // failure is surfaced but non-fatal — A records still commit and any
      // PTRs whose zone couldn't be created come back in res.errors.
      try {
        setBackfillError(null);
        const r = await backfillFn(scope.id);
        setBackfillResult(r);
      } catch (e) {
        // #3334: the server's reason, not axios's "Request failed with
        // status code N"; the error's own message only when there is none.
        setBackfillError(formatApiError(e, "Backfill failed"));
      }
      // missing items keyed as `ip_id:record_type:zone_id` so a single IP can
      // have its A, its PTR and each extra-zone A (#2107) ticked or unticked
      // independently. The rows left unticked ride along as ``skip_records``
      // (#2471) and are not written; an existing record changes only when
      // its Mismatched row is in ``update_record_ids`` (#3081).
      const ipIds = new Set<string>();
      for (const m of preview.missing) {
        if (sel.missing.has(missingKey(m))) ipIds.add(m.ip_id);
      }
      return commitFn({
        create_for_ip_ids: Array.from(ipIds),
        update_record_ids: Array.from(sel.mismatched),
        delete_stale_record_ids: Array.from(sel.stale),
        skip_records: preview.missing
          .filter((m) => !sel.missing.has(missingKey(m)))
          .map((m) => ({
            ip_id: m.ip_id,
            record_type: m.record_type,
            zone_id: m.zone_id,
          })),
      });
    },
    onSuccess: (res) => {
      setResult(res);
      qc.invalidateQueries({ queryKey: ["addresses"] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
      qc.invalidateQueries({ queryKey: ["dns-group-records"] });
      qc.invalidateQueries({ queryKey: ["dns-zones"] });
      // Drop the drift-banner count so the subnet header refreshes after
      // the user applies the sync.
      qc.invalidateQueries({ queryKey: ["dns-sync-summary"] });
      // #6881 — a block's or space's Apply changes the DNS column of subnet
      // pages whose report is cached; this dialog reads its own below.
      if (scope.kind !== "subnet")
        qc.invalidateQueries({ queryKey: ["dns-sync-preview", "subnet"] });
      // Invalidate alone only marks stale — the modal's useQuery doesn't
      // pick that up while the component stays mounted. Force a refetch
      // so the missing/mismatched/stale lists reflect the new DB state.
      // Also clear the selections since the old keys (ip_id / record_id)
      // no longer match rows in the refreshed preview.
      setSelMissing(new Set());
      setSelMismatched(new Set());
      setSelStale(new Set());
      refetch();
    },
  });

  const totalSelected =
    ticked.missing.size + ticked.mismatched.size + ticked.stale.size;
  // While Apply runs, and after it, the report moves because of this dialog.
  const mustReview = !result && !commitMut.isPending && changes !== null;

  function toggle(
    set: Set<string>,
    setter: (s: Set<string>) => void,
    key: string,
  ) {
    const next = new Set(set);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    setter(next);
  }
  function toggleAll(
    items: string[],
    set: Set<string>,
    setter: (s: Set<string>) => void,
  ) {
    setter(items.every((k) => set.has(k)) ? new Set() : new Set(items));
  }

  const { dialogProps, titleProps, dialogStyle, dragHandleProps } =
    useModalDialog(onClose);

  return (
    <div className={MODAL_BACKDROP_CLS}>
      <div
        {...dialogProps}
        className="w-full max-w-[95vw] sm:max-w-3xl rounded-lg border bg-card shadow-lg flex flex-col max-h-[85vh] focus:outline-none"
        style={dialogStyle}
      >
        <div
          {...dragHandleProps}
          className={cn(
            "flex items-center justify-between border-b px-5 py-3",
            dragHandleProps.className,
          )}
        >
          <div>
            <h2 {...titleProps} className="text-base font-semibold">
              DNS Sync — {scope.label}
            </h2>
            <p className="text-xs text-muted-foreground">
              Reconcile IPAM-managed DNS records with the database
              {scope.kind !== "subnet" &&
                ` across all subnets in this ${scope.kind}`}
              . Untick anything you want to leave alone.
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close dialog"
            className="rounded p-1 text-muted-foreground hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-auto px-5 py-4 space-y-5">
          {backfillResult && backfillResult.created.length > 0 && (
            <div
              role="status"
              className="rounded-md border border-blue-500/40 bg-blue-500/10 px-3 py-2 text-xs"
            >
              Backfill created {backfillResult.created.length} reverse zone
              {backfillResult.created.length === 1 ? "" : "s"}:{" "}
              <span className="font-mono">
                {backfillResult.created.map((c) => c.zone).join(", ")}
              </span>
            </div>
          )}
          <WarningNotes notes={backfillResult?.warnings} />
          {commitMut.isError && (
            <p role="alert" className="text-sm text-destructive">
              Apply failed. {formatApiError(commitMut.error)}
            </p>
          )}
          {backfillError && (
            <div
              role="alert"
              className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs"
            >
              Reverse-zone backfill skipped: {backfillError}
            </div>
          )}
          {!isFetchedAfterMount && (
            <p className="text-sm text-muted-foreground">Computing drift…</p>
          )}
          {error && (
            <FormError className="text-sm">
              Failed to load preview. {formatApiError(error)}
            </FormError>
          )}
          {mustReview && changes && (
            <DnsSyncChangeNotice
              changes={changes}
              ticked={ticked}
              onChecked={() => {
                setReviewed(data ?? null);
                setSelMissing(ticked.missing);
                setSelMismatched(ticked.mismatched);
                setSelStale(ticked.stale);
              }}
            />
          )}
          {data && (
            <>
              {/* Zone summary (subnet scope only — block/space span many zones) */}
              {scope.kind === "subnet" && (
                <div className="rounded-md border bg-muted/20 px-3 py-2 text-xs space-y-0.5">
                  <div>
                    <span className="text-muted-foreground">Forward zone:</span>{" "}
                    {data.forward_zone_name ? (
                      <span className="font-mono">
                        {data.forward_zone_name}
                      </span>
                    ) : (
                      <span className="italic text-muted-foreground">
                        none (subnet has no DNS assignment)
                      </span>
                    )}
                  </div>
                  <div>
                    <span className="text-muted-foreground">
                      {reverseZoneNames.length > 1
                        ? `Reverse zones (${reverseZoneNames.length}):`
                        : "Reverse zone:"}
                    </span>{" "}
                    {reverseZoneNames.length > 0 ? (
                      <span
                        className="font-mono break-all"
                        title={reverseZoneNames.join("\n")}
                      >
                        {summarizeZoneNames(reverseZoneNames)}
                      </span>
                    ) : (
                      <span className="italic text-muted-foreground">none</span>
                    )}
                  </div>
                  {data.reverse_zone_skipped_reason && (
                    <p className="mt-1 rounded border border-amber-500/40 bg-amber-500/10 p-2 text-amber-700 dark:text-amber-400">
                      {data.reverse_zone_skipped_reason}
                    </p>
                  )}
                  {data.reverse_view_gap && (
                    <p className="mt-1 rounded border border-amber-500/40 bg-amber-500/10 p-2 text-amber-700 dark:text-amber-400">
                      {data.reverse_view_gap}
                    </p>
                  )}
                </div>
              )}

              <WarningNotes notes={data.zone_warnings} />

              {/* #6882 — what Apply will make, by the API's own judgement. */}
              {!result &&
                !!data.reverse_zones_to_create?.length &&
                data.missing.length +
                  data.mismatched.length +
                  data.stale.length >
                  0 && (
                  <p
                    role="status"
                    className="rounded-md border border-blue-500/40 bg-blue-500/10 px-3 py-2 text-xs"
                  >
                    Apply first creates{" "}
                    {data.reverse_zones_to_create.length === 1
                      ? "the reverse zone"
                      : `${data.reverse_zones_to_create.length} reverse zones`}{" "}
                    <span
                      className="font-mono break-all"
                      title={data.reverse_zones_to_create.join("\n")}
                    >
                      {summarizeZoneNames(data.reverse_zones_to_create)}
                    </span>
                    , whatever is ticked below, and each address you apply gets
                    its PTR record there. Other PTR records of{" "}
                    {data.reverse_zones_to_create.length === 1
                      ? "that zone"
                      : "those zones"}
                    , such as a gateway&apos;s, are listed afterwards: open Sync
                    DNS again to write them.
                  </p>
                )}

              {result && (
                <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs">
                  <div role="status">
                    Applied: {result.created} created · {result.updated} updated
                    · {result.deleted} deleted
                  </div>
                  {(result.skipped_stale_record_ids?.length ?? 0) > 0 && (
                    <div
                      role="status"
                      className="mt-1 text-amber-700 dark:text-amber-400"
                    >
                      {result.skipped_stale_record_ids!.length} stale record
                      {result.skipped_stale_record_ids!.length === 1
                        ? " was"
                        : "s were"}{" "}
                      not deleted: no longer stale in this scope. Re-check to
                      see the current report.
                    </div>
                  )}
                  {result.errors.length > 0 && (
                    <div role="alert" className="mt-1 text-destructive">
                      {result.errors.length} error
                      {result.errors.length === 1 ? "" : "s"}:{" "}
                      {result.errors.join("; ")}
                    </div>
                  )}
                </div>
              )}

              {data.missing.length === 0 &&
                data.mismatched.length === 0 &&
                data.stale.length === 0 &&
                !data.blocked?.length &&
                !result &&
                (data.zone_warnings?.length ? (
                  <p className="text-sm text-amber-700 dark:text-amber-400">
                    No drift in SpatiumDDI's records, but see the DNS server
                    warning above.
                  </p>
                ) : data.reverse_zone_skipped_reason ||
                  data.reverse_view_gap ? (
                  // Not a green check while PTRs are not where they are
                  // looked up (#5927).
                  <p className="text-sm text-amber-700 dark:text-amber-400">
                    No drift in the records checked, but see the reverse zone
                    warning above.
                  </p>
                ) : data.held_back?.length ? null : (
                  // Nor while addresses are held back: listed below (#6134).
                  <p className="text-sm text-emerald-600">
                    ✓ In sync — no drift detected.
                  </p>
                ))}

              {/* #6090 — listed, never applied: a CNAME holds the name. */}
              {(data.blocked?.length ?? 0) > 0 && (
                <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                  <p className="font-semibold">
                    Name held by a CNAME ({data.blocked!.length})
                  </p>
                  <ul className="mt-1 space-y-1">
                    {data.blocked!.map((b) => (
                      <li
                        key={`${b.ip_id}:${b.zone_id}`}
                        className="break-words"
                      >
                        <span className="font-mono">{b.ip_address}</span>{" "}
                        {b.reason}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {/* #6134 — said, not silently skipped. */}
              {!!data.held_back?.length && (
                <HeldBackSection items={data.held_back} />
              )}

              {/* Missing */}
              {data.missing.length > 0 && (
                <DriftSection
                  title="Missing in DNS"
                  description="IPAM expects these records but they don't exist (or were deleted out-of-band). Selecting will re-create them via the agent."
                  count={data.missing.length}
                  selected={ticked.missing.size}
                  onToggleAll={() =>
                    toggleAll(
                      data.missing.map((m) => missingKey(m)),
                      ticked.missing,
                      setSelMissing,
                    )
                  }
                >
                  {data.missing.map((m) => {
                    const key = missingKey(m);
                    return (
                      <DriftRow
                        key={key}
                        checked={ticked.missing.has(key)}
                        onToggle={() => toggle(selMissing, setSelMissing, key)}
                        type={m.record_type}
                        zone={m.zone_name}
                        primary={`${m.expected_name} → ${m.expected_value}`}
                        secondary={`${m.ip_address} (${m.hostname})${
                          m.name_taken
                            ? " — another address has this name too"
                            : ""
                        }`}
                      />
                    );
                  })}
                </DriftSection>
              )}

              {/* Mismatched */}
              {data.mismatched.length > 0 && (
                <DriftSection
                  title="Mismatched"
                  description="The record exists but the name or value differs from what IPAM would create today. Selecting will overwrite the record."
                  count={data.mismatched.length}
                  selected={ticked.mismatched.size}
                  onToggleAll={() =>
                    toggleAll(
                      data.mismatched.map((m) => m.record_id),
                      ticked.mismatched,
                      setSelMismatched,
                    )
                  }
                >
                  {data.mismatched.map((m) => (
                    <DriftRow
                      key={m.record_id}
                      checked={ticked.mismatched.has(m.record_id)}
                      onToggle={() =>
                        toggle(selMismatched, setSelMismatched, m.record_id)
                      }
                      type={m.record_type}
                      zone={m.zone_name}
                      primary={
                        <>
                          <span className="text-destructive line-through">
                            {m.current_name} → {m.current_value}
                          </span>
                          <span className="mx-2 text-muted-foreground">→</span>
                          <span>
                            {m.expected_name} → {m.expected_value}
                          </span>
                        </>
                      }
                      secondary={m.ip_address}
                    />
                  ))}
                </DriftSection>
              )}

              {/* Stale */}
              {data.stale.length > 0 && (
                <DriftSection
                  title="Stale records"
                  description="Auto-generated records IPAM no longer wants (the reason is shown under each one). None are selected by default: selecting one will permanently delete it and push the delete to the DNS server."
                  count={data.stale.length}
                  selected={ticked.stale.size}
                  onToggleAll={() =>
                    toggleAll(
                      data.stale.map((s) => s.record_id),
                      ticked.stale,
                      setSelStale,
                    )
                  }
                >
                  {data.stale.map((s) => (
                    <DriftRow
                      key={s.record_id}
                      checked={ticked.stale.has(s.record_id)}
                      onToggle={() =>
                        toggle(selStale, setSelStale, s.record_id)
                      }
                      type={s.record_type}
                      zone={s.zone_name}
                      primary={`${s.name} → ${s.value}`}
                      secondary={staleReasonText(s.reason)}
                      destructive
                    />
                  ))}
                </DriftSection>
              )}
            </>
          )}
        </div>

        <div className="flex items-center justify-between border-t px-5 py-3">
          <button
            onClick={() => refetch()}
            disabled={isFetching}
            className="flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground disabled:opacity-50"
          >
            <RefreshCw
              className={cn("h-3 w-3", isFetching && "animate-spin")}
            />
            Re-check
          </button>
          <div className="flex items-center gap-2">
            {(() => {
              const noDrift =
                data &&
                data.missing.length === 0 &&
                data.mismatched.length === 0 &&
                data.stale.length === 0;
              const closeOnly = result || noDrift;
              return (
                <>
                  <button
                    onClick={onClose}
                    className={cn(
                      "rounded-md px-3 py-1.5 text-sm",
                      closeOnly
                        ? "bg-primary text-primary-foreground hover:bg-primary/90"
                        : "border hover:bg-muted",
                    )}
                  >
                    {closeOnly ? "Close" : "Cancel"}
                  </button>
                  {!closeOnly && data && (
                    <button
                      onClick={() =>
                        commitMut.mutate({ ...ticked, preview: data })
                      }
                      disabled={
                        totalSelected === 0 || commitMut.isPending || mustReview
                      }
                      className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
                    >
                      {commitMut.isPending
                        ? "Applying…"
                        : `Apply (${totalSelected})`}
                    </button>
                  )}
                </>
              );
            })()}
          </div>
        </div>
      </div>
    </div>
  );
}

export function OrphansModal({
  subnetId,
  subnetLabel,
  onClose,
}: {
  subnetId: string;
  subnetLabel: string;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [purgeError, setPurgeError] = useState<string | null>(null);
  // #6334 — after a 504 the purge is still running: no second run.
  const [stillRunning, setStillRunning] = useState(false);
  // Only the orphans — not the whole subnet (#1256).
  const {
    data: addrs,
    isLoading,
    error: addrsError,
  } = useQuery({
    queryKey: ["addresses", subnetId, "orphans"],
    queryFn: () => ipamApi.listAddresses(subnetId, { status_filter: "orphan" }),
  });
  const orphans = (addrs ?? []).filter((a) => a.status === "orphan");

  const refreshLists = () => {
    qc.invalidateQueries({ queryKey: ["addresses", subnetId] });
    qc.invalidateQueries({ queryKey: ["dns-records"] });
    qc.invalidateQueries({ queryKey: ["dns-group-records"] });
    qc.invalidateQueries({ queryKey: ["dns-zones"] });
    qc.invalidateQueries({ queryKey: ["subnets"] });
    qc.invalidateQueries({ queryKey: ["blocks"] });
  };
  const mut = useMutation({
    mutationFn: () => ipamApi.purgeOrphans(subnetId, Array.from(selected)),
    // A refused purge (404 subnet in Trash, 403, 502) says why, not nothing (#2992).
    onError: (err) => {
      const running = workGoesOn(err, refreshLists);
      setStillRunning(running);
      setPurgeError(
        running ? WORK_GOES_ON : formatApiError(err, "Purge failed"),
      );
    },
    onSuccess: () => {
      refreshLists();
      onClose();
    },
  });

  const toggle = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  const toggleAll = () => {
    if (selected.size === orphans.length) setSelected(new Set());
    else setSelected(new Set(orphans.map((o) => o.id)));
  };

  return (
    <Modal title={`Clean Orphans — ${subnetLabel}`} onClose={onClose} wide>
      <div className="space-y-3">
        <p className="text-sm text-muted-foreground">
          Orphans are IP addresses that were soft-deleted. Selected rows will be
          <span className="font-medium"> permanently removed</span> and their
          auto-generated DNS records torn down.
        </p>
        {isLoading ? (
          <div className="py-6 text-center text-sm text-muted-foreground">
            Loading…
          </div>
        ) : orphans.length === 0 ? (
          <div className="rounded-md border bg-muted/30 py-6 text-center text-sm">
            <ListEmpty error={addrsError} what="this subnet's addresses">
              No orphans in this subnet.
            </ListEmpty>
          </div>
        ) : (
          <div className="rounded-md border">
            <div className="flex items-center gap-3 border-b px-3 py-2 bg-muted/30 text-xs">
              <input
                type="checkbox"
                aria-label="Select all orphans"
                checked={selected.size === orphans.length}
                onChange={toggleAll}
              />
              <span className="flex-1 font-medium">
                {selected.size} of {orphans.length} selected
              </span>
            </div>
            <div className="max-h-80 overflow-y-auto divide-y">
              {orphans.map((o) => (
                <label
                  key={o.id}
                  className="flex items-center gap-3 px-3 py-2 text-sm hover:bg-muted/40 cursor-pointer"
                >
                  <input
                    type="checkbox"
                    checked={selected.has(o.id)}
                    onChange={() => toggle(o.id)}
                  />
                  <span className="font-mono text-xs w-36 truncate">
                    {o.address}
                  </span>
                  <span className="flex-1 truncate text-xs text-muted-foreground">
                    {displayHost(o.hostname, o.fqdn) || "—"}
                  </span>
                  {o.mac_address && (
                    <span className="font-mono text-xs text-muted-foreground">
                      {o.mac_address}
                    </span>
                  )}
                </label>
              ))}
            </div>
          </div>
        )}
        {purgeError && (
          <p
            role="alert"
            className="break-words rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
          >
            {purgeError}
          </p>
        )}
        <div className="flex flex-wrap justify-end gap-2 pt-2">
          {orphans.length === 0 ? (
            <button
              onClick={onClose}
              className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90"
            >
              Close
            </button>
          ) : (
            <>
              <button
                onClick={onClose}
                className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
              >
                Cancel
              </button>
              <button
                disabled={selected.size === 0 || mut.isPending || stillRunning}
                onClick={() => {
                  setPurgeError(null);
                  mut.mutate();
                }}
                className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-40"
              >
                {mut.isPending ? "Purging…" : `Purge ${selected.size}`}
              </button>
            </>
          )}
        </div>
      </div>
    </Modal>
  );
}

/** #6134 — free addresses whose name Sync DNS does not publish by itself. */
function HeldBackSection({ items }: { items: DnsSyncHeldBack[] }) {
  return (
    <div>
      <h3 className="text-sm font-semibold">
        Free addresses not published{" "}
        <span className="font-normal text-muted-foreground">
          ({items.length})
        </span>
      </h3>
      <p className="mb-1 text-xs text-muted-foreground">
        These addresses are Available but still carry a client&apos;s MAC or
        DUID, so Sync DNS neither creates nor deletes their records. To publish
        a name, set the address to Allocated. If the host is gone, clear its
        host name in Edit IP, which also withdraws its records.
      </p>
      <ul className="divide-y rounded-md border">
        {items.map((h) => (
          <li key={h.ip_id} className="px-3 py-2">
            <div className="font-mono text-xs">
              {h.ip_address} ({h.hostname})
            </div>
            <div className="text-[11px] text-muted-foreground">
              {h.published ? "Records still answer" : "No records"}
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

const DRIFT_BUCKET_LABEL: Record<DnsSyncRow["bucket"], string> = {
  missing: "Missing",
  mismatched: "Mismatched",
  stale: "Stale",
};

function driftRowText({ bucket, row }: DnsSyncRow): string {
  if (bucket === "missing")
    return `${row.expected_name} → ${row.expected_value}`;
  if (bucket === "mismatched")
    return `${row.current_name} → ${row.current_value}, expected ${row.expected_name} → ${row.expected_value}`;
  return `${row.name} → ${row.value}`;
}

/** The rows that moved since the operator last looked, by name (#6070). */
function DnsSyncChangeNotice({
  changes,
  ticked,
  onChecked,
}: {
  changes: DnsSyncChanges;
  ticked: DnsSyncTicks;
  onChecked: () => void;
}) {
  const state = (r: DnsSyncRow) =>
    ticked[r.bucket].has(r.key) ? "still ticked" : "not ticked";
  const rows = [
    ...changes.added.map((r) => ["New", r, state(r)] as const),
    ...changes.changed.map((r) => ["Changed", r, state(r)] as const),
    ...changes.removed.map((r) => ["No longer listed", r, ""] as const),
  ];
  return (
    <div
      role="alert"
      className="space-y-2 rounded-md border border-amber-500/50 bg-amber-500/10 p-3 text-sm"
    >
      <p className="font-medium">
        This list changed while the dialog was open. Nothing was ticked for you:
        check the list before you continue.
      </p>
      <ul className="space-y-1">
        {rows.map(([what, r, note]) => (
          <li key={`${r.bucket}:${r.key}`} className="break-words">
            {what}: {DRIFT_BUCKET_LABEL[r.bucket]} {r.row.record_type}{" "}
            <span className="break-all font-mono">{driftRowText(r)}</span> in{" "}
            {r.row.zone_name}
            {note && <span className="text-muted-foreground"> ({note})</span>}
          </li>
        ))}
      </ul>
      <button
        type="button"
        className="rounded-md border bg-background px-3 py-1.5 text-sm hover:bg-muted"
        onClick={onChecked}
      >
        I have checked the changes
      </button>
    </div>
  );
}

function DriftSection({
  title,
  description,
  count,
  selected,
  onToggleAll,
  children,
}: {
  title: string;
  description: string;
  count: number;
  selected: number;
  onToggleAll: () => void;
  children: React.ReactNode;
}) {
  return (
    <div>
      <div className="flex items-center justify-between mb-1">
        <div>
          <h3 className="text-sm font-semibold">
            {title}{" "}
            <span className="text-muted-foreground font-normal">
              ({selected}/{count})
            </span>
          </h3>
          <p className="text-xs text-muted-foreground">{description}</p>
        </div>
        <button
          onClick={onToggleAll}
          className="text-xs text-primary hover:underline"
        >
          {selected === count ? "Deselect all" : "Select all"}
        </button>
      </div>
      <div className="rounded-md border divide-y">{children}</div>
    </div>
  );
}

function DriftRow({
  checked,
  onToggle,
  type,
  zone,
  primary,
  secondary,
  destructive,
}: {
  checked: boolean;
  onToggle: () => void;
  type: string;
  zone: string;
  primary: React.ReactNode;
  secondary: React.ReactNode;
  destructive?: boolean;
}) {
  return (
    <label className="flex items-center gap-3 px-3 py-2 cursor-pointer hover:bg-muted/30">
      <input
        type="checkbox"
        checked={checked}
        onChange={onToggle}
        className="h-3.5 w-3.5 flex-shrink-0"
      />
      <span
        className={cn(
          "inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium flex-shrink-0",
          type === "A" || type === "AAAA"
            ? "bg-blue-500/15 text-blue-600"
            : type === "PTR"
              ? "bg-cyan-500/15 text-cyan-600"
              : "bg-muted text-muted-foreground",
        )}
      >
        {type}
      </span>
      <div className="flex-1 min-w-0">
        <div
          className={cn(
            "font-mono text-xs truncate",
            destructive && "text-destructive",
          )}
        >
          {primary}
        </div>
        <div className="text-[11px] text-muted-foreground">
          {secondary}
          {zone ? ` · ${zone}` : ""}
        </div>
      </div>
    </label>
  );
}

type EditSubnetModalProps = {
  subnet: Subnet;
  onClose: (updated?: Subnet) => void;
  onDeleted?: () => void;
};

// Reads the subnet fresh on open (#3269): the row the page holds comes from a
// cached list that may predate a change made elsewhere, and the form is seeded
// once from it. Save then sends only what the operator changed.
export function EditSubnetModal(props: EditSubnetModalProps) {
  const fresh = useFreshRow(props.subnet, () =>
    ipamApi.getSubnet(props.subnet.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Subnet"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={() => props.onClose()}
      />
    );
  if (!fresh.ready || !fresh.row) return null;
  return <EditSubnetModalForm {...props} subnet={fresh.row} />;
}

function EditSubnetModalForm({
  subnet,
  onClose,
  onDeleted,
}: EditSubnetModalProps) {
  const own = useOwnershipModules();
  const qc = useQueryClient();
  // #2571 — DELETE /subnets/{id} asks delete on subnets at the type level.
  const canDeleteSubnet = usePermissions().can("delete", "subnet");
  const [name, setName] = useState(subnet.name ?? "");
  const [description, setDescription] = useState(subnet.description ?? "");
  const [gateway, setGateway] = useState(subnet.gateway ?? "");
  const [domainName, setDomainName] = useState(subnet.domain_name ?? "");
  const [dnsServers, setDnsServers] = useState(
    (subnet.dns_servers ?? []).join(", "),
  );
  const [vlanRefId, setVlanRefId] = useState<string | null>(
    subnet.vlan_ref_id ?? null,
  );
  const [vxlanId, setVxlanId] = useState<string>(
    subnet.vxlan_id != null ? String(subnet.vxlan_id) : "",
  );
  const [status, setStatus] = useState(subnet.status);
  const [customFields, setCustomFields] = useState<Record<string, unknown>>(
    (subnet.custom_fields as Record<string, unknown>) ?? {},
  );
  const [tagRows, setTagRows] = useState<TagRow[]>(() =>
    tagRowsFromRecord(subnet.tags),
  );
  const [error, setError] = useState<string | null>(null);
  const [deleteStep, setDeleteStep] = useState<0 | 1 | 2>(0);
  const [deleteChecked, setDeleteChecked] = useState(false);

  // DNS state — initialized from subnet
  const [dnsInherit, setDnsInherit] = useState(
    subnet.dns_inherit_settings ?? true,
  );
  const [dnsGroupIds, setDnsGroupIds] = useState<string[]>(
    subnet.dns_group_ids ?? [],
  );
  const [dnsZoneId, setDnsZoneId] = useState<string | null>(
    subnet.dns_zone_id ?? null,
  );
  const [dnsAdditionalZoneIds, setDnsAdditionalZoneIds] = useState<string[]>(
    subnet.dns_additional_zone_ids ?? [],
  );
  // Issue #25 — split-horizon publishing toggle.
  const [dnsSplitHorizon, setDnsSplitHorizon] = useState(
    subnet.dns_split_horizon ?? false,
  );
  // DHCP state — initialized from subnet
  const [dhcpInherit, setDhcpInherit] = useState(
    subnet.dhcp_inherit_settings ?? true,
  );
  const [dhcpServerGroupId, setDhcpServerGroupId] = useState<string | null>(
    subnet.dhcp_server_group_id ?? null,
  );
  // DDNS state — initialised from subnet (#2475: inheritance is shown and kept)
  const [ddnsInherit, setDdnsInherit] = useState(
    subnet.ddns_inherit_settings ?? true,
  );
  const tenantUser = useTenantUser();
  const { data: effectiveDdns, isError: effectiveDdnsError } = useQuery({
    queryKey: ["effective-ddns-subnet", subnet.id],
    queryFn: () => ipamApi.getEffectiveSubnetDdns(subnet.id),
    enabled: !tenantUser,
    staleTime: 30_000,
  });
  const [ddnsEnabled, setDdnsEnabled] = useState(subnet.ddns_enabled ?? false);
  const [ddnsPolicy, setDdnsPolicy] = useState<DdnsPolicy>(
    subnet.ddns_hostname_policy ?? "client_or_generated",
  );
  const [ddnsDomainOverride, setDdnsDomainOverride] = useState<string | null>(
    subnet.ddns_domain_override ?? null,
  );
  const [ddnsTtlText, setDdnsTtlText] = useState(
    subnet.ddns_ttl == null ? "" : String(subnet.ddns_ttl),
  );
  const ddnsTtl = parseTtlInput(ddnsTtlText);
  // Device profiling state — initialised from subnet (Phase 1).
  const [autoProfileEnabled, setAutoProfileEnabled] = useState(
    subnet.auto_profile_on_dhcp_lease ?? false,
  );
  const [autoProfilePreset, setAutoProfilePreset] = useState<AutoProfilePreset>(
    subnet.auto_profile_preset ?? "service_and_os",
  );
  const [autoProfileRefreshDays, setAutoProfileRefreshDays] = useState(
    subnet.auto_profile_refresh_days ?? 30,
  );
  // IP discovery (issue #23) — opt-in scheduled ping/ARP sweep.
  const [discoveryEnabled, setDiscoveryEnabled] = useState(
    subnet.discovery_enabled ?? false,
  );
  const [discoveryIntervalMinutes, setDiscoveryIntervalMinutes] = useState(
    subnet.discovery_interval_minutes ?? 360,
  );
  // Fragile-device probe suppression (issue #722). This is the subnet's
  // OWN flag; the effective verdict (which an ancestor may be supplying)
  // comes from the probe-policy query below.
  const [doNotProbe, setDoNotProbe] = useState(subnet.do_not_probe ?? false);
  const [doNotProbeReason, setDoNotProbeReason] = useState(
    subnet.do_not_probe_reason ?? "",
  );
  // Free-range rows (#2137): "" = default rule, otherwise explicit.
  const [showFreeRanges, setShowFreeRanges] = useState<"" | "show" | "hide">(
    subnet.show_free_ranges == null
      ? ""
      : subnet.show_free_ranges
        ? "show"
        : "hide",
  );
  const probePolicyQ = useQuery({
    queryKey: ["subnet-probe-policy", subnet.id],
    queryFn: () => ipamApi.getSubnetProbePolicy(subnet.id),
    staleTime: 30_000,
  });
  const probeInherited = probePolicyQ.data?.inherited ?? false;
  const probeInheritedFrom = probePolicyQ.data?.scope ?? null;
  // Compliance / classification flags (issue #75). First-class
  // booleans rather than freeform tags so the Compliance dashboard
  // queries hit indexed predicates.
  const [pciScope, setPciScope] = useState(subnet.pci_scope ?? false);
  const [hipaaScope, setHipaaScope] = useState(subnet.hipaa_scope ?? false);
  const [internetFacing, setInternetFacing] = useState(
    subnet.internet_facing ?? false,
  );
  // Planned decommission date (issue #46). Empty string = no scheduled
  // decom; submit sends null so an operator can clear it.
  const [decomDate, setDecomDate] = useState(subnet.decom_date ?? "");
  // Network-role (issue #112 phase 2).
  const [subnetRole, setSubnetRole] = useState<SubnetRole | null>(
    (subnet.subnet_role ?? null) as SubnetRole | null,
  );
  // Logical ownership (issue #91).
  const [customerId, setCustomerId] = useState<string | null>(
    subnet.customer_id ?? null,
  );
  const [siteId, setSiteId] = useState<string | null>(subnet.site_id ?? null);
  type SubnetEditTab =
    | "general"
    | "dns"
    | "dhcp"
    | "ddns"
    | "advanced"
    | "danger";
  const dhcpOn = useModuleOn("core.dhcp");
  // #2135 — the DNS tab is hidden while core.dns is off; a tab left
  // selected (the default, for a space) falls back to one that exists.
  const dnsOn = useModuleOn("core.dns");
  const [tabChoice, setTab] = useState<SubnetEditTab>("general");
  const tab: SubnetEditTab =
    tabChoice === "dns" && !dnsOn ? "general" : tabChoice;

  // Detect whether network/broadcast records currently exist
  // One row of each is enough to know (#1256).
  const { data: autoAddressProbe } = useQuery({
    queryKey: ["addresses", subnet.id, "auto-probe"],
    queryFn: async () => {
      const [net, bc] = await Promise.all(
        ["network", "broadcast"].map((status_filter) =>
          ipamApi.listAddresses(subnet.id, { status_filter, limit: 1 }),
        ),
      );
      return net.length + bc.length > 0;
    },
  });
  const hasAutoAddresses = autoAddressProbe ?? true;
  // A multicast subnet takes no network / broadcast rows (#5833); the box
  // stays usable only to remove stray ones.
  const noBoundaryRows = subnet.kind === "multicast" && !hasAutoAddresses;
  const [autoAddresses, setAutoAddresses] = useState<boolean | null>(null);
  // Use detected value as the default; allow override
  const effectiveAutoAddresses =
    autoAddresses !== null ? autoAddresses : hasAutoAddresses;

  const { data: cfDefs = [] } = useQuery({
    queryKey: ["custom-fields", "subnet"],
    queryFn: () => customFieldsApi.list("subnet"),
    enabled: !tenantUser,
  });

  // Effective (inherited) tags + custom_fields from the Block/Space ancestor
  // chain — used to render inherited values as placeholders on any local
  // fields the subnet hasn't overridden.
  const { data: effectiveFields } = useQuery({
    queryKey: ["effective-fields", subnet.id],
    queryFn: () => ipamApi.effectiveFields(subnet.id),
    // Re-read on open: a save elsewhere changes inherited values (#4581).
    staleTime: 0,
    refetchOnMount: "always",
  });
  const { data: allSpaces = [] } = useQuery({
    queryKey: ["spaces"],
    queryFn: ipamApi.listSpaces,
    staleTime: 60_000,
  });
  const { data: allBlocksForLabels = [] } = useQuery({
    queryKey: ["blocks"],
    queryFn: () => ipamApi.listBlocks(),
    staleTime: 60_000,
  });
  // Build human labels for each inherited custom-field key. Only include
  // keys whose source is NOT the subnet itself — those are the ones we want
  // to surface as inherited placeholders.
  const cfInheritedLabels: Record<string, string> = {};
  const cfInheritedValues: Record<string, unknown> = {};
  if (effectiveFields) {
    for (const [key, src] of Object.entries(
      effectiveFields.custom_field_sources,
    )) {
      if (src === "subnet") continue;
      cfInheritedValues[key] = effectiveFields.custom_fields[key];
      if (src.startsWith("block:")) {
        const bid = src.slice("block:".length);
        const b = allBlocksForLabels.find((x) => x.id === bid);
        cfInheritedLabels[key] = b?.name
          ? `block ${b.name}`
          : b?.network
            ? `block ${b.network}`
            : "parent block";
      } else if (src.startsWith("space:")) {
        const sid = src.slice("space:".length);
        const s = allSpaces.find((x) => x.id === sid);
        cfInheritedLabels[key] = s?.name ? `IP Space ${s.name}` : "IP Space";
      } else {
        cfInheritedLabels[key] = src;
      }
    }
  }

  const mutation = useMutation({
    mutationFn: async () => {
      assertBoxesComplete();
      const manageAuto =
        autoAddresses !== null && autoAddresses !== hasAutoAddresses
          ? !autoAddresses // True = remove, False = add
          : undefined;
      const body = {
        // ``""`` when cleared: ``|| undefined`` was dropped by JSON.stringify,
        // so the clear answered 200 and the old name stayed (#3370).
        name,
        description,
        // Explicit null so the operator can clear the gateway (nullable
        // column); ``|| undefined`` was silently dropped (#502).
        gateway: gateway || null,
        // "" and [] clear: a null is dropped by the API for both (#7218).
        domain_name: domainName.trim(),
        dns_servers: splitServers(dnsServers),
        vlan_ref_id: vlanRefId,
        vxlan_id: vxlanId.trim() ? Number(vxlanId.trim()) : null,
        status,
        custom_fields: withoutEmptyValues(customFields),
        tags: tagRowsToRecord(tagRows),
        dns_inherit_settings: dnsInherit,
        dns_group_ids: dnsInherit ? null : dnsGroupIds,
        dns_zone_id: dnsInherit ? null : dnsZoneId,
        dns_additional_zone_ids: dnsInherit ? null : dnsAdditionalZoneIds,
        dns_split_horizon: dnsSplitHorizon,
        dhcp_inherit_settings: dhcpInherit,
        dhcp_server_group_id: dhcpInherit ? null : dhcpServerGroupId,
        // While inheriting, only the flag is sent: the form's own DDNS
        // values are not in force, and sending ``ddns_enabled`` would read as
        // an opt-out (#2475).
        ddns_inherit_settings: ddnsInherit,
        ...(ddnsInherit
          ? {}
          : {
              ddns_enabled: ddnsEnabled,
              ddns_hostname_policy: ddnsPolicy,
              ddns_domain_override: ddnsDomainOverride,
              ddns_ttl: typeof ddnsTtl === "string" ? null : ddnsTtl,
            }),
        auto_profile_on_dhcp_lease: autoProfileEnabled,
        auto_profile_preset: autoProfilePreset,
        auto_profile_refresh_days: autoProfileRefreshDays,
        discovery_enabled: discoveryEnabled,
        discovery_interval_minutes: discoveryIntervalMinutes,
        do_not_probe: doNotProbe,
        do_not_probe_reason: doNotProbeReason,
        show_free_ranges:
          showFreeRanges === "" ? null : showFreeRanges === "show",
        pci_scope: pciScope,
        hipaa_scope: hipaaScope,
        internet_facing: internetFacing,
        decom_date: decomDate || null,
        subnet_role: subnetRole,
        customer_id: customerId,
        site_id: siteId,
      };
      // Send only what the operator changed (#3269), so a dialog opened on an
      // out-of-date subnet cannot write the old values back. Each inheriting
      // family's own values are compared against the STORED inherit flag, not
      // the form's: toggling inherit on then sends the explicit nulls that
      // clear the subnet's own pins (as a full save did), and toggling it off
      // sends the values shown, so the subnet's settings are stated, not
      // assumed.
      const storedDnsInherit = subnet.dns_inherit_settings ?? true;
      const storedDhcpInherit = subnet.dhcp_inherit_settings ?? true;
      const storedDdnsInherit = subnet.ddns_inherit_settings ?? true;
      const was: Record<string, unknown> = {
        name: subnet.name ?? "",
        description: subnet.description ?? "",
        gateway: subnet.gateway || null,
        domain_name: subnet.domain_name ?? "",
        dns_servers: subnet.dns_servers ?? [],
        vlan_ref_id: subnet.vlan_ref_id ?? null,
        vxlan_id: subnet.vxlan_id ?? null,
        status: subnet.status,
        custom_fields: subnet.custom_fields ?? {},
        tags: subnet.tags ?? {},
        dns_inherit_settings: subnet.dns_inherit_settings ?? true,
        dns_group_ids: storedDnsInherit ? null : (subnet.dns_group_ids ?? []),
        dns_zone_id: storedDnsInherit ? null : (subnet.dns_zone_id ?? null),
        dns_additional_zone_ids: storedDnsInherit
          ? null
          : (subnet.dns_additional_zone_ids ?? []),
        dns_split_horizon: subnet.dns_split_horizon ?? false,
        dhcp_inherit_settings: subnet.dhcp_inherit_settings ?? true,
        dhcp_server_group_id: storedDhcpInherit
          ? null
          : (subnet.dhcp_server_group_id ?? null),
        ddns_inherit_settings: subnet.ddns_inherit_settings ?? true,
        ...(storedDdnsInherit
          ? {}
          : {
              ddns_enabled: subnet.ddns_enabled ?? false,
              ddns_hostname_policy:
                subnet.ddns_hostname_policy ?? "client_or_generated",
              ddns_domain_override: subnet.ddns_domain_override ?? null,
              ddns_ttl: subnet.ddns_ttl ?? null,
            }),
        auto_profile_on_dhcp_lease: subnet.auto_profile_on_dhcp_lease ?? false,
        auto_profile_preset: subnet.auto_profile_preset ?? "service_and_os",
        auto_profile_refresh_days: subnet.auto_profile_refresh_days ?? 30,
        discovery_enabled: subnet.discovery_enabled ?? false,
        discovery_interval_minutes: subnet.discovery_interval_minutes ?? 360,
        do_not_probe: subnet.do_not_probe ?? false,
        do_not_probe_reason: subnet.do_not_probe_reason ?? "",
        show_free_ranges: subnet.show_free_ranges ?? null,
        pci_scope: subnet.pci_scope ?? false,
        hipaa_scope: subnet.hipaa_scope ?? false,
        internet_facing: subnet.internet_facing ?? false,
        decom_date: subnet.decom_date || null,
        subnet_role: subnet.subnet_role ?? null,
        customer_id: subnet.customer_id ?? null,
        site_id: subnet.site_id ?? null,
      };
      const diff = changedFields(was, body);
      // The API replaces the whole map it is sent: apply only the keys this
      // dialog changed onto what is stored now (#5084); the additional zone ids
      // are a set, so only the zones added or removed are applied (#5389).
      await mergeMapsIntoDiff(
        diff,
        was,
        body,
        () => ipamApi.getSubnet(subnet.id),
        ["dns_additional_zone_ids"],
      );
      if (manageAuto !== undefined)
        Object.assign(diff, { manage_auto_addresses: manageAuto });
      if (Object.keys(diff).length === 0) return subnet;
      return ipamApi.updateSubnet(subnet.id, diff);
    },
    onSuccess: (updated) => {
      qc.invalidateQueries({ queryKey: ["subnets", subnet.space_id] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      // Invalidate addresses so network/broadcast changes are reflected immediately
      qc.invalidateQueries({ queryKey: ["addresses", subnet.id] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
      qc.invalidateQueries({ queryKey: ["dns-group-records"] });
      qc.invalidateQueries({ queryKey: ["dns-zones"] });
      // The zones Allocate IP / Bulk allocate offer come from here (#3078).
      qc.invalidateQueries({ queryKey: ["effective-dns-subnet"] });
      qc.invalidateQueries({ queryKey: ["subnet", subnet.id] });
      // Refresh "Subnets using this VLAN" lists on the VLANs page
      qc.invalidateQueries({ queryKey: ["subnets-by-vlan"] });
      // #6157 — saved, with something the DNS server refused: say it first.
      if (updated.warnings?.length) {
        setSavedWithNotes(updated);
        return;
      }
      onClose(updated);
    },
    onError: (err: unknown) => {
      setError(formatApiError(err, "Failed to save"));
    },
  });

  const [savedWithNotes, setSavedWithNotes] = useState<Subnet | null>(null);

  const [deleteError, setDeleteError] = useState<string | null>(null);
  // A delete the approval queue took (#62) is not an error: it gets the
  // neutral box, and the dialog stops offering to send it again (#1915).
  const [deleteNotice, setDeleteNotice] = useState<string | null>(null);
  const deleteMutation = useMutation({
    // EditSubnetModal's two-step delete already requires the
    // operator to tick "…and all its contents will be permanently
    // deleted" — cascade is the right semantics. force=true.
    mutationFn: () => ipamApi.deleteSubnet(subnet.id, true),
    onSuccess: (resp) => {
      // Two-person approval (#62): a covered delete returns 202 with a
      // queued change-request instead of deleting. Surface the message,
      // refresh the approval queue, and leave the subnet in place.
      if (handleApprovalQueued(resp)) {
        setDeleteNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      qc.invalidateQueries({ queryKey: ["subnets", subnet.space_id] });
      qc.invalidateQueries({ queryKey: ["blocks", subnet.space_id] });
      onDeleted?.();
    },
    onError: (err: unknown) => {
      setDeleteError(formatApiError(err, "Failed to delete subnet."));
    },
  });

  function resetDelete() {
    setDeleteStep(0);
    setDeleteError(null);
    setDeleteNotice(null);
    setDeleteChecked(false);
  }

  // ── Delete step 1 ──
  if (deleteStep === 1) {
    return (
      <Modal title="Delete Subnet" onClose={resetDelete}>
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">
            Are you sure you want to delete subnet{" "}
            <strong className="font-mono text-foreground">
              {subnet.network}
            </strong>
            {subnet.name ? ` (${subnet.name})` : ""}?
          </p>
          {/* #428 — lease-mirrored rows + their DDNS records don't survive
              the delete, so warn before any orphaned DNS lingers. */}
          <div className="flex items-start gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>
              Any DHCP-leased addresses in this subnet and their auto-published
              DNS (DDNS) records will be revoked and removed. Manually-allocated
              addresses go to Trash with the subnet, and the DNS records
              published for them stop resolving until a superadmin restores it.
            </span>
          </div>
          {deleteError && (
            <FormError className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2">
              {deleteError}
            </FormError>
          )}
          <div className="flex justify-end gap-2">
            <button
              onClick={resetDelete}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              Cancel
            </button>
            <button
              onClick={() => setDeleteStep(2)}
              className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90"
            >
              Continue
            </button>
          </div>
        </div>
      </Modal>
    );
  }

  // ── Delete step 2 ──
  if (deleteStep === 2) {
    return (
      <Modal title="Delete subnet" onClose={resetDelete}>
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">
            <strong className="font-mono text-foreground">
              {subnet.network}
            </strong>{" "}
            and its DHCP scopes will be moved to Trash, with the reverse zones
            created for it unless another subnet still uses one. The addresses
            you allocated stay with it, and the DNS records published for them
            stop resolving while it is in Trash. A superadmin can restore them
            together within 30 days from Administration → Trash, which publishes
            those records again; after that the nightly purge deletes the
            subnet, its addresses and their records for good.
          </p>
          <label className="flex cursor-pointer items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={deleteChecked}
              onChange={(e) => setDeleteChecked(e.target.checked)}
            />
            I understand {subnet.network} and its contents will be moved to
            Trash.
          </label>
          {deleteError && (
            <FormError className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2">
              {deleteError}
            </FormError>
          )}
          {deleteNotice && (
            <div
              role="status"
              className="rounded-md border border-blue-500/40 bg-blue-500/5 px-3 py-2 text-xs text-blue-600 dark:text-blue-400"
            >
              {deleteNotice}
            </div>
          )}
          <div className="flex justify-end gap-2">
            <button
              onClick={resetDelete}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              {deleteNotice ? "Close" : "Cancel"}
            </button>
            <button
              onClick={() => {
                setDeleteError(null);
                deleteMutation.mutate();
              }}
              disabled={
                !deleteChecked || deleteMutation.isPending || !!deleteNotice
              }
              className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
            >
              {deleteMutation.isPending ? "Deleting…" : "Move to Trash"}
            </button>
          </div>
        </div>
      </Modal>
    );
  }

  const tabsList: { key: SubnetEditTab; label: string }[] = [
    { key: "general", label: "General" },
    ...(dnsOn ? [{ key: "dns" as const, label: "DNS" }] : []),
    ...(dhcpOn ? [{ key: "dhcp" as const, label: "DHCP" }] : []),
    ...(dhcpOn && dnsOn ? [{ key: "ddns" as const, label: "DDNS" }] : []),
    { key: "advanced", label: "Advanced" },
  ];
  if (onDeleted) {
    tabsList.push({ key: "danger", label: "Danger zone" });
  }

  if (savedWithNotes)
    return (
      <SavedNoticeModal
        title="Subnet saved"
        notes={savedWithNotes.warnings ?? []}
        onClose={() => onClose(savedWithNotes)}
      />
    );

  return (
    <Modal title={`Edit ${subnet.network}`} onClose={() => onClose()} wide>
      {/* Identity fields stay pinned above the tab strip — name +
          description + status are what the operator most often
          touches and they should be visible regardless of which
          configuration tab is active. */}
      <div className="space-y-3 pb-4">
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Optional"
            autoFocus
          />
        </Field>
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional"
          />
        </Field>
        <Field label="Status">
          <select
            className={inputCls}
            value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            {SUBNET_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </Field>
      </div>

      <ModalTabs tabs={tabsList} active={tab} onChange={setTab} />

      {tab === "general" && (
        <div className="space-y-3">
          <Field label="Gateway">
            <input
              className={inputCls}
              value={gateway}
              onChange={(e) => setGateway(e.target.value)}
              placeholder="e.g. 10.0.1.1"
            />
          </Field>
          <VlanPicker
            vlanRefId={vlanRefId}
            onChange={setVlanRefId}
            current={subnet.vlan}
          />
          {/* Only a tag that never came from a VLAN outlives the save:
              clearing a stored VLAN takes its tag along (#6763). */}
          {subnet.vlan_id != null && !subnet.vlan_ref_id && !vlanRefId && (
            <p className="text-[11px] text-muted-foreground italic">
              Current VLAN tag: {subnet.vlan_id} (unassigned — create a Router /
              VLAN to manage).
            </p>
          )}
          <NetworkRoleField value={subnetRole} onChange={setSubnetRole} />
          <Field label="VXLAN ID (optional)">
            <input
              type="number"
              min={1}
              max={16777214}
              placeholder="1 – 16777214"
              value={vxlanId}
              onChange={(e) => setVxlanId(e.target.value)}
              className={inputCls}
            />
          </Field>
          <label className="flex items-start gap-3">
            <input
              type="checkbox"
              className="mt-0.5 h-4 w-4 rounded"
              checked={effectiveAutoAddresses}
              disabled={noBoundaryRows}
              onChange={(e) => setAutoAddresses(e.target.checked)}
            />
            <div>
              <span className="text-sm font-medium">
                Network / Broadcast records
              </span>
              <p className="text-xs text-muted-foreground">
                {noBoundaryRows
                  ? "A multicast subnet holds group addresses, not endpoints, so it has no network or broadcast records."
                  : effectiveAutoAddresses
                    ? "Network and broadcast addresses are present. Uncheck to remove them (e.g. for loopbacks or P2P links)."
                    : "Network and broadcast addresses are not present. Check to add them."}
              </p>
            </div>
          </label>
          {own.customer && (
            <Field label="Customer" hint="Logical owner of this subnet.">
              <CustomerPicker
                className={inputCls}
                value={customerId}
                onChange={setCustomerId}
              />
            </Field>
          )}
          {own.site && (
            <Field label="Site" hint="Physical location of this subnet.">
              <SitePicker
                className={inputCls}
                value={siteId}
                onChange={setSiteId}
              />
            </Field>
          )}
          <CustomFieldsSection
            definitions={cfDefs}
            values={customFields}
            onChange={(k, v) =>
              setCustomFields((prev) => ({ ...prev, [k]: v }))
            }
            inherited={cfInheritedValues}
            inheritedLabels={cfInheritedLabels}
          />
          <TagsField
            rows={tagRows}
            onChange={setTagRows}
            inherited={inheritedTagsFrom(
              effectiveFields,
              "subnet",
              allBlocksForLabels,
              allSpaces,
            )}
          />
        </div>
      )}

      {tab === "dns" && (
        <div className="space-y-4">
          <DnsSettingsSection
            inherit={dnsInherit}
            groupIds={dnsGroupIds}
            zoneId={dnsZoneId}
            additionalZoneIds={dnsAdditionalZoneIds}
            onInheritChange={setDnsInherit}
            onGroupIdsChange={setDnsGroupIds}
            onZoneIdChange={setDnsZoneId}
            onAdditionalZoneIdsChange={setDnsAdditionalZoneIds}
            parentBlockId={subnet.block_id}
            subnetId={subnet.id}
          />
          <div className="border-t pt-4">
            <label className="flex items-start gap-2 text-xs cursor-pointer select-none">
              <input
                type="checkbox"
                className="mt-0.5 h-3.5 w-3.5"
                checked={dnsSplitHorizon}
                onChange={(e) => setDnsSplitHorizon(e.target.checked)}
              />
              <span>
                <span className="font-medium">
                  DNS split-horizon publishing
                </span>
                <span className="ml-1 text-muted-foreground">
                  — when on, the IP create / edit modal lets operators publish
                  the same name into additional zones (typically an internal +
                  external pair).
                </span>
              </span>
            </label>
          </div>
        </div>
      )}

      {tab === "dhcp" && (
        <div className="space-y-4">
          <DhcpSettingsSection
            inherit={dhcpInherit}
            serverGroupId={dhcpServerGroupId}
            onInheritChange={setDhcpInherit}
            onServerGroupIdChange={setDhcpServerGroupId}
            parentBlockId={subnet.block_id}
            fallbackSpaceId={subnet.space_id}
          />
          <SubnetClientFields
            domainName={domainName}
            dnsServers={dnsServers}
            onDomainNameChange={setDomainName}
            onDnsServersChange={setDnsServers}
          />
        </div>
      )}

      {tab === "ddns" && (
        <DdnsSettingsSection
          inherit={ddnsInherit}
          effective={effectiveDdns ?? null}
          effectiveUnreadable={effectiveDdnsError || tenantUser}
          onInheritChange={setDdnsInherit}
          enabled={ddnsEnabled}
          policy={ddnsPolicy}
          domainOverride={ddnsDomainOverride}
          ttlText={ddnsTtlText}
          subnetNetwork={subnet.network}
          onEnabledChange={setDdnsEnabled}
          onPolicyChange={setDdnsPolicy}
          onDomainOverrideChange={setDdnsDomainOverride}
          onTtlTextChange={setDdnsTtlText}
        />
      )}

      {tab === "advanced" && (
        <div className="space-y-4">
          {dhcpOn && (
            <ProfilingSettingsSection
              stored={{
                enabled: subnet.auto_profile_on_dhcp_lease ?? false,
                refreshDays: subnet.auto_profile_refresh_days ?? 30,
              }}
              enabled={autoProfileEnabled}
              preset={autoProfilePreset}
              refreshDays={autoProfileRefreshDays}
              onEnabledChange={setAutoProfileEnabled}
              onPresetChange={setAutoProfilePreset}
              onRefreshDaysChange={setAutoProfileRefreshDays}
            />
          )}
          <div className={dhcpOn ? "border-t pt-4" : ""}>
            <DiscoverySettingsSection
              enabled={discoveryEnabled}
              storedEnabled={subnet.discovery_enabled ?? false}
              storedIntervalMinutes={subnet.discovery_interval_minutes ?? 360}
              intervalMinutes={discoveryIntervalMinutes}
              onEnabledChange={setDiscoveryEnabled}
              onIntervalChange={setDiscoveryIntervalMinutes}
            />
          </div>
          <div className="border-t pt-4">
            <DoNotProbeSection
              enabled={doNotProbe}
              reason={doNotProbeReason}
              onEnabledChange={setDoNotProbe}
              onReasonChange={setDoNotProbeReason}
              inherited={probeInherited}
              inheritedFrom={probeInheritedFrom}
            />
          </div>
          <div className="border-t pt-4">
            <label className="block text-xs font-medium">
              Free-range rows in the address table
              <select
                aria-label="Free-range rows"
                className="mt-1 block w-full rounded-md border bg-background px-2 py-1 text-sm"
                value={showFreeRanges}
                onChange={(e) =>
                  setShowFreeRanges(e.target.value as "" | "show" | "hide")
                }
              >
                <option value="">
                  Default (hidden for integration-owned or larger than a /16)
                </option>
                <option value="show">Show</option>
                <option value="hide">Hide</option>
              </select>
            </label>
            <p className="mt-1 text-xs italic text-muted-foreground">
              Whether the green &quot;N free · click to allocate&quot; rows
              appear between allocated addresses. Display only — allocation and
              utilization are unaffected.
            </p>
          </div>
          <div className="border-t pt-4">
            <ClassificationSection
              pciScope={pciScope}
              hipaaScope={hipaaScope}
              internetFacing={internetFacing}
              decomDate={decomDate}
              onPciChange={setPciScope}
              onHipaaChange={setHipaaScope}
              onInternetFacingChange={setInternetFacing}
              onDecomDateChange={setDecomDate}
            />
          </div>
        </div>
      )}

      {tab === "danger" && onDeleted && (
        <div className="space-y-3">
          <p className="text-sm text-muted-foreground">
            Deleting a subnet moves it and its DHCP scopes to Trash. A
            superadmin can restore them together for 30 days, along with the
            reverse zones created for it (except one another subnet still uses).
            The addresses you allocated stay with it and come back on restore;
            the DNS records published for them stop resolving while it is in
            Trash and are published again on restore. Addresses from DHCP
            (leases and reservations) are removed straight away with their DNS
            records; reservations come back with their scope on restore. Purging
            the subnet from Trash deletes its addresses and their records for
            good. The deletion is gated by a confirm in the next step.
          </p>
          <button
            onClick={() => setDeleteStep(1)}
            {...permissionGate(canDeleteSubnet, NEEDS_SUBNET_DELETE)}
            className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-1.5 text-sm text-destructive hover:bg-destructive/10 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Delete this subnet…
          </button>
        </div>
      )}

      <FormError className="mt-3">{error}</FormError>
      <div className="mt-6 flex justify-end gap-2 border-t pt-3">
        <button
          onClick={() => onClose()}
          className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
        >
          Cancel
        </button>
        <button
          onClick={() => {
            setError(null);
            if (typeof ddnsTtl === "string") {
              setError(`DDNS TTL override ${ddnsTtl}. Leave blank to inherit.`);
              return;
            }
            const missing = missingRequiredCustomFields(
              cfDefs,
              customFields,
              cfInheritedValues,
              subnet.custom_fields,
            );
            if (missing.length > 0) {
              setError(requiredFieldsMessage(missing));
              return;
            }
            mutation.mutate();
          }}
          disabled={mutation.isPending}
          className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
        >
          {mutation.isPending ? "Saving…" : "Save"}
        </button>
      </div>
    </Modal>
  );
}

// ─── DHCP Sync Modal ─────────────────────────────────────────────────────────
//
// Fires ``POST /dhcp/servers/{id}/sync-leases`` against every unique DHCP
// server that backs a scope in this subnet. Shows per-server counters as
// each result lands. The backend now deletes leases that vanished from
// the wire (``removed`` / ``ipam_revoked``) so a prominent row surfaces
// how many stale rows the sync cleaned up — the common reason a user
// clicks the button manually.

type DhcpServerSyncState =
  | { status: "pending" }
  | { status: "done"; result: DHCPLeaseSyncResult }
  | { status: "error"; error: string };

/** What the reads behind the sync say about there being a server to ask. */
type DhcpSyncLookup =
  | { status: "loading" }
  | { status: "failed"; error: unknown; what: string }
  | { status: "ready"; emptyGroups: string[] };

function useDhcpSync(subnetId: string, enabled: boolean) {
  const qc = useQueryClient();
  // #1068 — DHCP can be switched off wholesale; these reads 404 then.
  // ``ready`` matters: ``enabled`` answers true while the module set is
  // still loading, so without it each of these fires once on a hard
  // reload before the real state is known.
  const { enabled: dhcpFeature, ready: dhcpFeatureReady } = useFeatureModules();
  const dhcpOn = dhcpFeatureReady && dhcpFeature("core.dhcp");
  const scopesQuery = useQuery({
    queryKey: ["dhcp-scopes-subnet", subnetId],
    queryFn: () => dhcpApi.listScopesBySubnet(subnetId),
    enabled: enabled && dhcpOn,
  });
  const serversQuery = useQuery({
    queryKey: ["dhcp-servers"],
    queryFn: () => dhcpApi.listServers(),
    // Shares the ["dhcp-servers"] key with the dashboard, so an ungated
    // 404 here would poison that cache entry for the whole app.
    enabled: enabled && dhcpOn,
  });
  const scopes = scopesQuery.data ?? [];
  const servers = serversQuery.data ?? [];
  // Under the group-centric model, a scope targets a group, and every
  // member of that group serves the subnet. Fan the sync out to every
  // DHCP server whose group is hosting any scope for this subnet.
  const scopeGroupIds = new Set(scopes.map((sc) => sc.group_id));
  const serverIds = Array.from(
    new Set(
      servers
        .filter(
          (s) =>
            s.server_group_id != null && scopeGroupIds.has(s.server_group_id),
        )
        .map((s) => s.id),
    ),
  );
  const serverNames = new Map(servers.map((s) => [s.id, s.name]));
  // Scope groups with nobody to sync from: named, since "no scope" is not it.
  const emptyGroupIds = serversQuery.data
    ? Array.from(scopeGroupIds).filter(
        (id) => !servers.some((s) => s.server_group_id === id),
      )
    : [];
  const groupsQuery = useQuery({
    queryKey: ["dhcp-groups"],
    queryFn: () => dhcpApi.listGroups(),
    enabled: enabled && dhcpOn && emptyGroupIds.length > 0,
  });
  const emptyGroups = emptyGroupIds.map(
    (id) => groupsQuery.data?.find((g) => g.id === id)?.name ?? id.slice(0, 8),
  );
  // An empty list means nothing until both reads have answered (#6084).
  let lookup: DhcpSyncLookup = { status: "ready", emptyGroups };
  if (!dhcpFeatureReady || (dhcpOn && scopesQuery.isPending)) {
    lookup = { status: "loading" };
  } else if (scopesQuery.isError && !scopesQuery.data) {
    lookup = {
      status: "failed",
      error: scopesQuery.error,
      what: "this subnet's DHCP scopes",
    };
  } else if (scopes.length > 0 && serversQuery.isPending) {
    lookup = { status: "loading" };
  } else if (scopes.length > 0 && !serversQuery.data) {
    lookup = {
      status: "failed",
      error: serversQuery.error,
      what: "the DHCP servers",
    };
  }
  const [state, setState] = useState<Map<string, DhcpServerSyncState>>(
    new Map(),
  );
  const kickedOff = useRef(false);

  useEffect(() => {
    if (!enabled || kickedOff.current || serverIds.length === 0) return;
    kickedOff.current = true;
    setState(
      new Map(serverIds.map((id) => [id, { status: "pending" as const }])),
    );
    serverIds.forEach((serverId) => {
      dhcpApi
        .syncLeasesNow(serverId)
        .then((result) => {
          setState((prev) => {
            const next = new Map(prev);
            next.set(serverId, { status: "done", result });
            return next;
          });
        })
        .catch((err: Error) => {
          setState((prev) => {
            const next = new Map(prev);
            next.set(serverId, {
              status: "error",
              // The server's reason ("Superadmin required"), never the
              // transport's "Request failed with status code 403" (#2699).
              error: formatApiError(err, err?.message ?? String(err)),
            });
            return next;
          });
        });
    });
  }, [enabled, serverIds.length]); // eslint-disable-line react-hooks/exhaustive-deps

  const allDone =
    state.size > 0 &&
    Array.from(state.values()).every((s) => s.status !== "pending");

  // When every server has reported, bust the caches that depend on
  // lease state so stale rows drop out of the address + lease views.
  useEffect(() => {
    if (!allDone) return;
    qc.invalidateQueries({ queryKey: ["addresses", subnetId] });
    qc.invalidateQueries({ queryKey: ["dhcp-leases"] });
    qc.invalidateQueries({ queryKey: ["dhcp-scopes-subnet", subnetId] });
    qc.invalidateQueries({ queryKey: ["dns-sync-summary", subnetId] });
  }, [allDone, qc, subnetId]);

  return { serverIds, serverNames, state, allDone, lookup };
}

function DhcpSyncSummaryBody({
  serverIds,
  serverNames,
  state,
  lookup,
}: {
  serverIds: string[];
  serverNames: Map<string, string>;
  state: Map<string, DhcpServerSyncState>;
  lookup: DhcpSyncLookup;
}) {
  if (lookup.status === "loading") {
    return (
      <p className="text-sm text-muted-foreground">Checking DHCP scopes…</p>
    );
  }
  if (lookup.status === "failed") {
    return (
      <p role="alert" className="text-sm">
        <ListReadError error={lookup.error} what={lookup.what} />
      </p>
    );
  }
  const { emptyGroups } = lookup;
  const emptyNote =
    emptyGroups.length === 1
      ? `server group “${emptyGroups[0]}” has no server`
      : `server groups ${emptyGroups.map((n) => `“${n}”`).join(", ")} have no server`;
  if (serverIds.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        {emptyGroups.length > 0
          ? `This subnet has a DHCP scope, but ${emptyNote} — nothing to sync. Add a DHCP server to the group first.`
          : "No DHCP scopes are attached to this subnet — nothing to sync."}
      </p>
    );
  }
  return (
    <div className="space-y-2">
      {emptyGroups.length > 0 && (
        <p className="text-xs text-muted-foreground">
          Not synced: {emptyNote}.
        </p>
      )}
      {serverIds.map((serverId) => {
        const s = state.get(serverId) ?? { status: "pending" as const };
        const name = serverNames.get(serverId) ?? serverId.slice(0, 8);
        return (
          <div key={serverId} className="rounded-md border p-3">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium">{name}</span>
              {s.status === "pending" && (
                <span className="flex items-center gap-1 text-xs text-muted-foreground">
                  <RefreshCw className="h-3 w-3 animate-spin" /> Syncing…
                </span>
              )}
              {s.status === "done" && (
                <span className="text-xs text-emerald-600 dark:text-emerald-400">
                  Done
                </span>
              )}
              {s.status === "error" && (
                <span className="text-xs text-destructive">Failed</span>
              )}
            </div>
            {s.status === "done" && s.result.note && (
              <p className="mt-2 rounded border border-sky-500/40 bg-sky-500/10 p-2 text-[11px] text-sky-700 dark:text-sky-300">
                {s.result.note}
              </p>
            )}
            {s.status === "done" && !s.result.note && (
              <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
                <CounterRow
                  label="Active leases"
                  value={s.result.server_leases}
                />
                <CounterRow label="Refreshed" value={s.result.refreshed} />
                <CounterRow label="New" value={s.result.imported} />
                <CounterRow
                  label="Removed (deleted on server)"
                  value={s.result.removed}
                  emphasis={s.result.removed > 0}
                />
                <CounterRow
                  label="IPAM created"
                  value={s.result.ipam_created}
                />
                <CounterRow
                  label="IPAM revoked"
                  value={s.result.ipam_revoked}
                  emphasis={s.result.ipam_revoked > 0}
                />
                {s.result.errors.length > 0 && (
                  <div
                    role="alert"
                    className="col-span-2 mt-1 rounded border border-destructive/40 bg-destructive/10 p-2 text-[11px] text-destructive"
                  >
                    {s.result.errors.length} error(s):
                    <ul className="ml-3 list-disc">
                      {s.result.errors.slice(0, 3).map((e, i) => (
                        <li key={i} className="truncate">
                          {e}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </dl>
            )}
            {s.status === "done" && (
              <WarningNotes notes={s.result.warnings} className="mt-2" />
            )}
            {s.status === "error" && (
              <p
                role="alert"
                className="mt-2 rounded border border-destructive/40 bg-destructive/10 p-2 text-[11px] text-destructive"
              >
                {s.error}
              </p>
            )}
          </div>
        );
      })}
    </div>
  );
}

function CounterRow({
  label,
  value,
  emphasis,
}: {
  label: string;
  value: number;
  emphasis?: boolean;
}) {
  return (
    <div className="flex items-baseline justify-between">
      <dt className="text-muted-foreground">{label}</dt>
      <dd
        className={cn(
          "font-mono tabular-nums",
          emphasis &&
            value > 0 &&
            "font-semibold text-amber-600 dark:text-amber-400",
        )}
      >
        {value}
      </dd>
    </div>
  );
}

export function DhcpSyncModal({
  subnetId,
  onClose,
}: {
  subnetId: string;
  onClose: () => void;
}) {
  const { serverIds, serverNames, state, allDone, lookup } = useDhcpSync(
    subnetId,
    true,
  );
  return (
    <Modal title="DHCP Sync" onClose={onClose}>
      <DhcpSyncSummaryBody
        serverIds={serverIds}
        serverNames={serverNames}
        state={state}
        lookup={lookup}
      />
      <div className="mt-4 flex justify-end">
        <button
          onClick={onClose}
          disabled={!allDone && serverIds.length > 0}
          className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
        >
          {allDone || serverIds.length === 0 ? "Close" : "Syncing…"}
        </button>
      </div>
    </Modal>
  );
}

// ─── Sync All Modal ──────────────────────────────────────────────────────────
//
// One modal that covers both surfaces. DHCP sync runs inline (it's a pure
// pull — no user decisions to make). DNS sync is preview-and-apply with
// per-row selection, so the modal just shows a drift summary and chains
// into the full ``DnsSyncModal`` when the user clicks "Review DNS
// changes…".
export function SyncAllModal({
  subnet,
  onOpenDnsDetails,
  onClose,
}: {
  subnet: Subnet;
  onOpenDnsDetails: () => void;
  onClose: () => void;
}) {
  const { serverIds, serverNames, state, allDone, lookup } = useDhcpSync(
    subnet.id,
    true,
  );
  const { data: dnsSummary, isLoading: dnsLoading } = useQuery({
    queryKey: ["dns-sync-summary", subnet.id],
    queryFn: () => ipamApi.dnsSyncSummary(subnet.id),
    refetchOnMount: "always",
  });

  const dhcpBusy = !allDone && serverIds.length > 0;

  return (
    <Modal title={`Sync All — ${subnet.network}`} onClose={onClose} wide>
      <div className="space-y-4">
        <section>
          <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold">
            <Server className="h-4 w-4" /> DHCP
          </h3>
          <DhcpSyncSummaryBody
            serverIds={serverIds}
            serverNames={serverNames}
            state={state}
            lookup={lookup}
          />
        </section>

        <section className="border-t pt-4">
          <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold">
            <Globe2 className="h-4 w-4" /> DNS
          </h3>
          {dnsLoading && (
            <p className="text-xs text-muted-foreground">Checking drift…</p>
          )}
          <WarningNotes notes={dnsSummary?.zone_warnings} className="mb-2" />
          {dnsSummary &&
            !dnsSummary.has_drift &&
            (dnsSummary.reverse_zone_skipped_reason ||
            dnsSummary.reverse_view_gap ? (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-400">
                <p className="font-medium">
                  No drift in the records checked, but:
                </p>
                <p className="mt-1">
                  {dnsSummary.reverse_zone_skipped_reason}{" "}
                  {dnsSummary.reverse_view_gap}
                </p>
              </div>
            ) : dnsSummary.held_back ||
              dnsSummary.zone_warnings?.length ? null : (
              // Nor while addresses are held back: the note below (#6134).
              <p className="text-sm text-emerald-600 dark:text-emerald-400">
                In sync — no DNS drift detected.
              </p>
            ))}
          {!!dnsSummary?.held_back && (
            <p className="mb-2 text-xs text-muted-foreground">
              {dnsSummary.held_back === 1
                ? "1 free address still carries a client's MAC or DUID and is"
                : `${dnsSummary.held_back} free addresses still carry a client's MAC or DUID and are`}{" "}
              not published automatically. Review DNS changes lists{" "}
              {dnsSummary.held_back === 1 ? "it" : "them"}.
            </p>
          )}
          {dnsSummary && dnsSummary.has_drift && (
            <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
              <p className="font-medium text-amber-700 dark:text-amber-400">
                {dnsSummary.total} record
                {dnsSummary.total === 1 ? "" : "s"} out of sync
              </p>
              <p className="mt-1 text-muted-foreground">
                {dnsSummary.missing} missing · {dnsSummary.mismatched}{" "}
                mismatched · {dnsSummary.stale} stale
                {!!dnsSummary.blocked &&
                  ` · ${dnsSummary.blocked} held by a CNAME`}
              </p>
              <p className="mt-2 text-muted-foreground">
                DNS sync needs per-record confirmation — open the detail view to
                review and apply.
              </p>
            </div>
          )}
        </section>

        <div className="flex items-center justify-between gap-2 border-t pt-3">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Close
          </button>
          <button
            onClick={onOpenDnsDetails}
            disabled={
              dhcpBusy || !(dnsSummary?.has_drift || dnsSummary?.held_back)
            }
            title={
              dhcpBusy
                ? "Wait for DHCP sync to finish"
                : !(dnsSummary?.has_drift || dnsSummary?.held_back)
                  ? "No DNS drift to apply"
                  : "Review and apply DNS changes"
            }
            className="flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            <Globe2 className="h-3.5 w-3.5" /> Review DNS changes…
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ─── Edit Address Modal ───────────────────────────────────────────────────────

const ADDRESS_STATUSES = [
  "available",
  "allocated",
  "reserved",
  "deprecated",
  "static_dhcp",
  "dhcp",
  "discovered",
] as const;

/**
 * ``options`` with the row's stored ``value`` first when they lack it
 * (#1305). A controlled ``<select>`` whose value is none of its options
 * shows its first one, so an address an integration marked
 * ``docker-container`` read as "available". Kept as an option, the stored
 * value is what the dialog shows and what an untouched Save sends.
 * InlineStatusSelect guards its status the same way.
 */
function withStoredValue(
  options: readonly string[],
  value: string | null | undefined,
): readonly string[] {
  return value && !options.includes(value) ? [value, ...options] : options;
}

type EditAddressModalProps = {
  address: IPAddress;
  onClose: () => void;
};

// Reads the address fresh on open (#3077): the row comes from the cached
// addresses list, which an inline edit, a static assignment's Save or this
// dialog's own last Save may have outdated, and the form is seeded once.
export function EditAddressModal(props: EditAddressModalProps) {
  const fresh = useFreshRow<IPAddress>(props.address, () =>
    ipamApi.getAddress(props.address.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title={`Edit ${props.address.address}`}
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready || !fresh.row) return null;
  return <EditAddressModalForm {...props} address={fresh.row} />;
}

function EditAddressModalForm({ address, onClose }: EditAddressModalProps) {
  const singlePress = useSinglePress();
  const qc = useQueryClient();
  const [hostname, setHostname] = useState(address.hostname ?? "");
  const [description, setDescription] = useState(address.description ?? "");
  const [macAddress, setMacAddress] = useState(address.mac_address ?? "");
  // DHCPv6 DUID (#3900): an IPv6 static_dhcp row may be keyed on it alone.
  const [duid, setDuid] = useState(address.duid ?? "");
  const isV6Address = address.address.includes(":");
  const [status, setStatus] = useState(address.status);
  const [role, setRole] = useState<string>(address.role ?? "");
  // #5022 - the explicit icon; null = automatic (the row's effective icon is
  // shown as the picker's first choice).
  const [icon, setIcon] = useState<string | null>(address.icon ?? null);
  // datetime-local needs ``YYYY-MM-DDTHH:MM`` in *local* wall-clock (#500).
  const [reservedUntil, setReservedUntil] = useState<string>(
    address.reserved_until ? toLocalInputValue(address.reserved_until) : "",
  );
  const [customFields, setCustomFields] = useState<Record<string, unknown>>(
    (address.custom_fields as Record<string, unknown>) ?? {},
  );
  const [tagRows, setTagRows] = useState<TagRow[]>(() =>
    tagRowsFromRecord(address.tags),
  );
  const [dnsZoneId, setDnsZoneId] = useState<string>("");
  // Whether the operator actually interacted with the zone picker. The
  // pre-select effect sets dnsZoneId programmatically (not via onChange), so
  // this stays false until a real selection. It lets the mutation send an
  // explicit zone (incl. null for "None") only on a deliberate change, while
  // an untouched save omits dns_zone_id so the backend preserves the IP's
  // current zone (#493 / bot review of #502).
  const [dnsZoneTouched, setDnsZoneTouched] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showMacHistory, setShowMacHistory] = useState(false);
  const [showTimeline, setShowTimeline] = useState(false);
  // #6120 — what the save also changed on a DHCP reservation.
  const [savedNote, setSavedNote] = useState<string | null>(null);
  const [pendingWarnings, setPendingWarnings] = useState<
    CollisionWarning[] | null
  >(null);
  // #867 — parity with AddAddressModal: flipping an existing row to
  // ``static_dhcp`` pins a reservation server-side (#1628) instead of
  // silently saving a row the DHCP server keeps leasing. The no-scope
  // notice is only surfaced when no reservation is linked yet.
  // #1629 — there is no scope *picker* any more: the server syncs the
  // reservation onto the subnet's sole matching scope and warns instead
  // of guessing when there are several, so the dialog sends no scope
  // and the old picker (which no request carried) is gone.
  const [showCreateScope, setShowCreateScope] = useState(false);
  const needsDhcpScope =
    status === "static_dhcp" && !address.static_assignment_id;

  // #1068 — DHCP can be switched off wholesale; these reads 404 then.
  // ``ready`` matters: ``enabled`` answers true while the module set is
  // still loading, so without it each of these fires once on a hard
  // reload before the real state is known.
  const { enabled: dhcpFeature, ready: dhcpFeatureReady } = useFeatureModules();
  const dhcpOn = dhcpFeatureReady && dhcpFeature("core.dhcp");
  const tenantUser = useTenantUser();
  const perms = usePermissions();
  const { data: dhcpScopes = [], error: dhcpScopesError } = useQuery({
    queryKey: ["dhcp-scopes-subnet", address.subnet_id],
    queryFn: () => dhcpApi.listScopesBySubnet(address.subnet_id),
    enabled: needsDhcpScope && dhcpOn && !tenantUser,
  });

  const { data: cfDefs = [] } = useQuery({
    queryKey: ["custom-fields", "ip_address"],
    queryFn: () => customFieldsApi.list("ip_address"),
    enabled: !tenantUser,
  });

  // Fetch effective DNS for the subnet this IP belongs to
  // Re-read on open: an Edit Block / Edit Subnet may have moved the zones
  // since the last read (#3368, as #3078).
  // The DNS reads refuse every tenant user (#6027), as the alias routes do
  // (#5977).
  const tenantRefusal = useTenantRefusal();
  const { data: effectiveDns } = useQuery({
    queryKey: ["effective-dns-subnet", address.subnet_id],
    queryFn: () => ipamApi.getEffectiveSubnetDns(address.subnet_id),
    enabled: !tenantRefusal,
    staleTime: 0,
    refetchOnMount: "always",
  });

  // Aliases live in the DNS zone but are owned by this IP (auto-deleted on purge).
  const { data: existingAliases = [], error: existingAliasesError } = useQuery({
    queryKey: ["ip-aliases", address.id],
    queryFn: () => ipamApi.listAliases(address.id, true),
    enabled: !tenantRefusal,
  });
  const [newAliasName, setNewAliasName] = useState("");
  const [newAliasType, setNewAliasType] = useState<"CNAME" | "A">("CNAME");
  // #6880 — an alias added while the address is out of DNS waits for a zone.
  const [waitingAlias, setWaitingAlias] = useState<string | null>(null);
  const addAliasMut = useMutation({
    mutationFn: (name: string) =>
      ipamApi.addAlias(address.id, {
        name: name.trim(),
        record_type: newAliasType,
      }),
    // #6914: emptied at the press, so a name typed meanwhile stays whole.
    onMutate: () => {
      setError(null);
      setNewAliasName("");
    },
    onSuccess: (alias) => {
      setWaitingAlias(alias?.waiting ? alias.fqdn : null);
      qc.invalidateQueries({ queryKey: ["ip-aliases", address.id] });
      qc.invalidateQueries({ queryKey: ["addresses", address.subnet_id] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
      qc.invalidateQueries({ queryKey: ["dns-group-records"] });
      qc.invalidateQueries({ queryKey: ["dns-zones"] });
      qc.invalidateQueries({ queryKey: ["subnet-aliases", address.subnet_id] });
    },
    onError: (e: unknown, name) => {
      setError(formatApiError(e, "Failed to add alias"));
      setNewAliasName(putBack(name));
    },
  });
  const delAliasMut = useMutation({
    mutationFn: (rid: string) => ipamApi.deleteAlias(address.id, rid),
    // A new attempt clears the previous refusal; a success leaves none.
    onMutate: () => setError(null),
    onSuccess: () => {
      // It may have been the one just added.
      setWaitingAlias(null);
      qc.invalidateQueries({ queryKey: ["ip-aliases", address.id] });
      qc.invalidateQueries({ queryKey: ["subnet-aliases", address.subnet_id] });
    },
    onError: (e: unknown) => {
      setError(formatDialogError(e, "Failed to delete alias"));
    },
  });

  // #2135 — no zone reads while core.dns is off, so no zone picker either.
  const dnsOn = useModuleOn("core.dns");
  const zoneGroupIds: string[] = effectiveDns?.dns_group_ids ?? [];
  const zoneQueries = useQueries({
    queries: (zoneGroupIds as string[]).map((gId: string) => ({
      queryKey: ["dns-zones", gId],
      queryFn: () => dnsApi.listZones(gId, undefined, address.subnet_id),
      staleTime: 60_000,
      enabled: dnsOn,
    })),
  });
  const allGroupZones: DNSZone[] = zoneQueries
    .flatMap((q: { data?: DNSZone[] }) => q.data ?? [])
    .filter((z: DNSZone) => zoneKindForName(z.name) !== "reverse");

  // When the block/subnet has an explicit primary zone and/or additional
  // zones, restrict the picker to just those. Falling back to every zone in
  // the group only happens when the admin picked a group without pinning
  // specific zones.
  const explicitZoneIds = [
    ...(effectiveDns?.dns_zone_id ? [effectiveDns.dns_zone_id] : []),
    ...(effectiveDns?.dns_additional_zone_ids ?? []),
  ];
  const availableZones: DNSZone[] =
    explicitZoneIds.length > 0
      ? allGroupZones.filter((z: DNSZone) => explicitZoneIds.includes(z.id))
      : allGroupZones;

  // #2468 — the zone the record is in need not be one the subnet lists any
  // more (update_subnet re-syncs no address). Look it up among every group's
  // zones, so the dialog names where the record really is instead of "None"
  // or another zone. Only fetched when the stored zone is missing from the
  // picker, and only once the subnet's own zones have answered.
  const storedZoneId = address.forward_zone_id;
  const subnetZonesSettled = zoneQueries.every(
    (q: { isLoading: boolean }) => !q.isLoading,
  );
  const storedZoneMissing =
    !!storedZoneId &&
    dnsOn &&
    !tenantRefusal &&
    subnetZonesSettled &&
    !availableZones.some((z: DNSZone) => z.id === storedZoneId);
  const { data: lookupGroups = [], isLoading: lookupGroupsLoading } = useQuery({
    queryKey: ["dns-groups"],
    queryFn: dnsApi.listGroups,
    enabled: storedZoneMissing,
    staleTime: 60_000,
  });
  const lookupQueries = useQueries({
    queries: lookupGroups.map((g: { id: string }) => ({
      queryKey: ["dns-zones", g.id],
      queryFn: () => dnsApi.listZones(g.id),
      staleTime: 60_000,
      enabled: storedZoneMissing,
    })),
  });
  const lookedUpZone: DNSZone | undefined = storedZoneMissing
    ? lookupQueries
        .flatMap((q: { data?: DNSZone[] }) => q.data ?? [])
        .find((z: DNSZone) => z.id === storedZoneId)
    : undefined;
  // #4893 — a role that may write one zone but not read the group's zones
  // cannot find the stored zone in those lists, and the picker used to fall
  // back to the writable zone, naming a zone the record is not in. The
  // row carries only the zone id, so keep the record's own zone as the
  // current value and call it "not visible to your role" instead of guessing.
  const lookupSettled =
    !lookupGroupsLoading &&
    lookupQueries.every((q: { isLoading: boolean }) => !q.isLoading);
  const storedZoneHidden = storedZoneMissing && !lookedUpZone;
  const storedExtraZone: DNSZone | undefined =
    lookedUpZone ??
    (storedZoneMissing && lookupSettled
      ? ({ id: storedZoneId, name: "" } as DNSZone)
      : undefined);
  const pickerZones: DNSZone[] = storedExtraZone
    ? [...availableZones, storedExtraZone]
    : availableZones;

  // Pre-select the IP's *current* forward zone — NOT the subnet's primary.
  // Defaulting to the primary meant a no-op (or hostname-only) Save re-homed
  // the A/AAAA record into the primary zone, silently moving it off an
  // explicitly-chosen additional zone (#493). An IP with no forward zone
  // stays on the "None" option so an unrelated edit doesn't fabricate a
  // record; the operator can still pick a zone explicitly to add one.
  useEffect(() => {
    if (!dnsZoneId && pickerZones.length > 0) {
      const current = address.forward_zone_id;
      if (current && pickerZones.some((z: DNSZone) => z.id === current)) {
        setDnsZoneId(current);
      }
    }
  }, [pickerZones.length, address.forward_zone_id]); // eslint-disable-line react-hooks/exhaustive-deps

  const selectedZone = pickerZones.find((z: DNSZone) => z.id === dnsZoneId);
  const fqdnPreview =
    hostname && selectedZone && selectedZone.name
      ? `${hostname}.${selectedZone.name.replace(/\.$/, "")}`
      : null;

  const mutation = useMutation({
    mutationFn: async (force: boolean) => {
      assertBoxesComplete();
      // Empty string on role → null (clears the field).
      // Empty string on reservedUntil → null when status=reserved
      // (= no TTL); when status moved off reserved we still send
      // null so the backend's safety guard can clear it explicitly.
      const reservedIso =
        status === "reserved" && reservedUntil
          ? new Date(reservedUntil).toISOString()
          : null;
      const now = {
        // Send explicit null/"" so an operator can *clear* a field — the old
        // ``value || undefined`` was dropped by axios and ignored by the
        // backend's exclude_unset, making a clear a silent no-op (#502).
        // hostname + mac are nullable columns → null; description is NOT NULL
        // → "" clears it.
        hostname: hostname || null,
        description,
        mac_address: macAddress || null,
        // Only an IPv6 row has a DUID; the field is not even shown on IPv4.
        ...(isV6Address ? { duid: duid.trim() || null } : {}),
        status,
        custom_fields: customFields,
        tags: tagRowsToRecord(tagRows),
        role: (role || null) as IPRole | null,
        reserved_until: reservedIso,
        icon,
      };
      // Send only what changed (#3091): the row was read fresh on open, but
      // another surface can still change it while the dialog is open, and a
      // full body would write the stale values back. Custom fields go as a
      // whole map (the server replaces it), so they are sent only when this
      // dialog changed one.
      const diff: Record<string, unknown> = changedFields(
        {
          hostname: address.hostname ?? null,
          description: address.description ?? "",
          mac_address: address.mac_address ?? null,
          ...(isV6Address ? { duid: address.duid ?? null } : {}),
          status: address.status,
          custom_fields: address.custom_fields ?? {},
          tags: address.tags ?? {},
          role: address.role ?? null,
          icon: address.icon ?? null,
          // Through the form's own round trip: the picker holds minutes, so a
          // stored instant with seconds would otherwise read as a change on
          // every Save, and a stray TTL on a row that is not reserved is what
          // the form would send for it anyway.
          reserved_until:
            address.status === "reserved" && address.reserved_until
              ? new Date(
                  toLocalInputValue(address.reserved_until),
                ).toISOString()
              : null,
        },
        now,
      );
      // The API replaces the whole map it is sent: apply only the keys this
      // dialog changed onto what is stored now (#5084).
      await mergeMapsIntoDiff(
        diff,
        {
          custom_fields: address.custom_fields ?? {},
          tags: address.tags ?? {},
        },
        now,
        () => ipamApi.getAddress(address.id),
      );
      // Send the zone only on a deliberate pick that moves it: a real zone
      // moves the record, "" (the None option) sends null to remove it, and
      // an untouched picker omits the field so the backend keeps the current
      // zone (#493 / bot review of #502).
      if (
        dnsZoneTouched &&
        (dnsZoneId || null) !== (address.forward_zone_id ?? null)
      )
        diff.dns_zone_id = dnsZoneId || null;
      // A static_dhcp row with no linked reservation is the one untouched
      // Save that is not a no-op: the update is what retries the reservation
      // (#867 — fix the cause, e.g. create the scope offered above, and press
      // Save again), so send the status to make that call.
      if (
        Object.keys(diff).length === 0 &&
        status === "static_dhcp" &&
        !address.static_assignment_id
      )
        diff.status = status;
      if (Object.keys(diff).length === 0) {
        return {
          updated: address,
          staticError: null as string | null,
          changed: null as string | null,
        };
      }
      const updated = await ipamApi.updateAddress(address.id, {
        ...(diff as Partial<IPAddress>),
        force,
      });
      // #1628 — the backend syncs the DHCP reservation server-side on
      // update (``sync_static_for_ipam_row``), so there is no chained
      // ``createStatic`` call anymore. When the server could not mirror
      // the row, the response carries ``dhcp_static_warning`` instead.
      // #867 — same partial-failure contract as AddAddressModal (#516):
      // the row update is idempotent, so an unmirrored reservation is
      // retried by simply saving again once the cause is fixed.
      // #6120 — or what the save changed on the reservation unasked.
      const changed = updated.dhcp_static_changed
        ? (updated.dhcp_static_warning ?? null)
        : null;
      const staticError = changed
        ? null
        : (updated.dhcp_static_warning ?? null);
      return { updated, staticError, changed };
    },
    onSuccess: ({ staticError, changed }) => {
      // The row is saved: "click again to save anyway" is over (#6945).
      setPendingWarnings(null);
      qc.invalidateQueries({ queryKey: ["addresses", address.subnet_id] });
      // A status edit moves the subnet's and its blocks' counts (#3325).
      qc.invalidateQueries({ queryKey: ["subnets"] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
      qc.invalidateQueries({ queryKey: ["dns-group-records"] });
      qc.invalidateQueries({ queryKey: ["dns-zones"] });
      // #6880 — a zone change withdraws or publishes the aliases.
      qc.invalidateQueries({ queryKey: ["ip-aliases", address.id] });
      qc.invalidateQueries({ queryKey: ["subnet-aliases", address.subnet_id] });
      // The server may have created / updated / removed the linked
      // reservation on any scope — invalidate every statics list.
      qc.invalidateQueries({ queryKey: ["dhcp-statics"] });
      if (staticError) {
        // Row saved, reservation not mirrored — keep the modal open so
        // the operator sees it; saving again retries once the cause is
        // fixed.
        setError(
          // The warning already ends in a full stop — don't add a
          // second one (#1629 walk).
          `Address saved, but the DHCP reservation was not created: ${staticError.replace(/\.\s*$/, "")}. ` +
            "Fix the cause and press Save again to retry the reservation.",
        );
        return;
      }
      if (changed) {
        setSavedNote(changed);
        return;
      }
      onClose();
    },
    onError: (err: unknown) => {
      const warnings = parseCollisionWarnings(err);
      if (warnings && warnings.length > 0) {
        setPendingWarnings(warnings);
        setError(null);
        return;
      }
      // Shared unwrapper so a FastAPI 422 body renders its readable message
      // (e.g. a rejected hostname) instead of raw JSON.
      setError(formatApiError(err, "Failed to save"));
    },
  });

  // Clear the warning when the user changes a collision-relevant field.
  useEffect(() => {
    setPendingWarnings(null);
  }, [hostname, macAddress, dnsZoneId]);

  // Hostname is optional on edit (clearing it is allowed) — only validate
  // a changed, non-empty one: a stored name the rule refuses must not block
  // an edit of something else (#7171).
  const hostnameErr =
    hostname.trim() && hostname !== (address.hostname ?? "")
      ? hostnameError(hostname)
      : null;

  // ── Tabs ────────────────────────────────────────────────────────────
  // EditAddressModal is also the "IP detail panel" surface — the
  // network-discovery feature mounts a second tab here that surfaces
  // switch-port info from the FDB join. Keeping the form on the
  // "Details" tab means the modal is unchanged for users who never
  // open Network.
  const [activeIpTab, setActiveIpTab] = useState<"details" | "network">(
    "details",
  );
  const addressTabsId = useId();
  const { data: networkRows } = useNetworkContext(address.id);
  const networkCount = networkRows?.length ?? 0;
  const [nmapOpen, setNmapOpen] = useState(false);
  const nmapPerms = usePermissions();
  const nmapOn = useModuleOn("tools.nmap");
  const canNmap =
    nmapPerms.can("write", "manage_nmap_scans") &&
    nmapPerms.can("read", "manage_nmap_scans");

  if (savedNote)
    return (
      <SavedNoticeModal
        title="Address saved"
        notes={[savedNote]}
        onClose={onClose}
      />
    );

  return (
    <Modal title={`Edit ${address.address}`} onClose={onClose}>
      <div
        className="-mt-1 mb-3 flex gap-1 border-b"
        {...tabListProps("Address sections")}
      >
        <button
          type="button"
          {...tabProps(addressTabsId, "details", activeIpTab === "details")}
          onClick={() => setActiveIpTab("details")}
          className={cn(
            "-mb-px border-b-2 px-3 py-1.5 text-sm",
            activeIpTab === "details"
              ? "border-primary text-foreground"
              : "border-transparent text-muted-foreground hover:text-foreground",
          )}
        >
          Details
        </button>
        <button
          type="button"
          {...tabProps(addressTabsId, "network", activeIpTab === "network")}
          onClick={() => setActiveIpTab("network")}
          className={cn(
            "-mb-px border-b-2 px-3 py-1.5 text-sm",
            activeIpTab === "network"
              ? "border-primary text-foreground"
              : "border-transparent text-muted-foreground hover:text-foreground",
          )}
        >
          Network
          <NetworkTabBadge count={networkCount} />
        </button>
        {nmapOn && (
          <button
            type="button"
            onClick={() => setNmapOpen(true)}
            className="ml-auto -mb-px inline-flex items-center gap-1 border-b-2 border-transparent px-3 py-1.5 text-sm text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
            title="Run an nmap scan against this IP"
            {...permissionGate(
              !tenantRefusal && canNmap,
              tenantRefusal ?? NEEDS_NMAP_WRITE,
            )}
          >
            <Radar className="h-3.5 w-3.5" />
            Scan with Nmap
          </button>
        )}
      </div>
      {nmapOpen && (
        <NmapScanModal
          ip={address.address}
          ipAddressId={address.id}
          onClose={() => setNmapOpen(false)}
        />
      )}
      {activeIpTab === "network" && (
        <div className="pb-2">
          <IPNetworkTab addressId={address.id} />
        </div>
      )}
      <div className={cn("space-y-3", activeIpTab !== "details" && "hidden")}>
        <Field label="Hostname">
          <input
            className={inputCls}
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            placeholder="Optional"
            autoFocus
          />
          {hostnameErr && (
            <p className="mt-1 text-xs text-destructive">{hostnameErr}</p>
          )}
          {isDefaultGatewayHostnameInput(hostname) &&
            availableZones.length > 0 && <GatewayHostnameNote />}
        </Field>
        {dnsOn && tenantRefusal && (
          <Field label="DNS Zone">
            <p className="py-1 text-xs text-muted-foreground">
              DNS zones are not available to tenant users.
            </p>
          </Field>
        )}
        {/* DNS zone — only shown when zones are available */}
        {pickerZones.length > 0 && (
          <Field label="DNS Zone">
            {/* #6911 — one zone gets the select too: named as plain text, it
                read as the address's zone when nothing was published there. */}
            {pickerZones.length === 1 && !pickerZones[0].name ? (
              <p className="text-xs text-muted-foreground py-1">
                <Globe2 className="inline h-3 w-3 mr-1" />
                Zone not visible to your role
              </p>
            ) : (
              <div className="space-y-1">
                <select
                  className={inputCls}
                  value={dnsZoneId}
                  onChange={(e) => {
                    setDnsZoneId(e.target.value);
                    setDnsZoneTouched(true);
                  }}
                >
                  <ZoneOptions
                    zones={availableZones}
                    primaryId={effectiveDns?.dns_zone_id}
                    additionalIds={effectiveDns?.dns_additional_zone_ids ?? []}
                    noneOption={
                      address.forward_zone_id
                        ? "None (remove DNS record)"
                        : "None (no DNS record)"
                    }
                  />
                  {storedExtraZone && (
                    <option value={storedExtraZone.id}>
                      {storedZoneHidden
                        ? "Current zone — not visible to your role"
                        : `${storedExtraZone.name.replace(/\.$/, "")} (current — not among this subnet's zones)`}
                    </option>
                  )}
                </select>
                {fqdnPreview && (
                  <p className="text-xs font-mono text-emerald-600 dark:text-emerald-400">
                    → {fqdnPreview}
                  </p>
                )}
              </div>
            )}
          </Field>
        )}
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional"
          />
        </Field>
        <Field label="MAC Address">
          <input
            className={inputCls}
            value={macAddress}
            onChange={(e) => setMacAddress(e.target.value)}
            placeholder="e.g. 00:1a:2b:3c:4d:5e"
          />
        </Field>
        {isV6Address && (
          <Field label="DHCPv6 DUID">
            <input
              className={`${inputCls} font-mono`}
              value={duid}
              onChange={(e) => setDuid(e.target.value)}
              placeholder="e.g. 00:01:00:01:2a:3b:4c:5d:aa:bb:cc:dd:ee:ff"
            />
          </Field>
        )}
        <Field label="Status">
          <select
            className={inputCls}
            value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            {withStoredValue(
              statusChoices(ADDRESS_STATUSES, dhcpOn),
              address.status,
            ).map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </Field>
        {/* #867 — no-scope notice for a row edited into ``static_dhcp``.
            Mirrors AddAddressModal, incl. the #472 inline create-scope
            escape hatch. There is no scope picker (#1629): the server
            picks the subnet's sole matching scope itself. */}
        {dhcpOn && needsDhcpScope && tenantUser && (
          <p className="text-xs text-muted-foreground">
            DHCP scopes are not available to tenant users. Whether this subnet
            has one is not known here; the server says if it cannot make the
            reservation.
          </p>
        )}
        {dhcpOn && needsDhcpScope && dhcpScopesError && (
          <p className="text-xs text-muted-foreground">
            <ListReadError
              error={dhcpScopesError}
              what="this subnet's DHCP scopes"
            />{" "}
            Whether it has one is not known here; the server says if it cannot
            make the reservation.
          </p>
        )}
        {dhcpOn &&
          needsDhcpScope &&
          !tenantUser &&
          !dhcpScopesError &&
          dhcpScopes.length === 0 && (
            <div className="rounded-md border bg-amber-500/10 border-amber-500/40 px-3 py-2 text-xs">
              No DHCP scope exists for this subnet — a reservation needs one, so
              the server will save the address without one and say so.
              <button
                type="button"
                onClick={() => setShowCreateScope(true)}
                className="ml-1 font-medium text-primary underline hover:no-underline"
              >
                Create a scope
              </button>{" "}
              first if you want the reservation now.
              {showCreateScope && (
                <CreateScopeModal
                  subnetId={address.subnet_id}
                  onClose={() => setShowCreateScope(false)}
                />
              )}
            </div>
          )}
        {status === "static_dhcp" &&
          !macAddress &&
          !(isV6Address && duid.trim()) && (
            <p className="text-xs text-amber-600">
              {isV6Address
                ? "A MAC address or a DHCPv6 DUID is required to create a static DHCP reservation."
                : "MAC address required to create a static DHCP reservation."}
            </p>
          )}
        {status === "static_dhcp" && address.static_assignment_id && (
          <p className="text-[11px] text-muted-foreground">
            A DHCP reservation is linked to this address. Saving keeps it in
            step — the reservation takes this row's MAC and hostname — and it is
            removed if the status moves away from static_dhcp
            {keepsReservations(perms)
              ? " by a user who may delete reservations."
              : "."}
          </p>
        )}
        {address.status === "static_dhcp" &&
          status !== "static_dhcp" &&
          address.static_assignment_id && (
            <p className="text-[11px] text-amber-700 dark:text-amber-400">
              {keepsReservations(perms)
                ? "You may not delete DHCP reservations: saving changes the status only, and the linked reservation stays and is still served."
                : "Saving removes the linked DHCP reservation — the server deletes it in step with this row's status change."}
            </p>
          )}
        <div className="grid grid-cols-2 gap-2">
          <Field label="Role">
            <select
              className={inputCls}
              value={role}
              onChange={(e) => setRole(e.target.value)}
            >
              <option value="">— None —</option>
              {withStoredValue(IP_ROLE_OPTIONS, address.role).map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            {role === "vrrp" || role === "vip" || role === "anycast" ? (
              <p className="mt-1 text-[11px] text-amber-700 dark:text-amber-400">
                Shared-by-design role — MAC collision warnings are suppressed.
              </p>
            ) : null}
          </Field>
          <Field label="Icon">
            <IconField
              value={icon}
              onChange={setIcon}
              auto={{
                icon: address.automatic_icon ?? null,
                source: address.automatic_icon_source ?? "none",
              }}
            />
          </Field>
          {status === "reserved" ? (
            <Field label="Reserved until">
              <input
                type="datetime-local"
                className={inputCls}
                value={reservedUntil}
                onChange={(e) => setReservedUntil(e.target.value)}
              />
              <p className="mt-1 text-[11px] text-muted-foreground">
                Optional TTL — auto-released after this time.
              </p>
            </Field>
          ) : (
            <div />
          )}
        </div>
        <div className="-mt-1 mb-1 flex gap-2">
          {address.mac_address ? (
            <button
              type="button"
              onClick={() => setShowMacHistory(true)}
              className="rounded-md border px-2 py-1 text-xs text-muted-foreground hover:bg-muted"
            >
              MAC history…
            </button>
          ) : null}
          <button
            type="button"
            onClick={() => setShowTimeline(true)}
            className="rounded-md border px-2 py-1 text-xs text-muted-foreground hover:bg-muted"
          >
            Timeline…
          </button>
        </div>

        {dnsOn && (
          <Field label="DNS Aliases">
            <div className="space-y-1.5">
              <p className="text-[11px] text-muted-foreground -mt-0.5">
                Extra records pointing to this IP. Added records are withdrawn
                while the IP is an orphan or its DNS Zone is None, and come back
                when it is restored or has a zone again; they are deleted when
                the IP is purged.
              </p>
              {waitingAlias && (
                <p role="status" className="text-[11px] text-amber-600">
                  {waitingAlias} is saved, and is published once this address
                  has a DNS zone.
                </p>
              )}
              {tenantRefusal ? (
                <TenantRefusedNote what="DNS aliases are" />
              ) : existingAliases.length === 0 ? (
                existingAliasesError ? (
                  <p role="alert" className="text-xs">
                    <ListReadError
                      error={existingAliasesError}
                      what="aliases"
                    />
                  </p>
                ) : (
                  <p className="text-xs text-muted-foreground/60 italic">
                    No aliases.
                  </p>
                )
              ) : (
                <div className="space-y-1">
                  {existingAliases.map((a) => (
                    <div
                      key={a.id}
                      className="flex items-center gap-2 rounded-md border bg-muted/30 px-2 py-1"
                    >
                      <span className="rounded bg-background px-1.5 py-0.5 text-[10px] font-medium">
                        {a.record_type}
                      </span>
                      <span className="flex-1 truncate font-mono text-xs">
                        {a.fqdn}
                      </span>
                      {a.waiting ? (
                        <span className="text-[11px] text-amber-600 truncate">
                          waiting for a DNS zone
                        </span>
                      ) : (
                        <span className="text-[11px] text-muted-foreground truncate">
                          → {a.value}
                        </span>
                      )}
                      <button
                        type="button"
                        onClick={(ev) =>
                          singlePress(
                            ev,
                            () => delAliasMut.mutate(a.id),
                            delAliasMut.isError,
                          )
                        }
                        className="flex-shrink-0 rounded p-0.5 text-muted-foreground hover:text-destructive"
                        title="Delete alias"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
              <div
                className={cn("flex items-center gap-2 pt-1", {
                  hidden: !!tenantRefusal,
                })}
              >
                <select
                  className={cn(inputCls, "w-24")}
                  value={newAliasType}
                  onChange={(e) =>
                    setNewAliasType(e.target.value as "CNAME" | "A")
                  }
                >
                  <option value="CNAME">CNAME</option>
                  <option value="A">A</option>
                </select>
                <input
                  className={cn(inputCls, "flex-1 min-w-0")}
                  placeholder="alias name (e.g. www, mail)"
                  value={newAliasName}
                  data-unadded={
                    newAliasName.trim()
                      ? `The alias “${newAliasName.trim()}” is not added yet. Press Add beside it, or clear the box.`
                      : undefined
                  }
                  onChange={(e) => setNewAliasName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && newAliasName.trim()) {
                      e.preventDefault();
                      addAliasMut.mutate(newAliasName);
                    }
                  }}
                />
                <button
                  type="button"
                  onClick={() => addAliasMut.mutate(newAliasName)}
                  disabled={
                    !newAliasName.trim() ||
                    !(address.forward_zone_id || effectiveDns?.dns_zone_id)
                  }
                  className="flex-shrink-0 rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:opacity-40"
                >
                  <Plus className="h-3 w-3 inline" /> Add
                </button>
              </div>
            </div>
          </Field>
        )}

        <CustomFieldsSection
          definitions={cfDefs}
          values={customFields}
          onChange={(k, v) => setCustomFields((prev) => ({ ...prev, [k]: v }))}
        />
        <TagsField rows={tagRows} onChange={setTagRows} />
        {error && (
          <p role="alert" className="text-xs text-destructive">
            {error}
          </p>
        )}
        {pendingWarnings && (
          <CollisionWarningBanner warnings={pendingWarnings} />
        )}
        <div className="flex justify-end gap-2 pt-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={() => {
              setError(null);
              mutation.mutate(pendingWarnings != null);
            }}
            disabled={mutation.isPending || !!hostnameErr}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mutation.isPending
              ? "Saving…"
              : pendingWarnings
                ? "Save anyway"
                : "Save"}
          </button>
        </div>
      </div>
      {showMacHistory && (
        <MacHistoryModal
          address={address}
          onClose={() => setShowMacHistory(false)}
        />
      )}
      {showTimeline && (
        <AddressTimelineModal
          address={address}
          onClose={() => setShowTimeline(false)}
        />
      )}
    </Modal>
  );
}

export function MacHistoryModal({
  address,
  onClose,
}: {
  address: IPAddress;
  onClose: () => void;
}) {
  const {
    data: history = [],
    isLoading,
    error: historyError,
  } = useQuery<MacHistoryEntry[]>({
    queryKey: ["mac-history", address.id],
    queryFn: () => ipamApi.listMacHistory(address.id),
  });
  return (
    <Modal title={`MAC history — ${address.address}`} onClose={onClose} wide>
      <div className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Every distinct MAC seen on or written to this IP, newest activity
          first. <code className="font-mono">Last seen</code> is the latest
          sighting on the network, or the latest write for a MAC never seen
          there. A MAC change adds a row and keeps the previous one.
        </p>
        {isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : historyError ? (
          <p role="alert" className="text-sm">
            <ListReadError error={historyError} what="MAC history" />
          </p>
        ) : history.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No MAC observations recorded for this IP yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[480px] text-sm">
              <thead>
                <tr className="border-b bg-muted/40 text-xs">
                  <th className="px-3 py-1.5 text-left font-medium">MAC</th>
                  <th className="px-3 py-1.5 text-left font-medium">Vendor</th>
                  <th className="px-3 py-1.5 text-left font-medium">
                    First seen
                  </th>
                  <th className="px-3 py-1.5 text-left font-medium">
                    Last seen
                  </th>
                </tr>
              </thead>
              <tbody className={zebraBodyCls}>
                {history.map((row) => (
                  <tr key={row.id} className="border-b last:border-0">
                    <td className="px-3 py-1.5 font-mono text-xs">
                      {row.mac_address}
                    </td>
                    <td className="px-3 py-1.5 text-xs text-muted-foreground">
                      {row.vendor ?? (
                        <span className="text-muted-foreground/40">—</span>
                      )}
                    </td>
                    <td className="px-3 py-1.5 text-xs text-muted-foreground">
                      {new Date(row.first_seen).toLocaleString()}
                    </td>
                    <td className="px-3 py-1.5 text-xs text-muted-foreground">
                      {new Date(row.last_seen).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </Modal>
  );
}

// ─── Aliases Subnet Panel ────────────────────────────────────────────────────

function _formatNatPorts(start: number | null, end: number | null): string {
  if (start == null && end == null) return "";
  if (end == null || end === start) return `:${start}`;
  return `:${start}–${end}`;
}

function _formatNatLine(m: NATMapping): {
  from: string;
  to: string;
  proto: string;
} {
  // hide-NAT mappings have a subnet on the internal side (no single IP);
  // render the subnet's CIDR, falling back to its name, then to a UUID
  // prefix only as a last-resort label.
  const subnetLabel =
    m.internal_subnet_cidr ??
    m.internal_subnet_name ??
    (m.internal_subnet_redacted
      ? "restricted subnet"
      : m.internal_subnet_id
        ? `subnet ${m.internal_subnet_id.slice(0, 8)}…`
        : "—");
  const internal =
    (m.internal_ip ?? (m.internal_subnet_id ? subnetLabel : "—")) +
    _formatNatPorts(m.internal_port_start, m.internal_port_end);
  const external =
    (m.external_ip ?? "—") +
    _formatNatPorts(m.external_port_start, m.external_port_end);
  return { from: internal, to: external, proto: m.protocol };
}

function NatRowsTable({
  rows,
  emptyText,
}: {
  rows: NATMapping[];
  emptyText: string;
}) {
  if (rows.length === 0) {
    return (
      <p className="px-6 py-4 text-sm text-muted-foreground">{emptyText}</p>
    );
  }
  return (
    <table className="w-full text-sm">
      <thead className="bg-muted/40 text-xs">
        <tr>
          <th className="px-3 py-2 text-left font-medium">Name</th>
          <th className="px-3 py-2 text-left font-medium">Kind</th>
          <th className="px-3 py-2 text-left font-medium">
            Internal → External
          </th>
          <th className="px-3 py-2 text-left font-medium">Proto</th>
          <th className="px-3 py-2 text-left font-medium">Device</th>
          <th className="px-3 py-2 text-left font-medium">Description</th>
        </tr>
      </thead>
      <tbody className={zebraBodyCls}>
        {rows.map((m) => {
          const f = _formatNatLine(m);
          return (
            <tr key={m.id}>
              <td className="px-3 py-1.5 font-medium">{m.name}</td>
              <td className="px-3 py-1.5">
                <span className="inline-flex rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium uppercase">
                  {m.kind}
                </span>
              </td>
              <td className="px-3 py-1.5 font-mono text-xs">
                {f.from}
                <span className="mx-1 text-muted-foreground">→</span>
                {f.to}
              </td>
              <td className="px-3 py-1.5 text-xs uppercase text-muted-foreground">
                {f.proto}
              </td>
              <td className="px-3 py-1.5 text-xs text-muted-foreground">
                {m.device_label ?? "—"}
              </td>
              <td className="px-3 py-1.5 text-xs text-muted-foreground">
                {m.description ?? "—"}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function BgpSubnetPanel({ subnetId }: { subnetId: string }) {
  // Looking Glass routes take read on 'bgp_lg_peer' (#2704).
  const perms = usePermissions();
  const canRead = perms.can("read", "bgp_lg_peer");
  const { data, isLoading, error } = useQuery({
    queryKey: ["bgp-lg-routes-by-subnet", subnetId],
    queryFn: () =>
      lookingGlassApi.searchRoutes({
        matched_subnet_id: subnetId,
        withdrawn: false,
        limit: 200,
      }),
    staleTime: 15_000,
    enabled: canRead,
  });

  if (!canRead || error) {
    return (
      <p className="px-6 py-4 text-sm text-muted-foreground">
        {error ? (
          <ListReadError error={error} what="BGP routes" />
        ) : (
          (perms.unanswered ?? "You don't have permission to see BGP routes.")
        )}
      </p>
    );
  }
  if (isLoading) {
    return <p className="px-6 py-4 text-sm text-muted-foreground">Loading…</p>;
  }
  const items = data?.items ?? [];
  if (items.length === 0) {
    return (
      <p className="px-6 py-4 text-sm text-muted-foreground">
        No active BGP route covers this subnet's CIDR.
      </p>
    );
  }
  return (
    <div className="space-y-2 p-2">
      <p className="px-3 pt-1 text-xs text-muted-foreground">
        Every active BGP Looking Glass route matched to this subnet.
      </p>
      <BgpRouteMiniTable items={items} />
    </div>
  );
}

function NatSubnetPanel({ subnetId }: { subnetId: string }) {
  const {
    data = [],
    isLoading,
    error,
  } = useQuery({
    queryKey: ["subnet-nat-mappings", subnetId],
    queryFn: () => natApi.bySubnet(subnetId),
  });
  if (isLoading) {
    return <p className="px-6 py-4 text-sm text-muted-foreground">Loading…</p>;
  }
  // A refused read is not an empty list (#4347).
  if (error) {
    return (
      <p className="px-6 py-4 text-sm">
        <ListReadError error={error} what="this subnet's NAT mappings" />
      </p>
    );
  }
  return (
    <div className="space-y-2 p-2">
      <p className="px-3 pt-1 text-xs text-muted-foreground">
        Every NAT mapping whose internal or external IP falls inside this
        subnet's CIDR, or that's pinned to it as a hide-NAT source.
      </p>
      <NatRowsTable
        rows={data}
        emptyText="No NAT mappings reference any IP in this subnet."
      />
    </div>
  );
}

export function NatMappingsForIpModal({
  ip,
  onClose,
}: {
  ip: IPAddress;
  onClose: () => void;
}) {
  const {
    data = [],
    isLoading,
    error,
  } = useQuery({
    queryKey: ["nat-by-ip", ip.id],
    queryFn: () => natApi.byIp(ip.id),
  });
  return (
    <Modal title={`NAT mappings for ${ip.address}`} onClose={onClose}>
      <div className="space-y-3">
        {isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : error ? (
          // A refused read is not an empty list (#4853).
          <p className="text-sm">
            <ListReadError error={error} what="this IP's NAT mappings" />
          </p>
        ) : (
          <NatRowsTable
            rows={data}
            emptyText="No NAT mappings reference this IP."
          />
        )}
        <div className="flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
          >
            Close
          </button>
        </div>
      </div>
    </Modal>
  );
}

export function AliasesSubnetPanel({
  subnetId,
  canAdd = false,
}: {
  subnetId: string;
  // Aliases are added from an address's edit / allocate modal: only a user
  // Allocate IP is offered to is told so (#4588).
  canAdd?: boolean;
}) {
  const qc = useQueryClient();
  const perms = usePermissions();
  const {
    data: aliases = [],
    isLoading,
    error: aliasesError,
  } = useQuery({
    queryKey: ["subnet-aliases", subnetId],
    queryFn: () => ipamApi.listSubnetAliases(subnetId),
  });
  const [confirmDel, setConfirmDel] = useState<{
    ip_address_id: string;
    id: string;
    fqdn: string;
  } | null>(null);

  const delAlias = useMutation({
    mutationFn: (a: { ip_address_id: string; id: string }) =>
      ipamApi.deleteAlias(a.ip_address_id, a.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["subnet-aliases", subnetId] });
      qc.invalidateQueries({ queryKey: ["addresses", subnetId] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
      qc.invalidateQueries({ queryKey: ["dns-group-records"] });
      qc.invalidateQueries({ queryKey: ["dns-zones"] });
      setConfirmDel(null);
    },
  });

  if (isLoading) {
    return (
      <p className="p-6 text-sm text-muted-foreground">Loading aliases…</p>
    );
  }
  if (aliasesError) {
    return (
      <p role="alert" className="p-6 text-sm">
        <ListReadError error={aliasesError} what="aliases" />
      </p>
    );
  }
  if (aliases.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-16 text-center">
        <Globe2 className="mb-3 h-10 w-10 text-muted-foreground/30" />
        <p className="text-sm text-muted-foreground">
          No aliases in this subnet.
        </p>
        {canAdd && (
          <p className="mt-1 text-xs text-muted-foreground/70">
            Add aliases from the IP address edit or allocate modal.
          </p>
        )}
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[640px] text-sm">
        <thead>
          <tr className="border-b bg-muted/40 text-xs">
            <th className="px-4 py-2 text-left font-medium">Alias</th>
            <th className="px-4 py-2 text-left font-medium">Type</th>
            <th className="px-4 py-2 text-left font-medium">Target</th>
            <th className="px-4 py-2 text-left font-medium">IP</th>
            <th className="px-4 py-2 text-left font-medium">Host</th>
            <th className="px-4 py-2" />
          </tr>
        </thead>
        <tbody className={zebraBodyCls}>
          {aliases.map((a) => (
            <tr key={a.id} className="border-b last:border-0 hover:bg-muted/20">
              <td className="px-4 py-2 font-mono text-xs">{a.fqdn}</td>
              <td className="px-4 py-2">
                <span className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium">
                  {a.record_type}
                </span>
              </td>
              <td className="px-4 py-2 font-mono text-xs text-muted-foreground">
                {a.value}
              </td>
              <td className="px-4 py-2 font-mono text-xs">{a.ip_address}</td>
              <td className="px-4 py-2 text-muted-foreground">
                {a.ip_hostname ?? (
                  <span className="text-muted-foreground/40">—</span>
                )}
              </td>
              <td className="px-4 py-2 text-right">
                <button
                  onClick={() =>
                    setConfirmDel({
                      ip_address_id: a.ip_address_id,
                      id: a.id,
                      fqdn: a.fqdn,
                    })
                  }
                  className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:text-muted-foreground"
                  title="Delete alias"
                  aria-label="Delete alias"
                  {...permissionGate(
                    perms.can("delete", "subnet"),
                    NEEDS_SUBNET_DELETE,
                  )}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {confirmDel && (
        <ConfirmDeleteModal
          title="Delete alias"
          message={`Delete alias ${confirmDel.fqdn}? The DNS record will be removed.`}
          onConfirm={() =>
            delAlias.mutate({
              ip_address_id: confirmDel.ip_address_id,
              id: confirmDel.id,
            })
          }
          onClose={() => {
            // A refusal belongs to the attempt it answered; the next
            // alias opened must not inherit it (#3346).
            delAlias.reset();
            setConfirmDel(null);
          }}
          isPending={delAlias.isPending}
          error={
            delAlias.isError
              ? formatDialogError(delAlias.error, "Failed to delete alias")
              : undefined
          }
        />
      )}
    </div>
  );
}

// ── Address Sets panel (#103) ──────────────────────────────────────────────
//
// Named, RBAC-scoped slices of a subnet. List / create / edit / delete.
// Management (create + per-row edit/delete) is gated on subnet-write OR
// ``admin`` on the specific set row; the server is the real gate (403 +
// audit on every mutation) — this only drives affordance visibility.

function addressSetRangeLabel(s: AddressSet): string {
  if (s.range_kind === "explicit") {
    const n = s.explicit_addresses.length;
    return `${n} address${n === 1 ? "" : "es"}`;
  }
  if (s.start_address && s.end_address) {
    return s.start_address === s.end_address
      ? s.start_address
      : `${s.start_address} – ${s.end_address}`;
  }
  return "—";
}

export function AddressSetsSubnetPanel({ subnet }: { subnet: Subnet }) {
  const qc = useQueryClient();
  const perms = usePermissions();
  const {
    data: sets = [],
    isLoading,
    error: setsError,
  } = useQuery({
    queryKey: ["address-sets", subnet.id],
    queryFn: () => addressSetsApi.list({ subnet_id: subnet.id }),
  });
  // ``admin`` on the ``address_set`` type lets you create new sets; the
  // address-set routes refuse every tenant user (#5977).
  const tenantRefusal = useTenantRefusal();
  const canCreate = !tenantRefusal && perms.can("admin", "address_set");
  // The edit and delete handlers need ``admin`` on the set itself (a subnet
  // grant is refused, #4184), so the row controls follow that and only that.
  const canManageSet = (id: string) => perms.can("admin", "address_set", id);

  const [showCreate, setShowCreate] = useState(false);
  const [editingSet, setEditingSet] = useState<AddressSet | null>(null);
  const [confirmDel, setConfirmDel] = useState<AddressSet | null>(null);

  const delSet = useMutation({
    mutationFn: (id: string) => addressSetsApi.remove(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["address-sets", subnet.id] });
      qc.invalidateQueries({ queryKey: ["addresses", subnet.id] });
      setConfirmDel(null);
    },
  });

  if (isLoading) {
    return (
      <p className="p-6 text-sm text-muted-foreground">Loading address sets…</p>
    );
  }

  return (
    <div className="flex flex-col">
      <div className="flex items-center justify-between gap-2 border-b bg-card px-4 py-2">
        <p className="text-xs text-muted-foreground">
          Named, RBAC-scoped slices of this subnet. Grant a role{" "}
          <span className="font-mono">admin</span> on a set to delegate edit
          rights for just its range.
        </p>
        {canCreate && (
          <HeaderButton
            icon={Plus}
            variant="primary"
            onClick={() => setShowCreate(true)}
          >
            New address set
          </HeaderButton>
        )}
      </div>

      {sets.length === 0 ? (
        <div className="flex flex-col items-center justify-center py-16 text-center">
          <Boxes className="mb-3 h-10 w-10 text-muted-foreground/30" />
          {setsError ? (
            <p className="text-sm">
              <ListReadError
                error={setsError}
                what="this subnet's address sets"
              />
            </p>
          ) : (
            <>
              <p className="text-sm text-muted-foreground">
                No address sets in this subnet.
              </p>
              {canCreate && (
                <p className="mt-1 text-xs text-muted-foreground/70">
                  Create one to delegate edit rights over a range of addresses.
                </p>
              )}
            </>
          )}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-sm">
            <thead>
              <tr className="border-b bg-muted/40 text-xs">
                <th className="px-4 py-2 text-left font-medium">Name</th>
                <th className="px-4 py-2 text-left font-medium">Range</th>
                <th className="px-4 py-2 text-left font-medium">Kind</th>
                <th className="px-4 py-2 text-left font-medium">Owner</th>
                <th className="px-4 py-2" />
              </tr>
            </thead>
            <tbody className={zebraBodyCls}>
              {sets.map((s) => {
                const manageable = canManageSet(s.id);
                return (
                  <tr
                    key={s.id}
                    className="border-b last:border-0 hover:bg-muted/20"
                  >
                    <td className="px-4 py-2">
                      <div
                        className={cn("font-medium", breakLongWords(s.name))}
                      >
                        {s.name}
                      </div>
                      {s.description && (
                        <div
                          className={cn(
                            "text-xs text-muted-foreground",
                            breakLongWords(s.description),
                          )}
                        >
                          {s.description}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs">
                      {addressSetRangeLabel(s)}
                    </td>
                    <td className="px-4 py-2">
                      <span className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium">
                        {s.range_kind}
                      </span>
                    </td>
                    <td className="px-4 py-2">
                      <div className="flex flex-wrap items-center gap-1">
                        <CustomerChip customerId={s.customer_id} />
                        <SiteChip siteId={s.site_id} />
                        {!s.customer_id && !s.site_id && (
                          <span className="text-muted-foreground/40">—</span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-2 text-right">
                      {manageable && (
                        <div className="flex justify-end gap-1">
                          <button
                            onClick={() => setEditingSet(s)}
                            className="rounded p-1 text-muted-foreground hover:text-foreground"
                            title="Edit address set"
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={() => setConfirmDel(s)}
                            className="rounded p-1 text-muted-foreground hover:text-destructive"
                            title="Delete address set"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {showCreate && (
        <AddressSetModal
          subnet={subnet}
          onClose={() => setShowCreate(false)}
          onSaved={() => {
            qc.invalidateQueries({ queryKey: ["address-sets", subnet.id] });
            qc.invalidateQueries({ queryKey: ["addresses", subnet.id] });
            setShowCreate(false);
          }}
        />
      )}
      {editingSet && (
        <AddressSetModal
          subnet={subnet}
          existing={editingSet}
          onClose={() => setEditingSet(null)}
          onSaved={() => {
            qc.invalidateQueries({ queryKey: ["address-sets", subnet.id] });
            qc.invalidateQueries({ queryKey: ["addresses", subnet.id] });
            setEditingSet(null);
          }}
        />
      )}
      <ConfirmModal
        open={confirmDel !== null}
        title="Delete address set"
        tone="destructive"
        confirmLabel="Delete"
        loading={delSet.isPending}
        message={
          confirmDel
            ? `Delete address set "${confirmDel.name}"? Any permissions ` +
              `granted on this set will no longer match. The IP addresses ` +
              `themselves are not removed.`
            : ""
        }
        error={
          delSet.isError
            ? formatDialogError(delSet.error, "Failed to delete address set")
            : null
        }
        onConfirm={() => confirmDel && delSet.mutate(confirmDel.id)}
        onClose={() => {
          // Drop the last refusal so the next set opened starts clean.
          delSet.reset();
          setConfirmDel(null);
        }}
      />
    </div>
  );
}

type AddressSetModalProps = {
  subnet: Subnet;
  existing?: AddressSet;
  onClose: () => void;
  onSaved: () => void;
};

// Edit reads the set fresh on open and Save sends only what changed (#3365):
// the row the page holds is from a list loaded earlier.
export function AddressSetModal(props: AddressSetModalProps) {
  const fresh = useFreshRow(props.existing, () =>
    addressSetsApi.get(props.existing!.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit address set"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <AddressSetModalForm {...props} existing={fresh.row} />;
}

function AddressSetModalForm({
  subnet,
  existing,
  onClose,
  onSaved,
}: AddressSetModalProps) {
  const own = useOwnershipModules();
  const isEdit = !!existing;
  const [name, setName] = useState(existing?.name ?? "");
  const [description, setDescription] = useState(existing?.description ?? "");
  const [rangeKind, setRangeKind] = useState<AddressSet["range_kind"]>(
    existing?.range_kind ?? "contiguous",
  );
  const [startAddress, setStartAddress] = useState(
    existing?.start_address ?? "",
  );
  const [endAddress, setEndAddress] = useState(existing?.end_address ?? "");
  // Explicit addresses edited as a newline/comma-separated textarea.
  const [explicitText, setExplicitText] = useState(
    (existing?.explicit_addresses ?? []).join("\n"),
  );
  const [customerId, setCustomerId] = useState<string | null>(
    existing?.customer_id ?? null,
  );
  const [siteId, setSiteId] = useState<string | null>(
    existing?.site_id ?? null,
  );
  const [error, setError] = useState<string | null>(null);

  const parseExplicit = (): string[] =>
    explicitText
      .split(/[\s,]+/)
      .map((t) => t.trim())
      .filter(Boolean);

  const save = useMutation({
    mutationFn: async () => {
      const explicit = parseExplicit();
      if (isEdit && existing) {
        const after: AddressSetUpdate = {
          name,
          description,
          customer_id: customerId,
          site_id: siteId,
          range_kind: rangeKind,
          start_address: rangeKind === "contiguous" ? startAddress : null,
          end_address: rangeKind === "contiguous" ? endAddress : null,
          explicit_addresses: rangeKind === "explicit" ? explicit : [],
        };
        const body: AddressSetUpdate = changedFields(
          {
            name: existing.name,
            description: existing.description ?? "",
            customer_id: existing.customer_id ?? null,
            site_id: existing.site_id ?? null,
            range_kind: existing.range_kind,
            start_address: existing.start_address ?? null,
            end_address: existing.end_address ?? null,
            explicit_addresses: existing.explicit_addresses ?? [],
          },
          { ...after },
        );
        // The range is one unit: when any part of it changed, send all of it.
        if (
          "range_kind" in body ||
          "start_address" in body ||
          "end_address" in body ||
          "explicit_addresses" in body
        ) {
          body.range_kind = after.range_kind;
          body.start_address = after.start_address;
          body.end_address = after.end_address;
          body.explicit_addresses = after.explicit_addresses;
          // The API replaces the member list it is sent (#5084): re-read the
          // set and apply only the members this dialog added or removed, so a
          // member another client changed since the dialog opened stays. A
          // range another client changed in any other way refuses the Save.
          const stored = await addressSetsApi.get(existing.id);
          const sameRange =
            stored.range_kind === existing.range_kind &&
            (stored.start_address ?? null) ===
              (existing.start_address ?? null) &&
            (stored.end_address ?? null) === (existing.end_address ?? null);
          const membersMoved =
            JSON.stringify(stored.explicit_addresses ?? []) !==
            JSON.stringify(existing.explicit_addresses ?? []);
          if (!sameRange)
            throw new Error(
              "The range of this set was changed by someone else since this " +
                "dialog opened. Nothing was saved. Close the dialog and open " +
                "it again to see the stored range, then make your change.",
            );
          if (
            membersMoved &&
            existing.range_kind === "explicit" &&
            after.range_kind === "explicit"
          )
            body.explicit_addresses = mergeMemberList(
              existing.explicit_addresses ?? [],
              after.explicit_addresses ?? [],
              stored.explicit_addresses ?? [],
            );
        }
        if (Object.keys(body).length === 0) return existing;
        return addressSetsApi.update(existing.id, body);
      }
      const body: AddressSetCreate = {
        name,
        description,
        subnet_id: subnet.id,
        customer_id: customerId,
        site_id: siteId,
        range_kind: rangeKind,
        start_address: rangeKind === "contiguous" ? startAddress : null,
        end_address: rangeKind === "contiguous" ? endAddress : null,
        explicit_addresses: rangeKind === "explicit" ? explicit : [],
      };
      return addressSetsApi.create(body);
    },
    onSuccess: () => onSaved(),
    onError: (e) => setError(formatApiError(e)),
  });

  const canSubmit =
    name.trim() !== "" &&
    (rangeKind === "contiguous"
      ? startAddress.trim() !== "" && endAddress.trim() !== ""
      : parseExplicit().length > 0);

  return (
    <Modal
      title={isEdit ? `Edit ${existing!.name}` : "New address set"}
      onClose={onClose}
      wide
    >
      <div className="space-y-3">
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Servers, Printers"
            autoFocus
          />
        </Field>
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional"
          />
        </Field>
        <Field label="Range kind">
          <select
            className={inputCls}
            value={rangeKind}
            onChange={(e) =>
              setRangeKind(e.target.value as AddressSet["range_kind"])
            }
          >
            <option value="contiguous">Contiguous (start – end)</option>
            <option value="explicit">Explicit (list of addresses)</option>
          </select>
        </Field>
        {rangeKind === "contiguous" ? (
          <div className="grid grid-cols-2 gap-3">
            <Field label="Start address">
              <input
                className={inputCls}
                value={startAddress}
                onChange={(e) => setStartAddress(e.target.value)}
                placeholder={`First IP in ${subnet.network}`}
              />
            </Field>
            <Field label="End address">
              <input
                className={inputCls}
                value={endAddress}
                onChange={(e) => setEndAddress(e.target.value)}
                placeholder={`Last IP in ${subnet.network}`}
              />
            </Field>
          </div>
        ) : (
          <Field
            label="Addresses"
            hint="One per line (or comma / space separated). Each must fall within the subnet."
          >
            <textarea
              className={cn(inputCls, "min-h-[96px] font-mono text-xs")}
              value={explicitText}
              onChange={(e) => setExplicitText(e.target.value)}
              placeholder={"10.0.0.10\n10.0.0.20"}
            />
          </Field>
        )}
        <div className="grid grid-cols-2 gap-3">
          {own.customer && (
            <Field label="Customer">
              <CustomerPicker value={customerId} onChange={setCustomerId} />
            </Field>
          )}
          {own.site && (
            <Field label="Site">
              <SitePicker value={siteId} onChange={setSiteId} />
            </Field>
          )}
        </div>
        {error && (
          <FormError className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2">
            {error}
          </FormError>
        )}
        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={onClose}
            disabled={save.isPending}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={!canSubmit || save.isPending}
            onClick={() => {
              setError(null);
              save.mutate();
            }}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {save.isPending ? "Saving…" : isEdit ? "Save" : "Create"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ─── Bulk Edit / Bulk Delete modals ──────────────────────────────────────────

export function BulkEditAddressesModal({
  ipIds,
  reservationCount = 0,
  subnetId,
  onClose,
  onDone,
}: {
  ipIds: string[];
  // How many of ipIds have a DHCP reservation: a change of status away from
  // static_dhcp deletes them (#7396).
  reservationCount?: number;
  // Absent when editing a cross-subnet selection from the global IP search
  // (issue #520). In that mode the subnet-scoped DNS-zone assignment and
  // "replace all tags" affordances are hidden (both need a single subnet's
  // effective config / full row set to be correct).
  subnetId?: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const qc = useQueryClient();
  const dhcpOn = useModuleOn("core.dhcp");
  const perms = usePermissions();
  const [editStatus, setEditStatus] = useState(false);
  const [status, setStatus] = useState<string>("allocated");
  const [editDescription, setEditDescription] = useState(false);
  const [description, setDescription] = useState("");
  const [editTags, setEditTags] = useState(false);
  const [replaceAllTags, setReplaceAllTags] = useState(false);
  // Each row: k = key, v = value, remove = true means delete that key on all IPs.
  const [tagRows, setTagRows] = useState<TagRow[]>([]);
  const [customFields, setCustomFields] = useState<Record<string, unknown>>({});
  // Per-custom-field opt-in: only keys set here are sent in the merge payload.
  const [cfOptIn, setCfOptIn] = useState<Record<string, boolean>>({});
  const [editCustomFields, setEditCustomFields] = useState(false);
  const [editDnsZone, setEditDnsZone] = useState(false);
  const [dnsZoneId, setDnsZoneId] = useState<string>("");
  const [dnsZoneTouched, setDnsZoneTouched] = useState(false);
  const [editRole, setEditRole] = useState(false);
  const [role, setRole] = useState<string>("");
  const [editReservedUntil, setEditReservedUntil] = useState(false);
  const [reservedUntil, setReservedUntil] = useState<string>("");
  // #5022 - opt-in like the other fields; "Automatic" (null) clears.
  const [editIcon, setEditIcon] = useState(false);
  const [icon, setIcon] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // #6229 — the names a zone change would share, read before it is applied.
  // Belongs to the zone it was read for: another pick is checked again.
  const [nameCheck, setNameCheck] = useState<{
    zone: string;
    lines: string[];
  } | null>(null);
  // What the edit changed on DHCP reservations unasked (#6120), and the rows
  // whose DNS could not follow it (#6090).
  const [notes, setNotes] = useState<string[]>([]);

  const tenantUser = useTenantUser();
  const { data: cfDefs = [] } = useQuery({
    queryKey: ["custom-fields", "ip_address"],
    queryFn: () => customFieldsApi.list("ip_address"),
    enabled: !tenantUser,
  });

  // Same shape the single-address modal uses: load the effective DNS config
  // for the subnet, then restrict the picker to explicit primary + additional
  // zones. Falling back to all group zones only when nothing is pinned.
  // Re-read on open: Edit Block / Edit Subnet can have moved the primary zone
  // since the last read, and Apply sends what the picker shows (#3368, as
  // #3078 for Allocate IP).
  const {
    data: effectiveDns,
    isFetching: effectiveFetching,
    isRefetchError: effectiveRefetchFailed,
  } = useQuery({
    queryKey: ["effective-dns-subnet", subnetId ?? "none"],
    queryFn: () => ipamApi.getEffectiveSubnetDns(subnetId as string),
    enabled: !tenantUser && !!subnetId,
    staleTime: 0,
    refetchOnMount: "always",
  });
  // #2135 — no zone reads while core.dns is off, so no zone picker either.
  const dnsOn = useModuleOn("core.dns");
  const zoneGroupIds: string[] = effectiveDns?.dns_group_ids ?? [];
  const zoneQueries = useQueries({
    queries: zoneGroupIds.map((gId: string) => ({
      queryKey: ["dns-zones", gId],
      queryFn: () => dnsApi.listZones(gId, undefined, subnetId),
      staleTime: 60_000,
      enabled: dnsOn,
    })),
  });
  const allGroupZones: DNSZone[] = zoneQueries
    .flatMap((q: { data?: DNSZone[] }) => q.data ?? [])
    .filter((z: DNSZone) => zoneKindForName(z.name) !== "reverse");
  const explicitZoneIds = [
    ...(effectiveDns?.dns_zone_id ? [effectiveDns.dns_zone_id] : []),
    ...(effectiveDns?.dns_additional_zone_ids ?? []),
  ];
  const availableZones: DNSZone[] =
    explicitZoneIds.length > 0
      ? allGroupZones.filter((z: DNSZone) => explicitZoneIds.includes(z.id))
      : allGroupZones;

  // The pick is not final while the subnet's DNS is re-read over a cached
  // copy, or its zones are on their way: Apply and the picker wait (#3368).
  // Both settle on error or offline (isFetching / isLoading go false), so
  // this never blocks for good; a failed re-read keeps the cached answer
  // and says so below.
  const zonesPending =
    editDnsZone &&
    dnsOn &&
    ((effectiveFetching && effectiveDns !== undefined) ||
      !zoneQueries.every((q: { isLoading: boolean }) => !q.isLoading));
  // The section is hidden when the fresh answer leaves no zone to pick; a
  // tick made over the cached copy must not then send a zone the dialog no
  // longer shows.
  const dnsZoneEditing = editDnsZone && availableZones.length > 0;
  const namesHeld =
    dnsZoneEditing && nameCheck?.zone === dnsZoneId ? nameCheck.lines : null;
  // Re-pick the primary when the fresh answer changes it, until the operator
  // has chosen.
  useEffect(() => {
    if (!editDnsZone || dnsZoneTouched || availableZones.length === 0) return;
    const primary = effectiveDns?.dns_zone_id;
    const target =
      primary && availableZones.some((z: DNSZone) => z.id === primary)
        ? primary
        : availableZones[0].id;
    if (target !== dnsZoneId) setDnsZoneId(target);
  }, [
    editDnsZone,
    dnsZoneTouched,
    availableZones.length,
    effectiveDns?.dns_zone_id,
  ]); // eslint-disable-line react-hooks/exhaustive-deps

  // Needed for "replace all tags" mode: we need the union of existing keys
  // across the selected IPs so we can null them out server-side.
  const { data: subnetAddresses = [] } = useQuery({
    queryKey: ["addresses", subnetId ?? "none"],
    queryFn: () => ipamApi.listAddresses(subnetId as string),
    // Only "replace all tags" reads existing tag keys (#1256).
    enabled: !!subnetId && replaceAllTags,
  });
  const selectedIpSet = new Set(ipIds);
  const existingTagKeys = new Set<string>();
  for (const ip of subnetAddresses) {
    if (!selectedIpSet.has(ip.id)) continue;
    const t = (ip.tags as Record<string, unknown> | null) ?? {};
    for (const k of Object.keys(t)) existingTagKeys.add(k);
  }

  // #6334 — after a 504 the edit is still running: no second run.
  const [stillRunning, setStillRunning] = useState(false);
  const refreshLists = () => {
    // Cross-subnet edit (no subnetId) → invalidate broadly so every
    // affected subnet's list refetches.
    qc.invalidateQueries({
      queryKey: subnetId ? ["addresses", subnetId] : ["addresses"],
    });
    qc.invalidateQueries({ queryKey: ["dns-records"] });
    qc.invalidateQueries({ queryKey: ["dns-group-records"] });
    qc.invalidateQueries({ queryKey: ["dns-zones"] });
    qc.invalidateQueries({ queryKey: ["subnets"] });
    qc.invalidateQueries({ queryKey: ["blocks"] });
    qc.invalidateQueries({ queryKey: ["ip-aliases"] });
    // The global search counts reservations from its rows (#7396).
    qc.invalidateQueries({ queryKey: ["ip-search"] });
    if (subnetId)
      qc.invalidateQueries({ queryKey: ["subnet-aliases", subnetId] });
  };
  const mutation = useMutation({
    mutationFn: () => {
      assertBoxesComplete();
      const changes: {
        status?: string;
        description?: string;
        tags?: Record<string, unknown>;
        custom_fields?: Record<string, unknown>;
        dns_zone_id?: string;
        role?: IPRole | "" | null;
        reserved_until?: string | null;
        icon?: string;
      } = {};
      if (editIcon) changes.icon = icon ?? "";
      if (editStatus) changes.status = status;
      if (editDescription) changes.description = description;
      if (editRole) {
        // Empty string clears the role on every selected IP.
        changes.role = (role || "") as IPRole | "";
      }
      if (editReservedUntil) {
        changes.reserved_until = reservedUntil
          ? new Date(reservedUntil).toISOString()
          : null;
      }

      if (editTags) {
        const tagsObj: Record<string, unknown> = {};
        const keptKeys = new Set<string>();
        for (const row of tagRows) {
          const k = row.k.trim();
          if (!k) continue;
          if (row.remove) {
            tagsObj[k] = null;
          } else {
            tagsObj[k] = row.v;
            keptKeys.add(k);
          }
        }
        if (replaceAllTags) {
          // Null-out every pre-existing key the user didn't explicitly keep —
          // turns the default "merge" semantic into "replace" via the
          // backend's null-removes rule, without needing a new backend flag.
          for (const k of existingTagKeys) {
            if (!keptKeys.has(k)) tagsObj[k] = null;
          }
        }
        if (Object.keys(tagsObj).length > 0) changes.tags = tagsObj;
      }

      if (editCustomFields) {
        const cfObj = bulkCustomFieldChanges(cfOptIn, customFields);
        if (Object.keys(cfObj).length > 0) changes.custom_fields = cfObj;
      }
      if (dnsZoneEditing) changes.dns_zone_id = dnsZoneId; // "" clears the zone
      const body = { ip_ids: ipIds, changes };
      // #6229 — a shared name is said first; the next press applies.
      if (changes.dns_zone_id && nameCheck?.zone !== changes.dns_zone_id) {
        const zone = changes.dns_zone_id;
        return ipamApi.previewBulkEditAddresses(body).then((preview) => {
          if (preview.name_warnings.length === 0)
            return ipamApi.bulkEditAddresses(body);
          setNameCheck({ zone, lines: preview.name_warnings });
          return null;
        });
      }
      return ipamApi.bulkEditAddresses(body);
    },
    onSuccess: (res) => {
      if (res === null) return;
      refreshLists();
      const skippedReasons = [
        ...new Set(Object.values(res.skipped_reasons ?? {})),
      ];
      if (res.warnings?.length) {
        // Stays open until read; the skipped rows are reported with it.
        const skippedNote = res.skipped.length
          ? [
              [
                `${res.updated_count} updated; ${res.skipped.length} skipped.`,
                ...skippedReasons,
              ].join(" "),
            ]
          : [];
        setNotes([...res.warnings, ...skippedNote]);
        return;
      }
      if (res.skipped.length > 0) {
        // Say why (#3905): a delegate's rows outside its address set are not
        // "system/orphan rows". Older servers send no reasons.
        const reasons = skippedReasons;
        setError(
          `${res.updated_count} updated; ${res.skipped.length} skipped` +
            (reasons.length > 0 ? `. ${reasons.join(" ")}` : "."),
        );
        // #516 — 1.2 s was too short to read the skipped-rows report (the
        // only place it surfaces). Give the operator time to see it.
        setTimeout(onDone, 4500);
      } else {
        onDone();
      }
    },
    onError: (err: unknown) => {
      const running = workGoesOn(err, refreshLists);
      setStillRunning(running);
      setError(
        running
          ? WORK_GOES_ON
          : formatApiError(err, "Failed to apply bulk edit"),
      );
    },
  });

  const hasTagChanges =
    editTags &&
    (tagRows.some((r) => r.k.trim() !== "") ||
      (replaceAllTags && existingTagKeys.size > 0));
  const hasCfChanges = editCustomFields && Object.values(cfOptIn).some(Boolean);
  const hasChanges =
    editStatus ||
    editDescription ||
    hasTagChanges ||
    hasCfChanges ||
    dnsZoneEditing ||
    editRole ||
    editIcon ||
    editReservedUntil;

  if (notes.length > 0)
    return (
      <SavedNoticeModal
        title="Addresses saved"
        notes={notes}
        onClose={onDone}
      />
    );

  return (
    <Modal
      title={`Bulk edit ${countNoun(ipIds.length, "IP address", "IP addresses")}`}
      onClose={onClose}
    >
      <div className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Only fields you tick will be touched. Tags and custom fields are
          merged by default — enable <em>Replace all tags</em> to overwrite
          everything, or mark a tag row as <em>remove</em> to delete just that
          key.
        </p>

        <div className="rounded-md border p-3 space-y-2">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input
              type="checkbox"
              checked={editStatus}
              onChange={(e) => setEditStatus(e.target.checked)}
            />
            Status
          </label>
          {editStatus && (
            <select
              className={inputCls}
              aria-label="New status"
              value={status}
              onChange={(e) => setStatus(e.target.value)}
            >
              {statusChoices(
                [
                  "available",
                  "allocated",
                  "reserved",
                  "static_dhcp",
                  "deprecated",
                ],
                dhcpOn,
              ).map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          )}
          {editStatus && status !== "static_dhcp" && reservationCount > 0 && (
            <p
              role="alert"
              className="text-xs text-amber-700 dark:text-amber-400"
            >
              {reservationCount} of the{" "}
              {countNoun(ipIds.length, "address", "addresses")}{" "}
              {reservationCount === 1 ? "has" : "have"} a DHCP reservation,{" "}
              {keepsReservations(perms)
                ? "which stays and is still served: you may not delete DHCP reservations. Only the status changes."
                : "which this deletes, with its description, options and client ID. It does not go to the Trash."}
            </p>
          )}
        </div>

        <div className="rounded-md border p-3 space-y-2">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input
              type="checkbox"
              checked={editDescription}
              onChange={(e) => setEditDescription(e.target.checked)}
            />
            Description
          </label>
          {editDescription && (
            <input
              className={inputCls}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Replace description with…"
              aria-label="New description"
            />
          )}
        </div>

        <div className="rounded-md border p-3 space-y-2">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input
              type="checkbox"
              checked={editRole}
              onChange={(e) => setEditRole(e.target.checked)}
            />
            Role
          </label>
          {editRole && (
            <select
              className={inputCls}
              aria-label="New role"
              value={role}
              onChange={(e) => setRole(e.target.value)}
            >
              <option value="">— None (clear) —</option>
              {IP_ROLE_OPTIONS.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          )}
        </div>

        <div className="rounded-md border p-3 space-y-2">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input
              type="checkbox"
              checked={editIcon}
              onChange={(e) => setEditIcon(e.target.checked)}
            />
            Icon
          </label>
          {editIcon && (
            <>
              <IconField value={icon} onChange={setIcon} />
              <p className="text-[11px] text-muted-foreground">
                Choose Automatic to clear the icon on every selected IP; the
                device class or role default then applies.
              </p>
            </>
          )}
        </div>

        <div className="rounded-md border p-3 space-y-2">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input
              type="checkbox"
              checked={editReservedUntil}
              onChange={(e) => setEditReservedUntil(e.target.checked)}
            />
            Reserved until
          </label>
          {editReservedUntil && (
            <>
              <input
                type="datetime-local"
                className={inputCls}
                aria-label="New reserved until"
                value={reservedUntil}
                onChange={(e) => setReservedUntil(e.target.value)}
              />
              <p className="text-[11px] text-muted-foreground">
                Sets the TTL on every selected IP. Leave blank to clear the TTL
                (= indefinite reservation). The reservation sweep flips expired
                rows back to
                <em> available</em>.
              </p>
            </>
          )}
        </div>

        {availableZones.length > 0 && (
          <div className="rounded-md border p-3 space-y-2">
            <label className="flex items-center gap-2 text-sm font-medium">
              <input
                type="checkbox"
                checked={editDnsZone}
                onChange={(e) => setEditDnsZone(e.target.checked)}
              />
              DNS Zone
            </label>
            {editDnsZone && (
              <div className="space-y-1">
                <select
                  className={inputCls}
                  aria-label="New DNS zone"
                  value={dnsZoneId}
                  // Not choosable until the re-read answers: a pick made
                  // from the cached list could name a zone it drops (#3368).
                  disabled={zonesPending}
                  onChange={(e) => {
                    setDnsZoneId(e.target.value);
                    setDnsZoneTouched(true);
                  }}
                >
                  <ZoneOptions
                    zones={availableZones}
                    primaryId={effectiveDns?.dns_zone_id}
                    additionalIds={effectiveDns?.dns_additional_zone_ids ?? []}
                    noneOption="None (remove DNS records)"
                  />
                </select>
                {zonesPending && (
                  <p className="text-[11px] text-muted-foreground">
                    Re-reading the subnet&rsquo;s DNS zones&hellip;
                  </p>
                )}
                {effectiveRefetchFailed && !zonesPending && (
                  <p className="text-[11px] text-amber-600 dark:text-amber-400">
                    Could not re-read the subnet&rsquo;s DNS settings; these
                    zones are from an earlier read and may be out of date.
                  </p>
                )}
                <p className="text-[11px] text-muted-foreground">
                  Moves every selected IP's forward record to this zone (and
                  deletes the old record if present). Picking &ldquo;None&rdquo;
                  removes the DNS record entirely; aliases are withdrawn and
                  come back when the address has a zone again.
                </p>
              </div>
            )}
          </div>
        )}

        <div className="rounded-md border p-3 space-y-2">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input
              type="checkbox"
              checked={editTags}
              onChange={(e) => setEditTags(e.target.checked)}
            />
            Tags
          </label>
          {editTags && (
            <>
              {/* "Replace all" needs the union of existing keys across the
                  selection, which we only load for a single subnet. Hidden
                  in cross-subnet mode (#520). */}
              {subnetId && (
                <label className="flex items-center gap-2 text-xs text-muted-foreground">
                  <input
                    type="checkbox"
                    checked={replaceAllTags}
                    onChange={(e) => setReplaceAllTags(e.target.checked)}
                  />
                  Replace all tags (clear existing keys that aren't listed
                  below)
                </label>
              )}
              <p className="text-[11px] text-muted-foreground">
                {replaceAllTags ? (
                  <>
                    Selected IPs currently have {existingTagKeys.size} distinct
                    tag {pluralize(existingTagKeys.size, "key")} — any key not
                    listed below will be removed.
                  </>
                ) : (
                  <>
                    Each row adds or updates one key on every selected IP.
                    Toggle <em>remove</em> to delete that key instead.
                  </>
                )}
              </p>
              <TagRows rows={tagRows} onChange={setTagRows} showRemove />
            </>
          )}
        </div>

        <BulkCustomFieldsSection
          definitions={cfDefs}
          enabled={editCustomFields}
          onEnabledChange={setEditCustomFields}
          optIn={cfOptIn}
          onOptInChange={setCfOptIn}
          values={customFields}
          onValuesChange={setCustomFields}
          target="selected IPs"
        />

        {error && (
          <p role="alert" className="text-xs text-destructive">
            {error}
          </p>
        )}
        {namesHeld && <NameWarningList lines={namesHeld} />}
        <div className="flex justify-end gap-2 pt-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={() => {
              setError(null);
              mutation.mutate();
            }}
            disabled={
              !hasChanges || zonesPending || mutation.isPending || stillRunning
            }
            title={
              zonesPending
                ? "Waiting for the subnet's DNS zones to load"
                : undefined
            }
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mutation.isPending
              ? "Applying…"
              : namesHeld
                ? "Apply anyway"
                : "Apply to all"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

export function BulkDeleteAddressesModal({
  ipIds,
  addresses,
  subnetId,
  onClose,
  onDone,
}: {
  ipIds: string[];
  // The rows behind ipIds that the page has loaded, so the dialog can name
  // them (#3210); ids with no loaded row are counted, not named.
  addresses?: {
    id: string;
    address: string;
    hostname?: string | null;
    fqdn?: string | null;
    alias_count?: number;
  }[];
  // Absent for a cross-subnet selection from the global IP search (#520).
  subnetId?: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const qc = useQueryClient();
  const [permanent, setPermanent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Queued for two-person approval (#717): not an error, and nothing was
  // deleted, so the dialog stays open on a link to the request.
  const [queued, setQueued] = useState(false);
  const chosen = (addresses ?? []).filter((a) => ipIds.includes(a.id));
  const named = chosen.slice(0, RECORDS_SHOWN);
  const unnamed = ipIds.length - named.length;
  // #6135 — the list above is capped, so the aliases are also totalled.
  const aliasTotal = chosen.reduce((n, a) => n + (a.alias_count ?? 0), 0);

  // #6334 — after a 504 the delete is still running: no second run.
  const [stillRunning, setStillRunning] = useState(false);
  const refreshLists = () => {
    qc.invalidateQueries({
      queryKey: subnetId ? ["addresses", subnetId] : ["addresses"],
    });
    // Refresh subnet utilization (tree dot + space-table "Used IPs") the way
    // the single-delete path does — bulk-delete was missing this (#509).
    qc.invalidateQueries({ queryKey: ["subnets"] });
    qc.invalidateQueries({ queryKey: ["blocks"] });
    qc.invalidateQueries({ queryKey: ["dns-records"] });
    qc.invalidateQueries({ queryKey: ["dns-group-records"] });
    qc.invalidateQueries({ queryKey: ["dns-zones"] });
    if (subnetId)
      qc.invalidateQueries({ queryKey: ["subnet-aliases", subnetId] });
  };

  const mutation = useMutation({
    mutationFn: () => ipamApi.bulkDeleteAddresses({ ip_ids: ipIds, permanent }),
    onSuccess: (resp) => {
      if (handleApprovalQueued(resp)) {
        setQueued(true);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      const res = resp.data;
      refreshLists();
      if (res.skipped.length > 0) {
        const reasons = Object.values(res.skipped_reasons ?? {});
        setError(
          `${res.deleted_count} deleted; ${res.skipped.length} skipped` +
            (reasons.length > 0 ? `. ${reasons.join(" ")}` : " (system rows)."),
        );
        // #516 — give the operator time to read the skipped-rows report.
        setTimeout(onDone, 4500);
      } else {
        onDone();
      }
    },
    onError: (err: unknown) => {
      const running = workGoesOn(err, refreshLists);
      setStillRunning(running);
      setError(
        running ? WORK_GOES_ON : formatApiError(err, "Failed to delete"),
      );
    },
  });

  return (
    <Modal
      title={`Delete ${countNoun(ipIds.length, "IP address", "IP addresses")}`}
      onClose={onClose}
    >
      <div className="space-y-3">
        <p className="text-sm">
          {permanent ? (
            <span className="text-destructive">
              Permanently delete {ipIds.length} IP
              {ipIds.length === 1 ? "" : "s"}? This cannot be undone.
            </span>
          ) : (
            <>
              Mark {ipIds.length} IP{ipIds.length === 1 ? "" : "s"} as{" "}
              <span className="font-medium">orphan</span>. They can be restored
              later.
            </>
          )}
        </p>
        {named.length > 0 && (
          <ul className="space-y-0.5 text-xs" aria-label="Selected addresses">
            {named.map((a) => {
              const h = rowHost(a);
              return (
                <li key={a.id}>
                  <span className="font-mono">{a.address}</span>
                  {h && (
                    <span className="break-all font-mono text-muted-foreground">
                      {" "}
                      ({h})
                    </span>
                  )}
                  {(a.alias_count ?? 0) > 0 && (
                    <span className="text-muted-foreground">
                      {" "}
                      + {a.alias_count} alias
                      {a.alias_count === 1 ? "" : "es"}
                    </span>
                  )}
                </li>
              );
            })}
            {unnamed > 0 && (
              <li className="text-muted-foreground">and {unnamed} more</li>
            )}
          </ul>
        )}
        {aliasTotal > 0 && (
          <p className="text-xs">
            {countNoun(aliasTotal, "DNS alias", "DNS aliases")} of these
            addresses {aliasTotal === 1 ? "leaves" : "leave"} DNS with them
            {permanent ? ", deleted for good" : ""}.
          </p>
        )}
        <label className="flex items-center gap-2 text-xs">
          <input
            type="checkbox"
            checked={permanent}
            onChange={(e) => setPermanent(e.target.checked)}
          />
          Permanently delete instead of soft-delete
        </label>
        <p className="text-[11px] text-muted-foreground">
          System rows (network, broadcast) are always skipped.
        </p>
        {error && (
          <p role="alert" className="text-xs text-destructive">
            {error}
          </p>
        )}
        {queued && (
          <p role="status" className="text-xs text-muted-foreground">
            {APPROVAL_QUEUED_MESSAGE} Nothing has been deleted.{" "}
            <Link to="/admin/change-requests" className="underline">
              View the change request
            </Link>
            .
          </p>
        )}
        <div className="flex justify-end gap-2 pt-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            {queued ? "Close" : "Cancel"}
          </button>
          <button
            onClick={() => {
              setError(null);
              mutation.mutate();
            }}
            disabled={mutation.isPending || queued || stillRunning}
            className={cn(
              "rounded-md px-3 py-1.5 text-sm text-primary-foreground disabled:opacity-50",
              permanent
                ? "bg-destructive hover:bg-destructive/90"
                : "bg-primary hover:bg-primary/90",
            )}
          >
            {mutation.isPending
              ? "Deleting…"
              : permanent
                ? "Delete forever"
                : "Mark as orphan"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ─── Subnet Row in tree ───────────────────────────────────────────────────────

/** Tree-row chips give way before the CIDR does: capped, ellipsised, and
 *  `block` because `truncate` does nothing on an `inline-flex` box. The full
 *  text is the chip's own `title`. */
export const TREE_CHIP_CLS = "block min-w-0 max-w-[6rem] shrink truncate";

/** dnd-kit's attributes for a tree row, minus what announces it as draggable
 *  when the operator may not move it (#3392). With `disabled` dnd-kit still
 *  sets `aria-disabled="true"`, which on a row that selects when clicked tells
 *  a screen reader (and Playwright's enabled check) that the row itself is
 *  unavailable; a read-only user's whole tree would read as disabled. */
const treeDndAccessibility = dndAccessibility((item) => {
  const d = item.data.current as
    | { subnet?: Subnet; block?: IPBlock }
    | undefined;
  const cidr = d?.subnet?.network ?? d?.block?.network;
  if (!cidr) return undefined;
  return d?.subnet ? `subnet ${cidr}` : `block ${cidr}`;
}, "the row");

function treeDragAttributes(
  attrs: DraggableAttributes,
  draggable: boolean,
): React.HTMLAttributes<HTMLElement> {
  if (draggable) return attrs;
  return {
    ...attrs,
    "aria-disabled": undefined,
    "aria-roledescription": undefined,
    "aria-describedby": undefined,
  };
}

export function SubnetRow({
  subnet,
  isSelected,
  onSelect,
  onDelete,
  onEdited,
  onAllocateIp,
}: {
  subnet: Subnet;
  isSelected: boolean;
  onSelect: () => void;
  onDelete: () => void;
  onEdited: (updated: Subnet) => void;
  onAllocateIp?: (s: Subnet) => void;
}) {
  const [showEdit, setShowEdit] = useState(false);
  // #3392 — the right-click Edit / Delete and the drag-to-move ask what the
  // header's Edit and Delete ask; a read-only user is offered none of them.
  const perms = usePermissions();
  const canEditSubnet = perms.can("write", "subnet", subnet.id);
  const canDeleteSubnet = perms.can("delete", "subnet");
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, isDragging } =
    useDraggable({
      id: `subnet:${subnet.id}`,
      data: { kind: "subnet", subnet },
      disabled: !canEditSubnet,
    });

  return (
    <ContextMenu>
      <ContextMenuTrigger asChild>
        <div
          ref={(el) => {
            setNodeRef(el);
            setActivatorNodeRef(el);
          }}
          {...treeDragAttributes(attributes, canEditSubnet)}
          {...listeners}
          onClick={onSelect}
          role="treeitem"
          aria-label={subnet.network}
          aria-selected={isSelected}
          className={cn(
            "group flex cursor-pointer items-center gap-1.5 rounded-md px-2 py-1.5 text-sm",
            isSelected
              ? "bg-primary/10 text-primary font-medium"
              : "text-muted-foreground hover:bg-muted/50 hover:text-foreground",
            isDragging && "opacity-40",
          )}
        >
          {/* leaf node box indicator */}
          <div className="flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-sm border border-border/30 bg-background text-[10px] text-muted-foreground/30">
            ·
          </div>
          <Network className="h-3.5 w-3.5 flex-shrink-0" />
          {/* One flex row. The CIDR is a direct, non-shrinking child of the
              row, so `shrink-0` acts on its width (#2822 does the same for
              the block row); inside a flex column it acted on the height
              and the column still collapsed to 0 px (#3005, #2993). The
              name and the chips are what give way. */}
          <span className="shrink-0 whitespace-nowrap font-mono text-xs">
            {subnet.network}
          </span>
          <span
            className="min-w-0 flex-1 truncate text-xs text-muted-foreground/60"
            title={subnet.name || undefined}
          >
            {subnet.name}
          </span>
          <CustomerChip
            customerId={subnet.customer_id}
            className={TREE_CHIP_CLS}
          />
          <SiteChip siteId={subnet.site_id} className={TREE_CHIP_CLS} />
          <BgpAdvertisedChip
            spaceId={subnet.space_id}
            subnetId={subnet.id}
            className={TREE_CHIP_CLS}
          />
          <UtilizationDot
            percent={subnet.utilization_percent}
            uncountable={isUncountable(subnet.total_ips)}
          />
        </div>
      </ContextMenuTrigger>
      <ContextMenuContent>
        <ContextMenuLabel>{subnet.network}</ContextMenuLabel>
        <ContextMenuSeparator />
        {onAllocateIp && (
          <AllocateIpMenuItem
            subnetId={subnet.id}
            onSelect={() => onAllocateIp(subnet)}
          />
        )}
        <ContextMenuItem
          onSelect={() => setShowEdit(true)}
          {...permissionGate(canEditSubnet, NEEDS_SUBNET_WRITE)}
        >
          Edit…
        </ContextMenuItem>
        <ContextMenuItem
          destructive
          onSelect={() => onDelete()}
          {...permissionGate(canDeleteSubnet, NEEDS_SUBNET_DELETE)}
        >
          Delete…
        </ContextMenuItem>
      </ContextMenuContent>
      {showEdit && (
        <EditSubnetModal
          subnet={subnet}
          onClose={(updated) => {
            setShowEdit(false);
            if (updated) onEdited(updated);
          }}
        />
      )}
    </ContextMenu>
  );
}

// ─── Space Section in tree ────────────────────────────────────────────────────

// ─── Confirm Delete Modal ─────────────────────────────────────────────────────

function ConfirmDeleteModal({
  title,
  message,
  confirmLabel = "Delete",
  onConfirm,
  onClose,
  isPending,
  error,
}: {
  title: string;
  message: string;
  confirmLabel?: string;
  onConfirm: () => void;
  onClose: () => void;
  isPending?: boolean;
  error?: string;
}) {
  return (
    <Modal title={title} onClose={onClose}>
      <div className="space-y-4">
        <p className="break-words text-sm text-muted-foreground">{message}</p>
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={onConfirm}
            disabled={isPending}
            className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
          >
            {isPending ? "…" : confirmLabel}
          </button>
        </div>
      </div>
    </Modal>
  );
}

const RECORDS_SHOWN = 5;

/** The name a row answers to. A cleared hostname leaves `fqdn` behind on
 *  older rows, so without a hostname the row has no name (#3210). */
function rowHost(a: {
  hostname?: string | null;
  fqdn?: string | null;
}): string {
  return a.hostname ? displayHost(a.hostname, a.fqdn) : "";
}

/** "192.168.0.22 (printer-3.corp.example.com)", or the bare IP when the row
 *  carries no name — how a delete confirmation names the address (#3210). */
function addressWithHost(a: {
  address: string;
  hostname?: string | null;
  fqdn?: string | null;
}): string {
  const host = rowHost(a);
  return host ? `${a.address} (${host})` : a.address;
}

/** The DNS records a delete takes with it, by name and type, capped (#3210).
 *  Says so when the list could not be read; says nothing when there are none,
 *  so an address without records keeps the dialog's older wording. */
function RecordsNote({
  records,
  extraZones = 0,
  loading,
  error,
  withheld = false,
}: {
  records: string[];
  // Additional zones the host record is also published into; the row
  // carries only their ids, so they are counted rather than named.
  extraZones?: number;
  loading: boolean;
  error: unknown;
  /** The aliases were not read because the API refuses a tenant user. */
  withheld?: boolean;
}) {
  if (loading) return null;
  const unread = withheld ? (
    "This address's DNS aliases are not available to tenant users."
  ) : error ? (
    <ListReadError error={error} what="this address's DNS aliases" />
  ) : null;
  const refused = unread ? (
    <p className="mt-1 text-xs text-muted-foreground">
      {unread} Its records may still be removed with it.
    </p>
  ) : null;
  if (records.length === 0) return refused;
  const shown = records.slice(0, RECORDS_SHOWN);
  const more = records.length - shown.length;
  return (
    <>
      <p className="mt-1 text-xs">
        <span className="text-muted-foreground">DNS records: </span>
        {shown.map((r, i) => (
          <span key={r}>
            {i > 0 && ", "}
            <code className="break-all">{r}</code>
          </span>
        ))}
        {more > 0 && (
          <span className="text-muted-foreground"> and {more} more</span>
        )}
        {extraZones > 0 && (
          <span className="text-muted-foreground">
            {" "}
            (the host record also in {extraZones} additional zone
            {extraZones === 1 ? "" : "s"})
          </span>
        )}
      </p>
      {refused}
    </>
  );
}

/** Delete-an-allocated-IP flow: two choices in one modal — mark as orphan
 * (amber, reversible; DNS / DHCP cascades still happen but the IPAM row
 * stays so the address can be restored) or permanently delete (red, irreversible).
 * The two colors distinguish the tradeoff at a glance. */
export function DeleteOrOrphanModal({
  address,
  onOrphan,
  onPurge,
  onClose,
  isOrphanPending,
  isPurgePending,
  error,
}: {
  address: IPAddress;
  onOrphan: () => void;
  onPurge: () => void;
  onClose: () => void;
  isOrphanPending?: boolean;
  isPurgePending?: boolean;
  error?: string | null;
}) {
  // #3210 — name the host and the records the consequence touches. The
  // primary record is known from the row; aliases need a read, which may
  // fail or be refused without the dialog losing its choices.
  const host = rowHost(address);
  const hasAliases = address.alias_count !== 0;
  const tenantUser = useTenantUser();
  const aliasesQ = useQuery({
    queryKey: ["address-aliases", address.id],
    queryFn: () => ipamApi.listAliases(address.id),
    enabled: hasAliases && !tenantUser,
    retry: false,
  });
  const records: string[] = [];
  // A delete retracts every record IPAM published for the row: the host
  // record, its PTR, any copy in an additional zone, and the aliases.
  const published = !!address.dns_record_id && !!host;
  if (published) {
    records.push(`${host} ${address.address.includes(":") ? "AAAA" : "A"}`);
  }
  const ptr = reversePointerName(address.address);
  if (published && address.reverse_zone_id && ptr) {
    records.push(`${ptr} PTR`);
  }
  for (const a of aliasesQ.data ?? []) {
    records.push(`${(a.fqdn || a.name).replace(/\.$/, "")} ${a.record_type}`);
  }
  const extraZones = published ? (address.extra_zone_ids?.length ?? 0) : 0;
  const recordsNote = (
    <RecordsNote
      records={records}
      extraZones={extraZones}
      loading={hasAliases && aliasesQ.isLoading}
      error={hasAliases ? aliasesQ.error : null}
      withheld={hasAliases && tenantUser}
    />
  );
  return (
    <DeleteChoiceModal
      title="Delete IP Address"
      intro={
        <>
          What should happen to{" "}
          <span className="font-mono font-medium">{address.address}</span>
          {host && (
            <>
              {" "}
              (<span className="break-all font-mono font-medium">{host}</span>)
            </>
          )}
          ?
        </>
      }
      softHeading="Mark as Orphan (reversible)"
      softBody={
        <>
          The row is kept but marked <code>orphan</code>, greyed out in the
          list, and excluded from next-free allocation. DNS and DHCP cascades
          still run: its DNS records and aliases leave the zone. You can restore
          or permanently delete it later from the orphans view; restoring it
          publishes its DNS records and aliases again.
        </>
      }
      softExtra={recordsNote}
      softButtonLabel="Mark as Orphan"
      permanentBody={`The IPAM row is removed immediately. ${cascadeList("ip_address")} tied to this IP are also deleted. There's no undo — skip the orphan state entirely.`}
      permanentExtra={recordsNote}
      onSoft={onOrphan}
      onPermanent={onPurge}
      onClose={onClose}
      isSoftPending={isOrphanPending}
      isPermanentPending={isPurgePending}
      error={error}
    />
  );
}

/** Two-step destruction modal: step 1 confirms intent, step 2 requires checkbox. */
/** IPAM's two-step delete confirm. Every caller deletes into Trash — the
 *  tree's Delete… on a block or a subnet, and the block and space views'
 *  bulk deletes — so its last step says what can be restored and until when
 *  (#1398). An IP address purge, the one IPAM delete for good, has its own
 *  dialogs. */
export function ConfirmDestroyModal({
  title,
  description,
  checkLabel,
  onConfirm,
  onClose,
  isPending,
  error,
  notice,
}: {
  title: string;
  description: string;
  checkLabel: string;
  onConfirm: () => void;
  onClose: () => void;
  isPending?: boolean;
  error?: string | null;
  // Non-error feedback shown in a neutral box — used for the #62
  // two-person approval queue "Submitted for approval" message, where
  // the delete returned 202 instead of executing.
  // While it is set the dialog offers Close and no longer offers to delete.
  notice?: string | null;
}) {
  const [step, setStep] = useState<1 | 2>(1);
  const [checked, setChecked] = useState(false);

  if (step === 1) {
    return (
      <Modal title={title} onClose={onClose}>
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">{description}</p>
          {error && (
            <div
              role="alert"
              className="max-h-48 overflow-auto whitespace-pre-line rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs text-destructive"
            >
              {error}
            </div>
          )}
          {notice && (
            <div
              role="status"
              className="max-h-48 overflow-auto whitespace-pre-line rounded-md border border-blue-500/40 bg-blue-500/5 px-3 py-2 text-xs text-blue-600 dark:text-blue-400"
            >
              {notice}
            </div>
          )}
          <div className="flex justify-end gap-2">
            <button
              onClick={onClose}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              Cancel
            </button>
            <button
              onClick={() => setStep(2)}
              className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90"
            >
              Continue
            </button>
          </div>
        </div>
      </Modal>
    );
  }

  return (
    <Modal title="Move to Trash" onClose={onClose}>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">{description}</p>
        <p className="text-sm text-muted-foreground">
          Deleted objects go to Trash: a superadmin can restore them from
          Administration → Trash within 30 days, after which the nightly purge
          deletes them for good.
        </p>
        <label className="flex cursor-pointer items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5"
            checked={checked}
            onChange={() => setChecked(!checked)}
          />
          {checkLabel}
        </label>
        {error && (
          <div
            role="alert"
            className="max-h-48 overflow-auto whitespace-pre-line rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs text-destructive"
          >
            {error}
          </div>
        )}
        {notice && (
          <div
            role="status"
            className="max-h-48 overflow-auto whitespace-pre-line rounded-md border border-blue-500/40 bg-blue-500/5 px-3 py-2 text-xs text-blue-600 dark:text-blue-400"
          >
            {notice}
          </div>
        )}
        <div className="flex justify-end gap-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            {notice ? "Close" : "Cancel"}
          </button>
          <button
            onClick={onConfirm}
            // Once the approval queue has taken the request (#1915), sending
            // it again would file a second change request for the same delete.
            disabled={!checked || isPending || !!notice}
            className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
          >
            {isPending ? "Deleting…" : "Move to Trash"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ─── What a bulk delete names ───────────────────────────────────────────────

const NAMED_IN_CONFIRM = 5;

/** The networks behind a selection's ``subnet:<id>`` / ``block:<id>`` keys. */
function networksByKey(
  subnets: Subnet[],
  blocks: IPBlock[],
): Map<string, string> {
  return new Map([
    ...subnets.map((s) => [`subnet:${s.id}`, s.network] as const),
    ...blocks.map((b) => [`block:${b.id}`, b.network] as const),
  ]);
}

/** The sentence of a bulk delete confirmation that names what goes (#6622). */
function namedSentence(keys: string[], networks: Map<string, string>): string {
  const named = keys
    .map((k) => networks.get(k))
    .filter((n): n is string => !!n)
    .slice(0, NAMED_IN_CONFIRM);
  if (named.length === 0) return "";
  const more = keys.length - named.length;
  return ` Selected: ${named.join(", ")}${more > 0 ? ` and ${more} more` : ""}.`;
}

// ─── VRF / BGP badges in the space detail header ────────────────────────────

/** Resolves ``space.vrf_id`` against the VRF list (cached) and renders the
 * linked VRF's name + RD + RTs as badges. Falls back to the legacy freeform
 * ``vrf_name`` / ``route_distinguisher`` / ``route_targets`` columns only for
 * a space with no ``vrf_id`` (rows created before issue #86 phase 1). */
export function SpaceVrfBadges({
  space,
  onEdit,
}: {
  space: IPSpace;
  /** Omitted for a caller who cannot edit the space (#1155): the "Edit
   *  Space to add" hint is then left out rather than pointing at a form
   *  that ends in "Permission denied". */
  onEdit?: () => void;
}) {
  // The VRF routes take read on 'vrf'. Without it the list is not asked,
  // and a space linked to a VRF says so rather than "not configured"
  // (#2704).
  const vrfPerms = usePermissions();
  // Refused to every tenant user, whatever their roles (#6027).
  const tenantRefusal = useTenantRefusal();
  const canReadVrf = !tenantRefusal && vrfPerms.can("read", "vrf");
  const { data: vrfs } = useQuery({
    queryKey: ["vrfs-picker"],
    queryFn: () => vrfsApi.list(),
    staleTime: 60_000,
    enabled: canReadVrf,
  });
  const vrfHidden = !!space.vrf_id && !canReadVrf;
  const linkedVrf = space.vrf_id
    ? (vrfs ?? []).find((v) => v.id === space.vrf_id)
    : null;

  // The freeform columns are the pre-#86 values and nothing updates them
  // when the space is relinked, so they are read only for a space with no
  // VRF link (#5398). A linked space whose VRF is unreadable shows the
  // "linked, not shown" chip and no old name / RD / targets.
  const legacy = !space.vrf_id;
  const vrfName = linkedVrf?.name ?? (legacy ? space.vrf_name : null) ?? null;
  const rd =
    linkedVrf?.route_distinguisher ??
    (legacy ? space.route_distinguisher : null) ??
    null;
  const importTargets = linkedVrf?.import_targets ?? null;
  const exportTargets = linkedVrf?.export_targets ?? null;
  const legacyTargets = legacy ? (space.route_targets ?? null) : null;

  const hasAny =
    vrfName ||
    vrfHidden ||
    rd ||
    space.asn_id ||
    (importTargets && importTargets.length > 0) ||
    (exportTargets && exportTargets.length > 0) ||
    (legacyTargets && legacyTargets.length > 0);

  if (!hasAny) {
    return (
      <p className="mt-1 text-xs text-muted-foreground/50">
        VRF / BGP — not configured{" "}
        {onEdit && (
          <button
            type="button"
            onClick={onEdit}
            className="underline hover:text-muted-foreground"
          >
            (Edit Space to add)
          </button>
        )}
      </p>
    );
  }

  return (
    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
      {vrfHidden && !vrfName && (
        <span
          className="rounded border px-1.5 py-0.5"
          title={
            tenantRefusal ??
            vrfPerms.unanswered ??
            "This space is linked to a VRF you may not read (vrf)"
          }
        >
          VRF: linked, not shown
        </span>
      )}
      {vrfName && (
        <span className="rounded border px-1.5 py-0.5 font-mono">
          VRF: {vrfName}
          {!linkedVrf && space.vrf_name ? " (legacy)" : ""}
        </span>
      )}
      {rd && (
        <span className="rounded border px-1.5 py-0.5 font-mono">RD: {rd}</span>
      )}
      {importTargets && importTargets.length > 0 && (
        <span className="rounded border px-1.5 py-0.5 font-mono">
          import: {importTargets.join(", ")}
        </span>
      )}
      {exportTargets && exportTargets.length > 0 && (
        <span className="rounded border px-1.5 py-0.5 font-mono">
          export: {exportTargets.join(", ")}
        </span>
      )}
      {legacyTargets && legacyTargets.length > 0 && (
        <span className="rounded border border-amber-500/40 bg-amber-500/5 px-1.5 py-0.5 font-mono text-amber-700 dark:text-amber-400">
          RT (legacy): {legacyTargets.join(", ")}
        </span>
      )}
      {space.asn_id && <SpaceAsnBadge asnId={space.asn_id} />}
    </div>
  );
}

function SpaceAsnBadge({ asnId }: { asnId: string }) {
  const perms = usePermissions();
  const tenantRefusal = useTenantRefusal();
  const canRead = !tenantRefusal && perms.can("read", "manage_asns");
  const { data } = useQuery({
    queryKey: ["asns-picker"],
    queryFn: () => asnsApi.list({ limit: 500 }),
    staleTime: 60_000,
    enabled: canRead,
  });
  if (!canRead) {
    return (
      <span
        className="rounded border px-1.5 py-0.5"
        title={
          tenantRefusal ??
          perms.unanswered ??
          "This space names an ASN you may not read (manage_asns)"
        }
      >
        ASN: linked, not shown
      </span>
    );
  }
  const asn = (data?.items ?? []).find((a) => a.id === asnId);
  if (!asn) return null;
  return (
    <span className="rounded border px-1.5 py-0.5 font-mono">
      AS{asn.number}
      {asn.name ? ` — ${asn.name}` : ""}
    </span>
  );
}

// ─── Edit IP Space Modal (name/description + delete trigger) ─────────────────

type EditSpaceModalProps = {
  space: IPSpace;
  onClose: () => void;
  onDeleted: () => void;
};

// Reads the space fresh on open (#3075): the panel holds the space as it was
// when clicked, and the form is seeded once from it.
/** Every effective-DNS read a space / block / subnet save can change. */
function invalidateEffectiveDns(qc: QueryClient) {
  for (const k of [
    "effective-dns-subnet",
    "effective-dns-block",
    "effective-dns-space",
  ])
    qc.invalidateQueries({ queryKey: [k] });
}

export function EditSpaceModal(props: EditSpaceModalProps) {
  const fresh = useFreshRow<IPSpace>(props.space, () =>
    ipamApi.getSpace(props.space.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit IP Space"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready || !fresh.row) return null;
  return <EditSpaceModalForm {...props} space={fresh.row} />;
}

function EditSpaceModalForm({
  space,
  onClose,
  onDeleted,
}: EditSpaceModalProps) {
  // The dialog opens for a holder of write on this one space, but the server
  // asks delete over every IP space (no id), so a grant on one space is not enough.
  const own = useOwnershipModules();
  const { can } = usePermissions();
  const canDeleteSpace = can("delete", "ip_space");
  const canReadVrfs = can("read", "vrf");
  const tenantUser = useTenantUser();
  const qc = useQueryClient();
  const [name, setName] = useState(space.name);
  const [description, setDescription] = useState(space.description ?? "");
  const [color, setColor] = useState<string | null>(space.color ?? null);
  const [deleteStep, setDeleteStep] = useState<0 | 1 | 2>(0);
  const [deleteChecked, setDeleteChecked] = useState(false);

  // DNS state — space is the top-level source; no inherit toggle needed
  const [dnsGroupIds, setDnsGroupIds] = useState<string[]>(
    space.dns_group_ids ?? [],
  );
  const [dnsZoneId, setDnsZoneId] = useState<string | null>(
    space.dns_zone_id ?? null,
  );
  const [dnsAdditionalZoneIds, setDnsAdditionalZoneIds] = useState<string[]>(
    space.dns_additional_zone_ids ?? [],
  );
  const [dhcpServerGroupId, setDhcpServerGroupId] = useState<string | null>(
    space.dhcp_server_group_id ?? null,
  );
  // VRF / BGP annotation — pure metadata, no semantic effect on
  // address allocation. Lives on its own tab now so operators who
  // don't run multiple VRFs can ignore it without scrolling past it.
  // Legacy freeform values (vrf_name / RD / RTs) are migrated forward
  // to first-class VRF entities — see issue #86 phase 1; the picker
  // below points at one.
  const [vrfId, setVrfId] = useState<string | null>(space.vrf_id ?? null);
  const [asnId, setAsnId] = useState<string | null>(space.asn_id ?? null);
  const [customerId, setCustomerId] = useState<string | null>(
    space.customer_id ?? null,
  );
  // Fragile-device probe suppression (issue #722). Set at the space
  // level it covers every block and subnet underneath, which is the
  // shape a hospital or plant with a whole clinical/OT routing domain
  // actually wants.
  const [tagRows, setTagRows] = useState<TagRow[]>(() =>
    tagRowsFromRecord(space.tags),
  );
  const [doNotProbe, setDoNotProbe] = useState(space.do_not_probe ?? false);
  const [doNotProbeReason, setDoNotProbeReason] = useState(
    space.do_not_probe_reason ?? "",
  );
  const dhcpOn = useModuleOn("core.dhcp");
  // #2135 — the DNS tab is hidden while core.dns is off; a tab left
  // selected (the default, for a space) falls back to one that exists.
  const dnsOn = useModuleOn("core.dns");
  const [tabChoice, setTab] = useState<
    "dns" | "dhcp" | "networking" | "danger"
  >("dns");
  const tab =
    tabChoice === "dns" && !dnsOn
      ? dhcpOn
        ? "dhcp"
        : "networking"
      : tabChoice;

  const saveMutation = useMutation({
    mutationFn: async () => {
      const now = {
        name,
        description,
        color,
        dns_group_ids: dnsGroupIds,
        dns_zone_id: dnsZoneId,
        dns_additional_zone_ids: dnsAdditionalZoneIds,
        dhcp_server_group_id: dhcpServerGroupId,
        vrf_id: vrfId,
        asn_id: asnId,
        customer_id: customerId,
        tags: tagRowsToRecord(tagRows),
        do_not_probe: doNotProbe,
        do_not_probe_reason: doNotProbeReason,
      };
      // Send only what changed (#3075), so a Save that touches nothing leaves
      // the space as it is.
      const diff = changedFields(
        {
          name: space.name,
          description: space.description ?? "",
          color: space.color ?? null,
          dns_group_ids: space.dns_group_ids ?? [],
          dns_zone_id: space.dns_zone_id ?? null,
          dns_additional_zone_ids: space.dns_additional_zone_ids ?? [],
          dhcp_server_group_id: space.dhcp_server_group_id ?? null,
          vrf_id: space.vrf_id ?? null,
          asn_id: space.asn_id ?? null,
          customer_id: space.customer_id ?? null,
          tags: space.tags ?? {},
          do_not_probe: space.do_not_probe ?? false,
          do_not_probe_reason: space.do_not_probe_reason ?? "",
        },
        now,
      );
      // The API replaces the whole tag map it is sent: apply only the tags
      // this dialog changed onto what is stored now (#5084).
      await mergeMapsIntoDiff(
        diff,
        {
          tags: space.tags ?? {},
          dns_additional_zone_ids: space.dns_additional_zone_ids ?? [],
        },
        now,
        () => ipamApi.getSpace(space.id),
        ["dns_additional_zone_ids"],
      );
      if (Object.keys(diff).length === 0) return space;
      return ipamApi.updateSpace(space.id, diff);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["spaces"] });
      // A space's DNS settings reach every block and subnet below it (#3368).
      invalidateEffectiveDns(qc);
      onClose();
    },
    // #516 — surface save failures (403/409/etc.) instead of leaving the
    // modal open with zero feedback.
    onError: (err: unknown) => {
      setSaveError(formatApiError(err, "Failed to save IP space."));
    },
  });
  const [saveError, setSaveError] = useState<string | null>(null);

  const [deleteError, setDeleteError] = useState<string | null>(null);
  // Queued for approval (#62) is not an error — neutral box (#1915).
  const [deleteNotice, setDeleteNotice] = useState<string | null>(null);
  const deleteMutation = useMutation({
    mutationFn: () => ipamApi.deleteSpace(space.id),
    onSuccess: (resp) => {
      // Two-person approval (#62): a covered delete returns 202 with a
      // queued change-request instead of deleting. Say so and leave the
      // space in place (#1915).
      if (handleApprovalQueued(resp)) {
        setDeleteNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      qc.invalidateQueries({ queryKey: ["spaces"] });
      onDeleted();
    },
    onError: (err: unknown) => {
      setDeleteError(formatApiError(err, "Failed to delete IP space."));
    },
  });

  // ── Delete step 1: first confirm ──
  if (deleteStep === 1) {
    return (
      <Modal title="Delete IP Space" onClose={() => setDeleteStep(0)}>
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">
            Are you sure you want to delete{" "}
            <strong className="text-foreground">{space.name}</strong>? It moves
            to Trash with every block and subnet inside it.
          </p>
          <div className="flex justify-end gap-2">
            <button
              onClick={() => setDeleteStep(0)}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              Cancel
            </button>
            <button
              onClick={() => setDeleteStep(2)}
              className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90"
            >
              Continue
            </button>
          </div>
        </div>
      </Modal>
    );
  }

  // ── Delete step 2: final confirm with checkbox ──
  if (deleteStep === 2) {
    return (
      <Modal
        title="Move to Trash"
        onClose={() => {
          setDeleteStep(0);
          setDeleteNotice(null);
        }}
      >
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">
            <strong className="text-foreground">{space.name}</strong>, with
            every block and subnet inside it, will be moved to Trash. A
            superadmin can restore them together within 30 days from
            Administration → Trash; after that the nightly purge deletes them
            for good.
          </p>
          <label className="flex cursor-pointer items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={deleteChecked}
              onChange={(e) => setDeleteChecked(e.target.checked)}
            />
            I understand {space.name} and everything inside it will be moved to
            Trash.
          </label>
          {deleteError && (
            <FormError className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2">
              {deleteError}
            </FormError>
          )}
          {deleteNotice && (
            <div
              role="status"
              className="rounded-md border border-blue-500/40 bg-blue-500/5 px-3 py-2 text-xs text-blue-600 dark:text-blue-400"
            >
              {deleteNotice}
            </div>
          )}
          <div className="flex justify-end gap-2">
            <button
              onClick={() => {
                setDeleteStep(0);
                setDeleteNotice(null);
              }}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              {deleteNotice ? "Close" : "Cancel"}
            </button>
            <button
              onClick={() => {
                setDeleteError(null);
                deleteMutation.mutate();
              }}
              disabled={
                !deleteChecked || deleteMutation.isPending || !!deleteNotice
              }
              className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
            >
              {deleteMutation.isPending ? "Deleting…" : "Move to Trash"}
            </button>
          </div>
        </div>
      </Modal>
    );
  }

  // ── Normal edit view ──
  return (
    <Modal title="Edit IP Space" onClose={onClose} wide>
      {/* Identity fields stay pinned above the tab strip so the operator
          always sees what they're working on as they click through DNS /
          DHCP / Networking / Danger-zone tabs. */}
      <div className="space-y-3 pb-4">
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoFocus
          />
        </Field>
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional"
          />
        </Field>
        <Field label="Color">
          <SwatchPicker value={color} onChange={setColor} />
        </Field>
        <TagsField rows={tagRows} onChange={setTagRows} />
      </div>

      <ModalTabs
        tabs={[
          ...(dnsOn ? [{ key: "dns" as const, label: "DNS" }] : []),
          ...(dhcpOn ? [{ key: "dhcp" as const, label: "DHCP" }] : []),
          { key: "networking", label: "Networking" },
          { key: "danger", label: "Danger zone" },
        ]}
        active={tab}
        onChange={setTab}
      />

      {tab === "dns" && (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">
            DNS settings here cascade down to every block and subnet that keeps{" "}
            <code>dns_inherit_settings</code> enabled (the default).
          </p>
          <DnsSettingsSection
            inherit={false}
            hideInheritToggle
            groupIds={dnsGroupIds}
            zoneId={dnsZoneId}
            additionalZoneIds={dnsAdditionalZoneIds}
            onInheritChange={() => {}}
            onGroupIdsChange={setDnsGroupIds}
            onZoneIdChange={setDnsZoneId}
            onAdditionalZoneIdsChange={setDnsAdditionalZoneIds}
          />
        </div>
      )}

      {tab === "dhcp" && (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">
            DHCP server group here cascades down to scopes carved out from
            blocks / subnets that inherit.
          </p>
          <DhcpSettingsSection
            inherit={false}
            hideInheritToggle
            serverGroupId={dhcpServerGroupId}
            onInheritChange={() => {}}
            onServerGroupIdChange={setDhcpServerGroupId}
          />
        </div>
      )}

      {tab === "networking" && (
        <div className="space-y-4">
          <p className="text-xs text-muted-foreground">
            Pure annotation — address allocation does not consult these fields.
            Different VRFs with overlapping IPs already work via separate
            IPSpace rows.
          </p>
          <Field label="VRF">
            <VrfPicker className={inputCls} value={vrfId} onChange={setVrfId} />
            {/* The VRFs page reads the same list the picker may not (#3451). */}
            {canReadVrfs && !tenantUser && (
              <p className="mt-1 text-[11px] text-muted-foreground">
                Manage VRFs (RD + import / export RTs) under{" "}
                <a
                  href="/network/vrfs"
                  className="underline hover:text-foreground"
                >
                  Network → VRFs
                </a>
                .
              </p>
            )}
            {space.vrf_name && !vrfId && (
              <p className="mt-1 text-[11px] text-amber-600 dark:text-amber-400">
                Legacy freeform VRF: <code>{space.vrf_name}</code>
                {space.route_distinguisher
                  ? ` (RD ${space.route_distinguisher})`
                  : ""}{" "}
                — pick a first-class VRF above to migrate.
              </p>
            )}
          </Field>
          <Field label="Origin ASN (BGP)">
            <AsnPicker className={inputCls} value={asnId} onChange={setAsnId} />
          </Field>
          {own.customer && (
            <Field label="Customer" hint="Logical owner of this space.">
              <CustomerPicker
                className={inputCls}
                value={customerId}
                onChange={setCustomerId}
              />
            </Field>
          )}
          <div className="border-t pt-4">
            <DoNotProbeSection
              enabled={doNotProbe}
              reason={doNotProbeReason}
              onEnabledChange={setDoNotProbe}
              onReasonChange={setDoNotProbeReason}
            />
          </div>
        </div>
      )}

      {tab === "danger" && (
        <div className="space-y-3">
          <p className="text-sm text-muted-foreground">
            Deleting an IP space moves it to Trash with every block and subnet
            inside it. A superadmin can restore them together for 30 days.
            Purging it from Trash deletes them for good. The deletion is gated
            by a confirm in the next step.
          </p>
          <button
            onClick={() => setDeleteStep(1)}
            {...permissionGate(canDeleteSpace, NEEDS_SPACE_DELETE)}
            className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-1.5 text-sm text-destructive hover:bg-destructive/10 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Delete this IP space…
          </button>
        </div>
      )}

      {saveError && (
        <FormError className="mt-3 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2">
          {saveError}
        </FormError>
      )}
      <div className="mt-6 flex justify-end gap-2 border-t pt-3">
        <button
          onClick={onClose}
          className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
        >
          Cancel
        </button>
        <button
          onClick={() => {
            setSaveError(null);
            saveMutation.mutate();
          }}
          disabled={!name || saveMutation.isPending}
          className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
        >
          {saveMutation.isPending ? "Saving…" : "Save"}
        </button>
      </div>
    </Modal>
  );
}

// ─── Helpers: build a recursive block tree from a flat list ──────────────────

interface BlockNode {
  block: IPBlock;
  children: BlockNode[];
  subnets: Subnet[];
}

function buildBlockTree(
  blocks: IPBlock[],
  subnets: Subnet[],
  parentId: string | null,
): BlockNode[] {
  // At the top, also a block whose parent is not in the list: a person who may
  // read single blocks gets those and no others (#3039, #7324).
  const listed = parentId === null && new Set(blocks.map((b) => b.id));
  return blocks
    .filter((b) =>
      listed
        ? b.parent_block_id === null || !listed.has(b.parent_block_id)
        : b.parent_block_id === parentId,
    )
    .map((b) => ({
      block: b,
      children: buildBlockTree(blocks, subnets, b.id),
      subnets: subnets
        .filter((s) => s.block_id === b.id)
        .slice()
        .sort((x, y) => compareNetwork(String(x.network), String(y.network))),
    }))
    .sort((a, b) =>
      compareNetwork(String(a.block.network), String(b.block.network)),
    );
}

/**
 * Merge a node's child blocks and direct subnets into a single list
 * sorted by network address. Keeps the tree reading in sequential
 * order — a supernet block with subnets nested inside it lands next
 * to its IP-adjacent peers rather than being bucketed to the top or
 * bottom of the sibling list.
 */
type TreeItem =
  | { kind: "block"; node: BlockNode; key: string }
  | { kind: "subnet"; subnet: Subnet; key: string };

function sortedTreeItems(node: BlockNode): TreeItem[] {
  const items: TreeItem[] = [
    ...node.children.map(
      (c): TreeItem => ({
        kind: "block",
        node: c,
        key: String(c.block.network),
      }),
    ),
    ...node.subnets.map(
      (s): TreeItem => ({
        kind: "subnet",
        subnet: s,
        key: String(s.network),
      }),
    ),
  ];
  items.sort((a, b) => compareNetwork(a.key, b.key));
  return items;
}

// Flatten blocks into an indented label list for dropdowns
function flattenBlocks(
  nodes: BlockNode[],
  depth = 0,
): { id: string; label: string }[] {
  return nodes.flatMap(({ block, children }) => {
    const n = realBlockName(block.name);
    return [
      {
        id: block.id,
        label: `${"  ".repeat(depth)}${block.network}${n ? ` — ${n}` : ""}`,
      },
      ...flattenBlocks(children, depth + 1),
    ];
  });
}

// ─── Create Block Modal ───────────────────────────────────────────────────────

export function CreateBlockModal({
  spaceId,
  defaultParentBlockId,
  onClose,
}: {
  spaceId: string;
  defaultParentBlockId?: string;
  onClose: () => void;
}) {
  const own = useOwnershipModules();
  const qc = useQueryClient();
  const [network, setNetwork] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [parentBlockId, setParentBlockId] = useState(
    defaultParentBlockId ?? "",
  );
  const [customFields, setCustomFields] = useState<Record<string, unknown>>({});
  const [error, setError] = useState<string | null>(null);

  // DNS state
  const [dnsInherit, setDnsInherit] = useState(true);
  const [dnsGroupIds, setDnsGroupIds] = useState<string[]>([]);
  const [dnsZoneId, setDnsZoneId] = useState<string | null>(null);
  const [dnsAdditionalZoneIds, setDnsAdditionalZoneIds] = useState<string[]>(
    [],
  );
  // DHCP state
  const [dhcpInherit, setDhcpInherit] = useState(true);
  const [dhcpServerGroupId, setDhcpServerGroupId] = useState<string | null>(
    null,
  );
  const [asnId, setAsnId] = useState<string | null>(null);
  const [vrfId, setVrfId] = useState<string | null>(null);
  const [customerId, setCustomerId] = useState<string | null>(null);
  const [siteId, setSiteId] = useState<string | null>(null);
  // Optional template pre-fill (issue #26).
  const [templateId, setTemplateId] = useState<string>("");
  const [tagRows, setTagRows] = useState<TagRow[]>([]);
  const dhcpOn = useModuleOn("core.dhcp");
  // #2135 — the DNS tab is hidden while core.dns is off; a tab left
  // selected (the default, for a space) falls back to one that exists.
  const dnsOn = useModuleOn("core.dns");
  const [tabChoice, setTab] = useState<
    "general" | "dns" | "dhcp" | "networking"
  >("general");
  const tab = tabChoice === "dns" && !dnsOn ? "general" : tabChoice;

  const { data: existingBlocks } = useQuery({
    queryKey: ["blocks", spaceId],
    queryFn: () => ipamApi.listBlocks(spaceId),
  });

  const tenantUser = useTenantUser();
  const {
    data: cfDefs = [],
    isFetching: cfDefsFetching,
    isError: cfDefsFailed,
    refetch: refetchCfDefs,
  } = useQuery({
    queryKey: ["custom-fields", "ip_block"],
    queryFn: () => customFieldsApi.list("ip_block"),
    enabled: !tenantUser,
    // Defaults are pre-filled and sent: re-read them on open, so a default
    // another client changed is not sent as it was (#4308).
    staleTime: 0,
    refetchOnMount: "always",
  });
  // Values inherited from the parent block chain count towards a Required
  // field (#2478).
  const {
    data: parentFields,
    isFetching: parentFieldsFetching,
    isError: parentFieldsFailed,
    refetch: refetchParentFields,
  } = useQuery({
    queryKey: ["block-effective-fields", parentBlockId],
    queryFn: () => ipamApi.effectiveBlockFields(parentBlockId),
    enabled: !!parentBlockId,
    // Re-read on open: a save elsewhere changes inherited values (#4581).
    staleTime: 0,
    refetchOnMount: "always",
  });
  const cfInherited = parentFields?.custom_fields ?? {};
  // Create waits for both reads (#5082); one that failed leaves no basis for
  // the defaults, so the request then sends only what was typed.
  const cfPending = cfDefsFetching || parentFieldsFetching;
  const cfFailed = cfDefsFailed || parentFieldsFailed;
  // A tenant user's definitions read is refused; the section says so (#6027).
  // What the Custom Fields section shows, defaults included, is what the
  // request sends (#1303); a value the block chain gives wins over the
  // default and is left to inherit (#4556).
  const shownCustomFields = cfFailed
    ? customFields
    : withCustomFieldDefaults(cfDefs, customFields, cfInherited);

  // Re-read on open, and hold the picker until it answers: applying a
  // template copies its DHCP group and tags into the form, and another client
  // may have changed it since a cached list was taken (#4308, as #4029).
  const { data: blockTemplates, isFetching: blockTemplatesFetching } = useQuery(
    {
      queryKey: ["ipam-templates", "block"],
      queryFn: () => ipamApi.listTemplates({ applies_to: "block" }),
      enabled: !tenantUser,
      staleTime: 0,
      refetchOnMount: "always",
    },
  );

  // #1304 — as in New Subnet. This dialog has no DDNS fields and sends
  // none, so the API applies a block template's DDNS itself.
  function applyTemplate(id: string) {
    setTemplateId(id);
    const tpl = blockTemplates?.find((t) => t.id === id);
    if (!tpl) return;
    const v = templateFormValues(tpl);
    if (v.customFields) {
      setCustomFields((prev) => ({ ...prev, ...v.customFields }));
    }
    setTagRows((prev) => withTemplateTagRows(prev, v.tags));
    if (v.dns) {
      setDnsInherit(false);
      setDnsGroupIds(v.dns.groupIds);
      setDnsZoneId(v.dns.zoneId);
      setDnsAdditionalZoneIds(v.dns.additionalZoneIds);
    }
    if (v.dhcpGroupId) {
      setDhcpInherit(false);
      setDhcpServerGroupId(v.dhcpGroupId);
    }
  }

  const flatBlocks = existingBlocks
    ? flattenBlocks(buildBlockTree(existingBlocks, [], null))
    : [];

  const mutation = useMutation({
    mutationFn: () => {
      assertBoxesComplete();
      return ipamApi.createBlock({
        space_id: spaceId,
        network,
        name: name || undefined,
        description: description || undefined,
        parent_block_id: parentBlockId || undefined,
        custom_fields: shownCustomFields,
        // As in New Subnet: omitted when empty with no template, so the API's
        // own defaults still apply.
        ...(templateId || Object.keys(tagRowsToRecord(tagRows)).length > 0
          ? { tags: tagRowsToRecord(tagRows) }
          : {}),
        dns_inherit_settings: dnsInherit,
        ...(dnsInherit
          ? {}
          : {
              dns_group_ids: dnsGroupIds,
              dns_zone_id: dnsZoneId,
              dns_additional_zone_ids: dnsAdditionalZoneIds,
            }),
        dhcp_inherit_settings: dhcpInherit,
        ...(dhcpInherit ? {} : { dhcp_server_group_id: dhcpServerGroupId }),
        asn_id: asnId,
        vrf_id: vrfId,
        customer_id: customerId,
        site_id: siteId,
        ...(templateId ? { template_id: templateId } : {}),
      });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["blocks", spaceId] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      onClose();
    },
    onError: (err: unknown) => {
      setError(formatApiError(err, "Failed to create block"));
    },
  });

  return (
    <Modal title="New IP Block" onClose={onClose} wide>
      {/* Identity fields stay pinned above the tab strip. CIDR /
          name / description anchor the operator's context as they
          click through DNS / DHCP / Networking. */}
      <div className="space-y-3 pb-4">
        <Field label="Network (CIDR)">
          <input
            className={inputCls}
            value={network}
            onChange={(e) => {
              setNetwork(e.target.value);
              setError(null);
            }}
            placeholder="e.g. 10.0.0.0/8 or 2001:db8::/32"
            autoFocus
          />
        </Field>
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Optional"
          />
        </Field>
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional"
          />
        </Field>
      </div>

      <ModalTabs
        tabs={[
          { key: "general", label: "General" },
          ...(dnsOn ? [{ key: "dns" as const, label: "DNS" }] : []),
          ...(dhcpOn ? [{ key: "dhcp" as const, label: "DHCP" }] : []),
          { key: "networking", label: "Networking" },
        ]}
        active={tab}
        onChange={setTab}
      />

      {tab === "general" && (
        <div className="space-y-3">
          {(blockTemplates ?? []).length > 0 && (
            <Field label="Apply template (optional)">
              <select
                className={inputCls}
                value={templateId}
                disabled={blockTemplatesFetching}
                onChange={(e) => applyTemplate(e.target.value)}
              >
                <option value="">— none —</option>
                {(blockTemplates ?? []).map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                    {t.description ? ` — ${t.description}` : ""}
                  </option>
                ))}
              </select>
              {templateId && (
                <p className="mt-1 text-xs text-muted-foreground">
                  The template's custom fields and its DNS and DHCP settings are
                  filled in on these tabs; change any of them before you create.
                  Its tags are added to the Tags field, its DDNS settings are
                  added to the new block, and children defined in the template
                  are carved automatically.
                </p>
              )}
            </Field>
          )}
          {flatBlocks.length > 0 && (
            <Field label="Parent Block (optional)">
              <select
                className={inputCls}
                value={parentBlockId}
                onChange={(e) => setParentBlockId(e.target.value)}
              >
                <option value="">— None (top-level) —</option>
                {flatBlocks.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.label}
                  </option>
                ))}
              </select>
            </Field>
          )}
          <CustomFieldsSection
            definitions={cfDefs}
            values={shownCustomFields}
            onChange={(k, v) =>
              setCustomFields((prev) => ({ ...prev, [k]: v }))
            }
            inherited={cfInherited}
          />
          <TagsField
            rows={tagRows}
            onChange={setTagRows}
            inherited={inheritedTagsFrom(
              parentFields,
              null,
              existingBlocks ?? [],
              [],
            )}
          />
        </div>
      )}

      {tab === "dns" && (
        <DnsSettingsSection
          inherit={dnsInherit}
          groupIds={dnsGroupIds}
          zoneId={dnsZoneId}
          additionalZoneIds={dnsAdditionalZoneIds}
          onInheritChange={setDnsInherit}
          onGroupIdsChange={setDnsGroupIds}
          onZoneIdChange={setDnsZoneId}
          onAdditionalZoneIdsChange={setDnsAdditionalZoneIds}
          parentBlockId={parentBlockId || null}
          fallbackSpaceId={!parentBlockId ? spaceId : null}
        />
      )}

      {tab === "dhcp" && (
        <DhcpSettingsSection
          inherit={dhcpInherit}
          serverGroupId={dhcpServerGroupId}
          onInheritChange={setDhcpInherit}
          onServerGroupIdChange={setDhcpServerGroupId}
          parentBlockId={parentBlockId || null}
          fallbackSpaceId={!parentBlockId ? spaceId : null}
        />
      )}

      {tab === "networking" && (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">
            Pin a different VRF than the parent space when this block lives in a
            separate routing context (e.g. hub-and-spoke fabrics). Leave blank
            to inherit. Pure annotation — address allocation does not consult
            these fields.
          </p>
          <Field label="VRF">
            <VrfPicker className={inputCls} value={vrfId} onChange={setVrfId} />
          </Field>
          <Field label="Origin ASN (BGP)">
            <AsnPicker className={inputCls} value={asnId} onChange={setAsnId} />
          </Field>
          {own.customer && (
            <Field label="Customer" hint="Logical owner of this block.">
              <CustomerPicker
                className={inputCls}
                value={customerId}
                onChange={setCustomerId}
              />
            </Field>
          )}
          {own.site && (
            <Field label="Site" hint="Physical location of this block.">
              <SitePicker
                className={inputCls}
                value={siteId}
                onChange={setSiteId}
              />
            </Field>
          )}
        </div>
      )}

      <FormError className="mt-3">{error}</FormError>
      {cfFailed && !cfPending && !tenantUser && (
        <p
          role="alert"
          className="mt-3 text-xs text-amber-600 dark:text-amber-400"
        >
          Custom field defaults could not be loaded, so Create sends only the
          values typed here.{" "}
          <button
            type="button"
            className="underline"
            onClick={() => {
              void refetchCfDefs();
              void refetchParentFields();
            }}
          >
            Retry
          </button>
        </p>
      )}
      <div className="mt-6 flex justify-end gap-2 border-t pt-3">
        <button
          onClick={onClose}
          className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
        >
          Cancel
        </button>
        <button
          onClick={() => {
            setError(null);
            const missing = missingRequiredCustomFields(
              cfDefs,
              shownCustomFields,
              cfInherited,
            );
            if (missing.length > 0) {
              setError(requiredFieldsMessage(missing));
              return;
            }
            mutation.mutate();
          }}
          // Held until the custom-field reads answer (#5082), as New Subnet.
          disabled={!network || mutation.isPending || cfPending}
          title={
            cfPending ? "Waiting for the custom fields to load" : undefined
          }
          className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
        >
          {mutation.isPending ? "Creating…" : "Create Block"}
        </button>
      </div>
    </Modal>
  );
}

// ─── Edit Block Modal ─────────────────────────────────────────────────────────

type EditBlockModalProps = {
  block: IPBlock;
  onClose: (updated?: IPBlock) => void;
  onDeleted?: () => void;
};

// Reads the block fresh on open (#3091): the block panel holds the block as it
// was when selected (and the tree's copy comes from a cached list), and the
// form is seeded once from it.
export function EditBlockModal(props: EditBlockModalProps) {
  const fresh = useFreshRow<IPBlock>(props.block, () =>
    ipamApi.getBlock(props.block.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Block"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={() => props.onClose()}
      />
    );
  if (!fresh.ready || !fresh.row) return null;
  return <EditBlockModalForm {...props} block={fresh.row} />;
}

function EditBlockModalForm({
  block,
  onClose,
  onDeleted,
}: EditBlockModalProps) {
  // The dialog opens for a holder of write on this one block, but the server
  // asks delete over every IP block (no id), so a grant on one block is not enough.
  const own = useOwnershipModules();
  const canDeleteBlock = usePermissions().can("delete", "ip_block");
  const qc = useQueryClient();
  const [name, setName] = useState(block.name ?? "");
  const [description, setDescription] = useState(block.description ?? "");
  const [customFields, setCustomFields] = useState<Record<string, unknown>>(
    (block.custom_fields as Record<string, unknown>) ?? {},
  );
  const [tagRows, setTagRows] = useState<TagRow[]>(() =>
    tagRowsFromRecord(block.tags),
  );
  const [error, setError] = useState<string | null>(null);
  const [deleteStep, setDeleteStep] = useState<0 | 1 | 2>(0);
  const [deleteChecked, setDeleteChecked] = useState(false);

  // DNS state — initialized from block
  const [dnsInherit, setDnsInherit] = useState(
    block.dns_inherit_settings ?? true,
  );
  const [dnsGroupIds, setDnsGroupIds] = useState<string[]>(
    block.dns_group_ids ?? [],
  );
  const [dnsZoneId, setDnsZoneId] = useState<string | null>(
    block.dns_zone_id ?? null,
  );
  const [dnsAdditionalZoneIds, setDnsAdditionalZoneIds] = useState<string[]>(
    block.dns_additional_zone_ids ?? [],
  );
  // DHCP state — initialized from block
  const [dhcpInherit, setDhcpInherit] = useState(
    block.dhcp_inherit_settings ?? true,
  );
  const [dhcpServerGroupId, setDhcpServerGroupId] = useState<string | null>(
    block.dhcp_server_group_id ?? null,
  );
  const [asnId, setAsnId] = useState<string | null>(block.asn_id ?? null);
  const [vrfId, setVrfId] = useState<string | null>(block.vrf_id ?? null);
  const [customerId, setCustomerId] = useState<string | null>(
    block.customer_id ?? null,
  );
  const [siteId, setSiteId] = useState<string | null>(block.site_id ?? null);
  // Fragile-device probe suppression (issue #722). Suppresses every
  // subnet under this block; a descendant cannot un-set it.
  const [doNotProbe, setDoNotProbe] = useState(block.do_not_probe ?? false);
  const [doNotProbeReason, setDoNotProbeReason] = useState(
    block.do_not_probe_reason ?? "",
  );
  const dhcpOn = useModuleOn("core.dhcp");
  // #2135 — the DNS tab is hidden while core.dns is off; a tab left
  // selected (the default, for a space) falls back to one that exists.
  const dnsOn = useModuleOn("core.dns");
  const [tabChoice, setTab] = useState<
    "general" | "dns" | "dhcp" | "networking" | "danger"
  >("general");
  const tab = tabChoice === "dns" && !dnsOn ? "general" : tabChoice;

  const tenantUser = useTenantUser();
  const { data: cfDefs = [] } = useQuery({
    queryKey: ["custom-fields", "ip_block"],
    queryFn: () => customFieldsApi.list("ip_block"),
    enabled: !tenantUser,
  });

  // Effective (inherited) custom_fields from parent block(s) + space.
  const { data: effectiveFields } = useQuery({
    queryKey: ["block-effective-fields", block.id],
    queryFn: () => ipamApi.effectiveBlockFields(block.id),
    // Re-read on open: a save elsewhere changes inherited values (#4581).
    staleTime: 0,
    refetchOnMount: "always",
  });
  const { data: allSpaces = [] } = useQuery({
    queryKey: ["spaces"],
    queryFn: ipamApi.listSpaces,
    staleTime: 60_000,
  });
  const { data: allBlocksForLabels = [] } = useQuery({
    queryKey: ["blocks"],
    queryFn: () => ipamApi.listBlocks(),
    staleTime: 60_000,
  });
  const cfInheritedLabels: Record<string, string> = {};
  const cfInheritedValues: Record<string, unknown> = {};
  if (effectiveFields) {
    for (const [key, src] of Object.entries(
      effectiveFields.custom_field_sources,
    )) {
      // The endpoint includes the block itself in the chain; skip those —
      // we only want ancestor-sourced values to surface as placeholders.
      if (src === `block:${block.id}`) continue;
      cfInheritedValues[key] = effectiveFields.custom_fields[key];
      if (src.startsWith("block:")) {
        const bid = src.slice("block:".length);
        const b = allBlocksForLabels.find((x) => x.id === bid);
        cfInheritedLabels[key] = b?.name
          ? `block ${b.name}`
          : b?.network
            ? `block ${b.network}`
            : "parent block";
      } else if (src.startsWith("space:")) {
        const sid = src.slice("space:".length);
        const s = allSpaces.find((x) => x.id === sid);
        cfInheritedLabels[key] = s?.name ? `IP Space ${s.name}` : "IP Space";
      } else {
        cfInheritedLabels[key] = src;
      }
    }
  }

  const mutation = useMutation({
    mutationFn: async () => {
      assertBoxesComplete();
      const now = {
        // ``""`` when cleared, as for a subnet (#3370).
        name,
        description,
        custom_fields: withoutEmptyValues(customFields),
        tags: tagRowsToRecord(tagRows),
        dns_inherit_settings: dnsInherit,
        dns_group_ids: dnsInherit ? null : dnsGroupIds,
        dns_zone_id: dnsInherit ? null : dnsZoneId,
        dns_additional_zone_ids: dnsInherit ? null : dnsAdditionalZoneIds,
        dhcp_inherit_settings: dhcpInherit,
        dhcp_server_group_id: dhcpInherit ? null : dhcpServerGroupId,
        asn_id: asnId,
        vrf_id: vrfId,
        customer_id: customerId,
        site_id: siteId,
        do_not_probe: doNotProbe,
        do_not_probe_reason: doNotProbeReason,
      };
      // Send only what changed (#3091), so a Save that touches nothing leaves
      // the block as it is. The baseline is shaped like the body: the
      // inherited DNS / DHCP fields go out as null, so they are compared as
      // null whatever the stored row holds under an inheriting block.
      const was = {
        name: block.name ?? "",
        description: block.description ?? "",
        custom_fields: block.custom_fields ?? {},
        tags: block.tags ?? {},
        dns_inherit_settings: block.dns_inherit_settings ?? true,
        dns_group_ids:
          (block.dns_inherit_settings ?? true)
            ? null
            : (block.dns_group_ids ?? []),
        dns_zone_id:
          (block.dns_inherit_settings ?? true) ? null : block.dns_zone_id,
        dns_additional_zone_ids:
          (block.dns_inherit_settings ?? true)
            ? null
            : (block.dns_additional_zone_ids ?? []),
        dhcp_inherit_settings: block.dhcp_inherit_settings ?? true,
        dhcp_server_group_id:
          (block.dhcp_inherit_settings ?? true)
            ? null
            : block.dhcp_server_group_id,
        asn_id: block.asn_id,
        vrf_id: block.vrf_id,
        customer_id: block.customer_id,
        site_id: block.site_id,
        do_not_probe: block.do_not_probe ?? false,
        do_not_probe_reason: block.do_not_probe_reason ?? "",
      };
      const diff = changedFields(was, now);
      // The API replaces the whole map it is sent: apply only the keys this
      // dialog changed onto what is stored now (#5084); the additional zone ids
      // are a set, so only the zones added or removed are applied (#5389).
      await mergeMapsIntoDiff(
        diff,
        was,
        now,
        () => ipamApi.getBlock(block.id),
        ["dns_additional_zone_ids"],
      );
      // A blanked name is dropped from the body as it always was (a block
      // keeps its name); it is not a change to send.
      if (diff.name === undefined) delete diff.name;
      if (Object.keys(diff).length === 0) return block;
      return ipamApi.updateBlock(block.id, diff);
    },
    onSuccess: (updated) => {
      qc.invalidateQueries({ queryKey: ["blocks", block.space_id] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      // A block's DNS settings reach its subnets' effective DNS (#3368).
      invalidateEffectiveDns(qc);
      onClose(updated);
    },
    onError: (err: unknown) => {
      setError(formatApiError(err, "Failed to save"));
    },
  });

  const [deleteError, setDeleteError] = useState<string | null>(null);
  // Queued for approval (#62) is not an error — neutral box (#1915).
  const [deleteNotice, setDeleteNotice] = useState<string | null>(null);
  const deleteMutation = useMutation({
    mutationFn: () => ipamApi.deleteBlock(block.id),
    onSuccess: (resp) => {
      // Two-person approval (#62): queued, not deleted (#1915).
      if (handleApprovalQueued(resp)) {
        setDeleteNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      qc.invalidateQueries({ queryKey: ["blocks", block.space_id] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      onDeleted?.();
    },
    onError: (err: unknown) => {
      setDeleteError(formatApiError(err, "Failed to delete block."));
    },
  });

  // ── Delete step 1 ──
  if (deleteStep === 1) {
    return (
      <Modal title="Delete Block" onClose={() => setDeleteStep(0)}>
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">
            Are you sure you want to delete block{" "}
            <strong className="text-foreground font-mono">
              {block.network}
            </strong>
            {block.name ? ` (${block.name})` : ""}? It moves to Trash with every
            block and subnet inside it.
          </p>
          <div className="flex justify-end gap-2">
            <button
              onClick={() => setDeleteStep(0)}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              Cancel
            </button>
            <button
              onClick={() => setDeleteStep(2)}
              className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90"
            >
              Continue
            </button>
          </div>
        </div>
      </Modal>
    );
  }

  // ── Delete step 2 ──
  if (deleteStep === 2) {
    return (
      <Modal
        title="Move to Trash"
        onClose={() => {
          setDeleteStep(0);
          setDeleteNotice(null);
        }}
      >
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">
            <strong className="text-foreground font-mono">
              {block.network}
            </strong>
            , with every block and subnet inside it, will be moved to Trash. A
            superadmin can restore them together within 30 days from
            Administration → Trash; after that the nightly purge deletes them
            for good.
          </p>
          <label className="flex cursor-pointer items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={deleteChecked}
              onChange={(e) => setDeleteChecked(e.target.checked)}
            />
            I understand {block.network} and everything inside it will be moved
            to Trash.
          </label>
          {deleteError && (
            <FormError className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2">
              {deleteError}
            </FormError>
          )}
          {deleteNotice && (
            <div
              role="status"
              className="rounded-md border border-blue-500/40 bg-blue-500/5 px-3 py-2 text-xs text-blue-600 dark:text-blue-400"
            >
              {deleteNotice}
            </div>
          )}
          <div className="flex justify-end gap-2">
            <button
              onClick={() => {
                setDeleteStep(0);
                setDeleteNotice(null);
              }}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              {deleteNotice ? "Close" : "Cancel"}
            </button>
            <button
              onClick={() => {
                setDeleteError(null);
                deleteMutation.mutate();
              }}
              disabled={
                !deleteChecked || deleteMutation.isPending || !!deleteNotice
              }
              className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
            >
              {deleteMutation.isPending ? "Deleting…" : "Move to Trash"}
            </button>
          </div>
        </div>
      </Modal>
    );
  }

  // ── Normal edit view ──
  return (
    <Modal title={`Edit ${block.network}`} onClose={() => onClose()} wide>
      {/* Identity fields stay pinned above the tab strip. CIDR is the
          modal title (resizing is a separate flow); name + description
          are the editable identity. */}
      <div className="space-y-3 pb-4">
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Optional"
            autoFocus
          />
        </Field>
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional"
          />
        </Field>
      </div>

      <ModalTabs
        tabs={[
          { key: "general", label: "General" },
          ...(dnsOn ? [{ key: "dns" as const, label: "DNS" }] : []),
          ...(dhcpOn ? [{ key: "dhcp" as const, label: "DHCP" }] : []),
          { key: "networking", label: "Networking" },
          { key: "danger", label: "Danger zone" },
        ]}
        active={tab}
        onChange={setTab}
      />

      {tab === "general" && (
        <div className="space-y-3">
          <CustomFieldsSection
            definitions={cfDefs}
            values={customFields}
            onChange={(k, v) =>
              setCustomFields((prev) => ({ ...prev, [k]: v }))
            }
            inherited={cfInheritedValues}
            inheritedLabels={cfInheritedLabels}
          />
          <TagsField
            rows={tagRows}
            onChange={setTagRows}
            inherited={inheritedTagsFrom(
              effectiveFields,
              `block:${block.id}`,
              allBlocksForLabels,
              allSpaces,
            )}
          />
        </div>
      )}

      {tab === "dns" && (
        <DnsSettingsSection
          inherit={dnsInherit}
          groupIds={dnsGroupIds}
          zoneId={dnsZoneId}
          additionalZoneIds={dnsAdditionalZoneIds}
          onInheritChange={setDnsInherit}
          onGroupIdsChange={setDnsGroupIds}
          onZoneIdChange={setDnsZoneId}
          onAdditionalZoneIdsChange={setDnsAdditionalZoneIds}
          parentBlockId={block.parent_block_id}
          // A top-level block inherits from its space (#2477), as its DHCP
          // tab and New IP Block already do.
          fallbackSpaceId={!block.parent_block_id ? block.space_id : undefined}
        />
      )}

      {tab === "dhcp" && (
        <DhcpSettingsSection
          inherit={dhcpInherit}
          serverGroupId={dhcpServerGroupId}
          onInheritChange={setDhcpInherit}
          onServerGroupIdChange={setDhcpServerGroupId}
          parentBlockId={block.parent_block_id}
          fallbackSpaceId={!block.parent_block_id ? block.space_id : undefined}
        />
      )}

      {tab === "networking" && (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">
            Override the parent space's VRF / ASN when this block lives in a
            different routing context. Leave blank to inherit. Pure annotation —
            address allocation does not consult these fields.
          </p>
          <Field label="VRF">
            <VrfPicker className={inputCls} value={vrfId} onChange={setVrfId} />
          </Field>
          <Field label="Origin ASN (BGP)">
            <AsnPicker className={inputCls} value={asnId} onChange={setAsnId} />
          </Field>
          {own.customer && (
            <Field label="Customer" hint="Logical owner of this block.">
              <CustomerPicker
                className={inputCls}
                value={customerId}
                onChange={setCustomerId}
              />
            </Field>
          )}
          {own.site && (
            <Field label="Site" hint="Physical location of this block.">
              <SitePicker
                className={inputCls}
                value={siteId}
                onChange={setSiteId}
              />
            </Field>
          )}
          <div className="border-t pt-4">
            <DoNotProbeSection
              enabled={doNotProbe}
              reason={doNotProbeReason}
              onEnabledChange={setDoNotProbe}
              onReasonChange={setDoNotProbeReason}
            />
          </div>
        </div>
      )}

      {tab === "danger" && (
        <div className="space-y-3">
          <p className="text-sm text-muted-foreground">
            Deleting a block moves it to Trash with every block and subnet
            inside it. A superadmin can restore them together for 30 days.
            Purging it from Trash deletes them for good. The deletion is gated
            by a confirm in the next step.
          </p>
          <button
            onClick={() => setDeleteStep(1)}
            {...permissionGate(canDeleteBlock, NEEDS_BLOCK_DELETE)}
            className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-1.5 text-sm text-destructive hover:bg-destructive/10 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Delete this block…
          </button>
        </div>
      )}

      <FormError className="mt-3">{error}</FormError>
      <div className="mt-6 flex justify-end gap-2 border-t pt-3">
        <button
          onClick={() => onClose()}
          className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
        >
          Cancel
        </button>
        <button
          onClick={() => {
            setError(null);
            const missing = missingRequiredCustomFields(
              cfDefs,
              customFields,
              cfInheritedValues,
              block.custom_fields,
            );
            if (missing.length > 0) {
              setError(requiredFieldsMessage(missing));
              return;
            }
            mutation.mutate();
          }}
          disabled={mutation.isPending}
          className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
        >
          {mutation.isPending ? "Saving…" : "Save"}
        </button>
      </div>
    </Modal>
  );
}

// ─── Recursive Block Tree Row ─────────────────────────────────────────────────

/** True when the selected subnet or block lies strictly beneath `node`. */
function subtreeHolds(
  node: BlockNode,
  subnetId: string | null,
  blockId: string | null,
): boolean {
  if (!subnetId && !blockId) return false;
  if (subnetId && node.subnets.some((s) => s.id === subnetId)) return true;
  return node.children.some(
    (c) =>
      (blockId !== null && c.block.id === blockId) ||
      subtreeHolds(c, subnetId, blockId),
  );
}

export function BlockTreeRow({
  node,
  selectedSubnetId,
  selectedBlockId,
  onSelectBlock,
  onSelectSubnet,
  onDeleteSubnet,
  onDeleteBlock,
  onEditBlock,
  onCreateSubnet,
  onCreateChildBlock,
  onAllocateIp,
  depth,
  forceExpand = false,
}: {
  node: BlockNode;
  selectedSubnetId: string | null;
  selectedBlockId: string | null;
  onSelectBlock: (b: IPBlock) => void;
  onSelectSubnet: (s: Subnet) => void;
  onDeleteSubnet: (s: Subnet) => void;
  onDeleteBlock?: (b: IPBlock) => void;
  onEditBlock?: (b: IPBlock) => void;
  onCreateSubnet: (blockId: string) => void;
  onCreateChildBlock: (parentBlockId: string) => void;
  onAllocateIp?: (s: Subnet) => void;
  depth: number;
  // Forced open by the tree quick-filter so every matching path is visible
  // regardless of the operator's saved expand/collapse state.
  forceExpand?: boolean;
}) {
  // Settings → IPAM "Default Expanded Depth" (#3290): a block opens by default
  // only while its level (depth 0 = level 1) is within that depth. null means
  // the operator has not toggled this row, so it keeps following the setting
  // (which may arrive after first paint). The backend default is 2.
  const { data: treeSettings } = useQuery({
    queryKey: ["settings"],
    queryFn: () => settingsApi.get(),
    staleTime: 30_000,
    retry: false,
  });
  const defaultDepth = treeSettings?.subnet_tree_default_expanded_depth ?? 2;
  const [expanded, setExpanded] = useState<boolean | null>(null);
  // A block past the default depth still opens when the selected subnet or
  // block sits beneath it (a deep link, a search hit), or the selection would
  // be hidden behind a collapsed row. Latched as an operator choice, so the
  // row stays open when the selection later moves elsewhere.
  const holdsSelection = subtreeHolds(node, selectedSubnetId, selectedBlockId);
  useEffect(() => {
    if (holdsSelection && expanded === null) setExpanded(true);
  }, [holdsSelection, expanded]);
  const [showAllChildren, setShowAllChildren] = useState(false);
  const isExpanded =
    forceExpand || (expanded ?? (holdsSelection || depth < defaultDepth));
  const hasContent = node.children.length > 0 || node.subnets.length > 0;
  const isSelected = selectedBlockId === node.block.id;
  // #3392 — the right-click New / Edit / Delete and the drag-to-move ask what
  // the header's twins ask.
  const perms = usePermissions();
  const canWriteBlocks = perms.can("write", "ip_block");
  const canEditBlock = perms.can("write", "ip_block", node.block.id);
  const canDeleteBlock = perms.can("delete", "ip_block");
  const canWriteSubnets = perms.can("write", "subnet");
  const {
    attributes: dragAttrs,
    listeners: dragListeners,
    setNodeRef: setDragRef,
    setActivatorNodeRef,
    isDragging,
  } = useDraggable({
    id: `block:${node.block.id}`,
    data: { kind: "block", block: node.block },
    disabled: !canEditBlock,
  });
  const { setNodeRef: setDropRef, isOver } = useDroppable({
    id: `block-drop:${node.block.id}`,
    data: { kind: "block", block: node.block },
  });

  const setRefs = (el: HTMLDivElement | null) => {
    setDragRef(el);
    setActivatorNodeRef(el);
    setDropRef(el);
  };

  return (
    <div
      role="treeitem"
      aria-label={node.block.network}
      aria-selected={isSelected}
      aria-expanded={hasContent ? isExpanded : undefined}
    >
      {/* Block header row */}
      <ContextMenu>
        <ContextMenuTrigger asChild>
          <div
            ref={setRefs}
            {...treeDragAttributes(dragAttrs, canEditBlock)}
            {...dragListeners}
            className={cn(
              "group flex items-center gap-1 rounded-md px-2 py-1 text-xs hover:bg-muted/30 cursor-pointer",
              isSelected && "bg-primary/10",
              isOver && "ring-1 ring-primary/60 bg-primary/5",
              isDragging && "opacity-40",
            )}
          >
            {/* [+] / [-] toggle box */}
            {hasContent ? (
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  setExpanded(!isExpanded);
                }}
                className="flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-sm border border-border bg-background text-[10px] font-bold text-muted-foreground hover:border-primary hover:text-primary"
                title={isExpanded ? "Collapse" : "Expand"}
                aria-label={
                  isExpanded
                    ? `Collapse ${node.block.network}`
                    : `Expand ${node.block.network}`
                }
              >
                {isExpanded ? "−" : "+"}
              </button>
            ) : (
              <div className="flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-sm border border-border/30 bg-background text-[10px] text-muted-foreground/30">
                ·
              </div>
            )}

            {/* Block name — clickable to navigate */}
            <button
              onClick={() => onSelectBlock(node.block)}
              className={cn(
                "flex flex-1 items-center gap-1 min-w-0 text-left",
                isSelected
                  ? "text-primary"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              {isMulticastCidr(node.block.network) ? (
                <Radio className="h-3 w-3 flex-shrink-0 text-violet-500" />
              ) : (
                <Layers className="h-3 w-3 flex-shrink-0" />
              )}
              {/* The CIDR never shrinks; the name is what gets cut (#2822). */}
              <span className="font-mono font-medium shrink-0 whitespace-nowrap">
                {node.block.network}
              </span>
              <BlockNameTag
                name={node.block.name}
                className="min-w-0 flex-1 truncate text-[10px] opacity-60 mr-1"
              />
              <CustomerChip customerId={node.block.customer_id} />
              <SiteChip siteId={node.block.site_id} />
              <BgpAdvertisedChip
                spaceId={node.block.space_id}
                blockId={node.block.id}
              />
            </button>
          </div>
        </ContextMenuTrigger>
        <ContextMenuContent>
          <ContextMenuLabel>{node.block.network}</ContextMenuLabel>
          <ContextMenuSeparator />
          <ContextMenuItem
            onSelect={() => onCreateChildBlock(node.block.id)}
            {...permissionGate(canWriteBlocks, NEEDS_BLOCK_WRITE)}
          >
            New child block…
          </ContextMenuItem>
          <ContextMenuItem
            onSelect={() => onCreateSubnet(node.block.id)}
            {...permissionGate(canWriteSubnets, NEEDS_SUBNET_WRITE)}
          >
            New subnet…
          </ContextMenuItem>
          <ContextMenuSeparator />
          {onEditBlock && (
            <ContextMenuItem
              onSelect={() => onEditBlock(node.block)}
              {...permissionGate(canEditBlock, NEEDS_BLOCK_WRITE)}
            >
              Edit…
            </ContextMenuItem>
          )}
          {onDeleteBlock && (
            <ContextMenuItem
              destructive
              onSelect={() => onDeleteBlock(node.block)}
              {...permissionGate(canDeleteBlock, NEEDS_BLOCK_DELETE)}
            >
              Delete…
            </ContextMenuItem>
          )}
        </ContextMenuContent>
      </ContextMenu>

      {/* Children with vertical tree line. Blocks and subnets are
          interleaved in a single sort by network address so the tree
          reads sequentially — a supernet block (e.g. 10.255.0.0/24)
          with subnets inside it lands alongside its IP-adjacent peers
          rather than being bucketed to the top or bottom. */}
      {isExpanded &&
        hasContent &&
        (() => {
          const items = sortedTreeItems(node);
          // Bound the DOM for a pathologically large sibling group (e.g. a /16
          // split into thousands of /24s) — render the first TREE_GROUP_CAP and
          // reveal the rest on demand. Never cap while filtering (forceExpand),
          // so every match stays visible.
          const capped =
            !forceExpand && !showAllChildren && items.length > TREE_GROUP_CAP;
          const shown = capped ? items.slice(0, TREE_GROUP_CAP) : items;
          return (
            <div
              role="group"
              className="ml-[9px] pl-3 border-l border-border/40 space-y-0.5"
            >
              {shown.map((item) =>
                item.kind === "block" ? (
                  <BlockTreeRow
                    key={`b:${item.node.block.id}`}
                    node={item.node}
                    forceExpand={forceExpand}
                    selectedSubnetId={selectedSubnetId}
                    selectedBlockId={selectedBlockId}
                    onSelectBlock={onSelectBlock}
                    onSelectSubnet={onSelectSubnet}
                    onDeleteSubnet={onDeleteSubnet}
                    onDeleteBlock={onDeleteBlock}
                    onEditBlock={onEditBlock}
                    onCreateSubnet={onCreateSubnet}
                    onCreateChildBlock={onCreateChildBlock}
                    onAllocateIp={onAllocateIp}
                    depth={depth + 1}
                  />
                ) : (
                  <SubnetRow
                    key={`s:${item.subnet.id}`}
                    subnet={item.subnet}
                    isSelected={selectedSubnetId === item.subnet.id}
                    onSelect={() => onSelectSubnet(item.subnet)}
                    onDelete={() => onDeleteSubnet(item.subnet)}
                    onEdited={(updated) => onSelectSubnet(updated)}
                    onAllocateIp={onAllocateIp}
                  />
                ),
              )}
              {capped && (
                <button
                  type="button"
                  onClick={() => setShowAllChildren(true)}
                  className="w-full rounded px-2 py-1 text-left text-xs text-primary hover:bg-muted/40"
                >
                  Show {(items.length - TREE_GROUP_CAP).toLocaleString()} more…
                </button>
              )}
            </div>
          );
        })()}
    </div>
  );
}

// ─── Block Detail View (right panel when block is selected) ──────────────────

/** The API cuts the block and subnet lists to the rows the caller may read and
 *  does not say so (#6495). Without `read` on both types, a short or empty list
 *  is not the whole of a block or space. */
function listsNarrowed(perms: ReturnType<typeof usePermissions>): boolean {
  return !perms.can("read", "ip_block") || !perms.can("read", "subnet");
}

const NARROWED_NOTE = "Only the blocks and subnets you may read are listed.";

export function BlockDetailView({
  block: initialBlock,
  spaceName,
  ancestors,
  allBlocks,
  allSubnets,
  readError,
  space,
  onSelectSpace,
  onSelectBlock,
  onSelectSubnet,
}: {
  block: IPBlock;
  spaceName: string;
  ancestors: IPBlock[];
  allBlocks: IPBlock[];
  allSubnets: Subnet[];
  /** The error of the block or subnet list behind this view, when its read
   *  was refused or failed: an empty list is then not an empty block (#3337). */
  readError?: unknown;
  space?: IPSpace;
  onSelectSpace: () => void;
  onSelectBlock: (b: IPBlock) => void;
  onSelectSubnet: (s: Subnet) => void;
}) {
  const [block, setBlock] = useState(initialBlock);
  const [showEdit, setShowEdit] = useState(false);
  const [showResizeBlock, setShowResizeBlock] = useState(false);
  const [showMoveBlock, setShowMoveBlock] = useState(false);
  const [showCreateSubnet, setShowCreateSubnet] = useState(false);
  const [showCreateChildBlock, setShowCreateChildBlock] = useState(false);
  const [showPlanAllocation, setShowPlanAllocation] = useState(false);
  const [allocationView, setAllocationView] = useSessionState<
    "band" | "treemap"
  >(`block-${initialBlock.id}-alloc-view`, "band");
  const [blockFilter, setBlockFilter] = useState({
    network: "",
    name: "",
    router: "",
    vlan: "",
    status: "",
  });
  const [tagFilters, setTagFilters] = useState<string[]>([]);
  // Subnet-role filter (issue #112 phase 2). Empty Set = "all roles";
  // any value present narrows to that role + hides everything else.
  const [roleFilters, setRoleFilters] = useState<Set<SubnetRole>>(
    () => new Set(),
  );
  const [showBlockFilters, setShowBlockFilters] = useState(false);
  // Unified selection set with ``subnet:<id>`` / ``block:<id>`` keys —
  // mirrors the space-level view so a single bulk action can delete a
  // mixed set of subnets + empty leaf blocks.
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [showBulkEdit, setShowBulkEdit] = useState(false);
  const [showBulkDelete, setShowBulkDelete] = useState(false);
  // #2046 — what the delete dialog describes, frozen when it opens. A filed
  // approval request clears `selected` while the dialog stays open.
  const [bulkDeleteKeys, setBulkDeleteKeys] = useState<string[]>([]);
  const [bulkDeleteNetworks, setBulkDeleteNetworks] = useState(
    () => new Map<string, string>(),
  );
  const [showDnsSync, setShowDnsSync] = useState(false);
  // #2135 — Sync DNS reads and writes the DNS server: hidden with core.dns off.
  const dnsOn = useModuleOn("core.dns");
  const [showFindFree, setShowFindFree] = useState(false);
  const [showSplitSubnet, setShowSplitSubnet] = useState(false);
  const [showMergeSubnet, setShowMergeSubnet] = useState(false);

  const qc = useQueryClient();

  // #1155 — the header's write actions, each on the check the server makes
  // for it: Add child block and the Resize / Move tools change blocks (write
  // on IP blocks, as POST /blocks and those routes ask); New Subnet creates
  // one (write on subnets, as POST /subnets asks). Edit asks what
  // ``PUT /blocks/{id}`` asks, which takes a grant scoped to this one block
  // (#3039, #3134).
  const perms = usePermissions();
  const canWriteBlocks = perms.can("write", "ip_block");
  const canEditBlock = perms.can("write", "ip_block", block.id);
  const canWriteSubnets = perms.can("write", "subnet");
  // #3334: Sync DNS, gated as #2571 gates the subnet's. The drift preview
  // reads the block and its addresses, and Apply's reverse-zone backfill and
  // commit are write on IP blocks, all at the type level (a grant scoped to
  // this one block reaches none of them).
  const tenantRefusal = useTenantRefusal();
  const canDnsSync =
    !tenantRefusal &&
    perms.can("read", "ip_block") &&
    perms.can("read", "ip_address") &&
    canWriteBlocks;

  const [blockBulkDeleteError, setBlockBulkDeleteError] = useState<
    string | null
  >(null);
  const [blockBulkDeleteNotice, setBlockBulkDeleteNotice] = useState<
    string | null
  >(null);
  const blockBulkDeleteMut = useMutation({
    // allSettled on both phases so a single 409 (non-empty subnet/block)
    // doesn't hide the rest. Subnets first — a subnet hanging off a leaf
    // block would otherwise trip the block's RESTRICT FK on cascade.
    // #2046 — sends the keys the dialog was opened with (`bulkDeleteKeys`),
    // not the live selection, so the confirm describes exactly what goes out.
    mutationFn: async (keys: string[]) => {
      const subnetIds: string[] = [];
      const blockIds: string[] = [];
      for (const key of keys) {
        if (key.startsWith("subnet:"))
          subnetIds.push(key.slice("subnet:".length));
        else if (key.startsWith("block:"))
          blockIds.push(key.slice("block:".length));
      }
      const subnetResults = await Promise.allSettled(
        subnetIds.map((id) => ipamApi.deleteSubnet(id, true)),
      );
      const blockResults = await Promise.allSettled(
        blockIds.map((id) => ipamApi.deleteBlock(id)),
      );
      type Fail = { id: string; kind: "subnet" | "block"; message: string };
      const failures: Fail[] = [];
      // #62: a covered delete returns 202 (a *fulfilled* response, not a
      // rejection) with a queued change-request instead of executing. The
      // old logic counted every non-rejected promise as deleted, silently
      // swallowing the queue. Inspect each fulfilled response's status.
      let queued = 0;
      const collect = (
        ids: string[],
        results: PromiseSettledResult<unknown>[],
        kind: "subnet" | "block",
      ) => {
        ids.forEach((id, i) => {
          const r = results[i];
          if (r.status === "rejected") {
            failures.push({
              id,
              kind,
              message: formatApiError(r.reason, "Unknown error"),
            });
          } else if (handleApprovalQueued(r.value)) {
            queued += 1;
          }
        });
      };
      collect(subnetIds, subnetResults, "subnet");
      collect(blockIds, blockResults, "block");
      return { failures, queued, total: subnetIds.length + blockIds.length };
    },
    onSuccess: ({ failures, queued, total }) => {
      qc.invalidateQueries({ queryKey: ["subnets", block.space_id] });
      qc.invalidateQueries({ queryKey: ["blocks", block.space_id] });
      if (queued > 0)
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
      const queuedNote =
        queued > 0 ? `${queued} of ${total} submitted for approval.` : null;
      if (failures.length === 0) {
        setBlockBulkDeleteError(null);
        if (queued > 0) {
          // Some/all were queued — keep the modal open to show the
          // approval notice instead of reporting them deleted.
          setBlockBulkDeleteNotice(queuedNote);
          setSelected(new Set());
          return;
        }
        setSelected(new Set());
        setShowBulkDelete(false);
        setBlockBulkDeleteNotice(null);
        return;
      }
      if (queued === 0) {
        // #2046 — a retry resends only what failed: the rest are already in
        // Trash, and resending them would report them as new failures.
        const failed = failures.map((f) => `${f.kind}:${f.id}`);
        setBulkDeleteKeys(failed);
        setSelected(new Set(failed));
      }
      const subnetLookup = new Map(allSubnets.map((s) => [s.id, s.network]));
      const blockLookup = new Map(allBlocks.map((b) => [b.id, b.network]));
      const detail = failures
        .map((f) => {
          const lookup = f.kind === "subnet" ? subnetLookup : blockLookup;
          return `• ${f.kind} ${lookup.get(f.id) ?? f.id}: ${f.message}`;
        })
        .join("\n");
      setBlockBulkDeleteNotice(queuedNote);
      setBlockBulkDeleteError(
        `${failures.length} of ${countNoun(total, "item")} could not be deleted:\n${detail}`,
      );
    },
  });

  // #3369 — the page's selection is a click-time snapshot; once the blocks
  // list is read again after a Save (the tree's Edit…, another panel), show
  // the stored row. react-query keeps an unchanged row's reference, so this
  // runs only when the row actually changed.
  const listedBlock = allBlocks.find((b) => b.id === initialBlock.id);
  useEffect(() => {
    if (listedBlock) setBlock(listedBlock);
  }, [listedBlock]);

  const tenantUser = useTenantUser();
  const { data: subnetCfDefs = [] } = useQuery({
    queryKey: ["custom-fields", "subnet"],
    queryFn: () => customFieldsApi.list("subnet"),
    enabled: !tenantUser,
  });

  const directSubnets = allSubnets.filter((s) => s.block_id === block.id);
  const directChildBlocks = allBlocks.filter(
    (b) => b.parent_block_id === block.id,
  );

  // Leaf-empty blocks (no child blocks AND no child subnets) get a checkbox.
  // Anything else is hidden behind a placeholder cell — deleting a non-leaf
  // would either cascade unpredictably or hit the FK RESTRICT.
  const leafBlockIds = new Set<string>();
  {
    const subnetBlockParents = new Set(allSubnets.map((s) => s.block_id));
    const blockParents = new Set(
      allBlocks.map((b) => b.parent_block_id).filter((p): p is string => !!p),
    );
    for (const b of allBlocks) {
      if (!subnetBlockParents.has(b.id) && !blockParents.has(b.id)) {
        leafBlockIds.add(b.id);
      }
    }
  }

  const selectedSubnetIds = [...selected]
    .filter((k) => k.startsWith("subnet:"))
    .map((k) => k.slice("subnet:".length));
  const selectedBlockKeys = [...selected].filter((k) => k.startsWith("block:"));
  const hasBlocksSelected = selectedBlockKeys.length > 0;
  const selectedCount = selected.size;
  // #3384: the selection's Bulk Edit, Split… and Merge…, gated as the subnet
  // view gates its own Split… and Merge… (#1155). Each asks write on subnets
  // at the type level: the bulk edit and the split and merge commits at the
  // router gate, and every handler, the previews included, itself.
  const subnetWriteGate = permissionGate(canWriteSubnets, NEEDS_SUBNET_WRITE);
  // #3884: Delete (n) asks delete on subnets for a ticked subnet and delete
  // on IP blocks for a ticked block, at the type level, before the approval
  // gate (the delete handlers' own check).
  const selectionDeleteGate = selectionDeleteGateFor(
    perms,
    selectedSubnetIds.length > 0,
    hasBlocksSelected,
  );
  const toggleOne = (key: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const [freeRangePreset, setFreeRangePreset] = useState<FreeCidrRange | null>(
    null,
  );
  // The block a Find Free row names (it can be a child of this block), so
  // "Create subnet here" files the subnet under it, not under this block (#2417).
  const [findFreeBlockId, setFindFreeBlockId] = useState<string | null>(null);

  const crumbs: BreadcrumbItem[] = [
    { label: spaceName, variant: "space", onClick: onSelectSpace },
    ...ancestors.map(
      (a): BreadcrumbItem => ({
        label: a.network + (a.name ? ` (${a.name})` : ""),
        variant: "block",
        onClick: () => onSelectBlock(a),
      }),
    ),
    {
      label: blockLabel(block.network, block.name),
      variant: "block",
    },
  ];

  return (
    <div className="flex flex-1 flex-col overflow-hidden">
      <div className="border-b">
        {/* Top bar */}
        {/* #3213 — wraps rather than clips: the breadcrumb takes the line's
            spare width (``min-w-0`` so its pills truncate) and the actions
            drop to their own line once it would fall under 12rem. */}
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-6 pt-3 pb-2">
          <div className="min-w-[12rem] flex-1">
            <BreadcrumbPills items={crumbs} />
          </div>
          <div className="flex max-w-full shrink-0 flex-wrap items-center justify-end gap-2">
            {selectedCount > 0 ? (
              <>
                {!hasBlocksSelected && (
                  <HeaderButton
                    icon={Pencil}
                    onClick={() => setShowBulkEdit(true)}
                    {...subnetWriteGate}
                  >
                    Bulk Edit ({selectedSubnetIds.length})
                  </HeaderButton>
                )}
                {!hasBlocksSelected && selectedSubnetIds.length === 1 && (
                  <HeaderButton
                    onClick={() => setShowSplitSubnet(true)}
                    {...subnetWriteGate}
                  >
                    Split…
                  </HeaderButton>
                )}
                {!hasBlocksSelected && selectedSubnetIds.length >= 2 && (
                  <HeaderButton
                    onClick={() => setShowMergeSubnet(true)}
                    {...subnetWriteGate}
                  >
                    Merge…
                  </HeaderButton>
                )}
                <HeaderButton
                  variant="destructive"
                  icon={Trash2}
                  onClick={() => {
                    setBulkDeleteKeys([...selected]);
                    setBulkDeleteNetworks(networksByKey(allSubnets, allBlocks));
                    setShowBulkDelete(true);
                  }}
                  {...selectionDeleteGate}
                >
                  Delete ({selectedCount})
                </HeaderButton>
                <HeaderButton
                  onClick={(e) => {
                    handOffFocusOnRemove(e.currentTarget);
                    setSelected(new Set());
                  }}
                >
                  Clear
                </HeaderButton>
              </>
            ) : (
              <>
                <AggregationCandidatesBadge blockId={block.id} />
                {dnsOn && (
                  <HeaderButton
                    icon={Globe2}
                    onClick={() => setShowDnsSync(true)}
                    title="Reconcile IPAM-managed DNS records across every subnet under this block"
                    {...permissionGate(
                      canDnsSync,
                      tenantRefusal ?? NEEDS_BLOCK_DNS_SYNC,
                    )}
                  >
                    Sync DNS
                  </HeaderButton>
                )}
                <ExportButton scope={{ block_id: block.id }} label="Export" />
                <PopulateFromDnsButton
                  scope={{ block_id: block.id }}
                  label={block.network}
                  canWrite={perms.can("write", "subnet")}
                  onCommitted={() => {
                    qc.invalidateQueries({ queryKey: ["addresses"] });
                    qc.invalidateQueries({ queryKey: ["subnets"] });
                    qc.invalidateQueries({ queryKey: ["blocks"] });
                  }}
                />
                <ServicesUsingButton
                  kind="ip_block"
                  resourceId={block.id}
                  label={block.network}
                />
                {/* Structural / less-frequent actions grouped behind a Tools ▾
                    dropdown, mirroring the Subnet header's grammar instead of a
                    flat button row (#465). */}
                <ActionsMenu
                  items={[
                    space
                      ? {
                          label: "Find Free…",
                          icon: Search,
                          onClick: () => setShowFindFree(true),
                          title: "Find unused CIDRs in this block",
                        }
                      : null,
                    {
                      label: "Resize…",
                      icon: Maximize2,
                      onClick: () => setShowResizeBlock(true),
                      title:
                        "Grow this block to a larger CIDR (e.g. /16 → /15). Shrinking is not supported.",
                      ...permissionGate(canWriteBlocks, NEEDS_BLOCK_WRITE),
                    },
                    {
                      label: "Move…",
                      onClick: () => setShowMoveBlock(true),
                      title:
                        "Move this block (and everything under it) to a different IP space.",
                      ...permissionGate(canWriteBlocks, NEEDS_BLOCK_WRITE),
                    },
                  ]}
                />
                <HeaderButton
                  icon={Pencil}
                  onClick={() => setShowEdit(true)}
                  {...permissionGate(canEditBlock, NEEDS_BLOCK_WRITE)}
                >
                  Edit
                </HeaderButton>
                {/* Blocks can nest inside blocks, so "Add child block" is a
                    visible structural action next to New Subnet rather than
                    buried in the Tools ▾ dropdown — mirrors the space header's
                    "Add block" grammar (#538). */}
                <HeaderButton
                  icon={Layers}
                  onClick={() => setShowCreateChildBlock(true)}
                  title="Add a block inside this block"
                  {...permissionGate(canWriteBlocks, NEEDS_BLOCK_WRITE)}
                >
                  Add child block
                </HeaderButton>
                <HeaderButton
                  variant="primary"
                  icon={Plus}
                  onClick={() => setShowCreateSubnet(true)}
                  {...permissionGate(canWriteSubnets, NEEDS_SUBNET_WRITE)}
                >
                  New Subnet
                </HeaderButton>
              </>
            )}
          </div>
        </div>
        {/* Identity row */}
        <div className="flex items-center gap-3 px-6 pb-2">
          {isMulticastCidr(block.network) ? (
            <Radio className="h-4 w-4 text-violet-500" />
          ) : (
            <Layers className="h-4 w-4 text-violet-500" />
          )}
          <span className="font-mono text-xl font-bold tracking-tight">
            {block.network}
          </span>
          <BlockNameTag
            name={block.name}
            className="text-sm text-muted-foreground"
          />
          {block.description && (
            <span className="text-xs text-muted-foreground/70">
              · {block.description}
            </span>
          )}
        </div>
        {/* Custom field values — import provenance collapsed into one chip */}
        {Object.keys(block.custom_fields ?? {}).length > 0 &&
          (() => {
            const { prov, keep } = splitProvenance(block.custom_fields);
            return (
              <div className="flex flex-wrap items-center gap-x-6 gap-y-1 border-t bg-muted/20 px-6 py-2">
                {Object.keys(prov).length > 0 && (
                  <ImportedChip
                    fields={prov}
                    kind="block"
                    id={block.id}
                    writable={canEditBlock}
                    onUpdated={(u) => setBlock(u as IPBlock)}
                  />
                )}
                {Object.entries(keep).map(([k, v]) => (
                  <div key={k} className="flex items-center gap-1.5">
                    <span className="text-xs text-muted-foreground">{k}</span>
                    <span className="text-xs font-medium">
                      {customFieldDisplay(v)}
                    </span>
                  </div>
                ))}
              </div>
            );
          })()}
        {/* Allocation map */}
        <div className="border-t px-6 py-2">
          <div className="mb-1 flex items-center justify-between">
            <p className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
              Allocation map
            </p>
            <div className="flex items-center gap-3">
              <div className="inline-flex overflow-hidden rounded border text-[10px]">
                <button
                  type="button"
                  aria-pressed={allocationView === "band"}
                  onClick={() => setAllocationView("band")}
                  className={
                    allocationView === "band"
                      ? "bg-primary px-2 py-0.5 text-primary-foreground"
                      : "px-2 py-0.5 text-muted-foreground hover:bg-muted/50"
                  }
                >
                  Band
                </button>
                <button
                  type="button"
                  aria-pressed={allocationView === "treemap"}
                  onClick={() => setAllocationView("treemap")}
                  className={
                    allocationView === "treemap"
                      ? "bg-primary px-2 py-0.5 text-primary-foreground"
                      : "px-2 py-0.5 text-muted-foreground hover:bg-muted/50"
                  }
                >
                  Treemap
                </button>
              </div>
              <button
                type="button"
                onClick={() => setShowPlanAllocation(true)}
                className="text-[10px] font-medium text-primary hover:underline"
              >
                Plan allocation…
              </button>
            </div>
          </div>
          {allocationView === "band" ? (
            <FreeSpaceBand
              block={block}
              directSubnets={directSubnets}
              childBlocks={directChildBlocks}
              createDisabledReason={
                permissionGate(canWriteSubnets, NEEDS_SUBNET_WRITE).title
              }
              onSelectFree={(range) => {
                setFreeRangePreset(range);
                setShowCreateSubnet(true);
              }}
            />
          ) : (
            <FreeSpaceTreemap
              block={block}
              directSubnets={directSubnets}
              childBlocks={directChildBlocks}
            />
          )}
        </div>
      </div>
      <HoldsPanel block={block} />
      {showPlanAllocation && (
        <PlanAllocationModal
          block={block}
          onClose={() => setShowPlanAllocation(false)}
        />
      )}
      {showEdit && (
        <EditBlockModal
          block={block}
          onClose={(updated) => {
            if (updated) setBlock(updated);
            setShowEdit(false);
          }}
          onDeleted={onSelectSpace}
        />
      )}
      {showResizeBlock && (
        <ResizeBlockModal
          block={block}
          onClose={() => setShowResizeBlock(false)}
          onCommitted={(result) => setBlock(result.block)}
        />
      )}
      {showMoveBlock && (
        <MoveBlockModal
          block={block}
          onClose={() => setShowMoveBlock(false)}
          onCommitted={(result) => {
            setBlock(result.block);
            setShowMoveBlock(false);
            // The block left this space: the page's selection (and with it
            // the active space, the tree highlight and the breadcrumb) is
            // the click-time copy, so hand it the moved block (#3369).
            onSelectBlock(result.block);
          }}
        />
      )}
      {showCreateSubnet && (
        <CreateSubnetModal
          spaceId={block.space_id}
          defaultBlockId={findFreeBlockId ?? block.id}
          defaultNetwork={freeRangePreset?.network}
          onClose={() => {
            setShowCreateSubnet(false);
            setFreeRangePreset(null);
            setFindFreeBlockId(null);
          }}
        />
      )}
      {showCreateChildBlock && (
        <CreateBlockModal
          spaceId={block.space_id}
          defaultParentBlockId={block.id}
          onClose={() => setShowCreateChildBlock(false)}
        />
      )}
      {showBulkEdit && (
        <BulkEditSubnetsModal
          subnetIds={selectedSubnetIds}
          onClose={() => setShowBulkEdit(false)}
          onDone={() => {
            setShowBulkEdit(false);
            setSelected(new Set());
          }}
        />
      )}
      {showDnsSync && (
        <DnsSyncModal
          scope={{
            kind: "block",
            id: block.id,
            label: blockLabel(block.network, block.name),
          }}
          onClose={() => setShowDnsSync(false)}
        />
      )}
      {showBulkDelete &&
        (() => {
          const sCount = bulkDeleteKeys.filter((k) =>
            k.startsWith("subnet:"),
          ).length;
          const bCount = bulkDeleteKeys.filter((k) =>
            k.startsWith("block:"),
          ).length;
          const noun =
            sCount && bCount
              ? `${sCount} subnet${sCount === 1 ? "" : "s"} + ${bCount} block${bCount === 1 ? "" : "s"}`
              : sCount
                ? `${sCount} Subnet${sCount === 1 ? "" : "s"}`
                : `${bCount} empty Block${bCount === 1 ? "" : "s"}`;
          return (
            <ConfirmDestroyModal
              title={`Delete ${noun}`}
              description={
                (sCount > 0 && bCount > 0
                  ? `This will move ${sCount} subnet${sCount === 1 ? "" : "s"} and ${bCount} empty block${bCount === 1 ? "" : "s"} to Trash.`
                  : sCount > 0
                    ? `This will move ${sCount} subnet${sCount === 1 ? "" : "s"} to Trash.`
                    : `This will move ${bCount} empty block${bCount === 1 ? "" : "s"} to Trash.`) +
                namedSentence(bulkDeleteKeys, bulkDeleteNetworks) +
                " A superadmin can restore them from Administration → Trash within 30 days."
              }
              checkLabel={`I understand ${noun} will be moved to Trash.`}
              isPending={blockBulkDeleteMut.isPending}
              error={blockBulkDeleteError}
              notice={blockBulkDeleteNotice}
              onClose={() => {
                setShowBulkDelete(false);
                setBulkDeleteKeys([]);
                setBlockBulkDeleteError(null);
                setBlockBulkDeleteNotice(null);
                blockBulkDeleteMut.reset();
              }}
              onConfirm={() => {
                setBlockBulkDeleteError(null);
                setBlockBulkDeleteNotice(null);
                blockBulkDeleteMut.mutate(bulkDeleteKeys);
              }}
            />
          );
        })()}
      {showFindFree && space && (
        <FindFreeModal
          space={space}
          defaultBlockId={block.id}
          defaultBlockLabel={block.network}
          defaultBlockCidr={block.network}
          canCreate={canWriteSubnets}
          onClose={() => setShowFindFree(false)}
          onPickCidr={(cidr, parentBlockId) => {
            setFindFreeBlockId(parentBlockId);
            setFreeRangePreset({
              network: cidr,
              first: "",
              last: "",
              size: 0,
              prefix_len: 0,
            });
            setShowFindFree(false);
            setShowCreateSubnet(true);
          }}
        />
      )}
      {showSplitSubnet &&
        (() => {
          const subnetId = selectedSubnetIds[0];
          const sn = allSubnets.find((s) => s.id === subnetId);
          return sn ? (
            <SplitSubnetModal
              subnet={sn}
              onClose={() => setShowSplitSubnet(false)}
              onCommitted={() => {
                setShowSplitSubnet(false);
                setSelected(new Set());
                qc.invalidateQueries({ queryKey: ["subnets"] });
                qc.invalidateQueries({ queryKey: ["blocks"] });
              }}
            />
          ) : null;
        })()}
      {showMergeSubnet &&
        (() => {
          const subnetId = selectedSubnetIds[0];
          const sn = allSubnets.find((s) => s.id === subnetId);
          return sn ? (
            <MergeSubnetSiblingPicker
              subnet={sn}
              onClose={() => setShowMergeSubnet(false)}
              onCommitted={() => {
                setShowMergeSubnet(false);
                setSelected(new Set());
                qc.invalidateQueries({ queryKey: ["subnets"] });
                qc.invalidateQueries({ queryKey: ["blocks"] });
              }}
            />
          ) : null;
        })()}
      <div className="border-b bg-muted/10 px-4 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <TagFilterChips
            value={tagFilters}
            onChange={setTagFilters}
            placeholder="Filter subnets + child blocks by tag — try env or env:prod…"
            aria-label="Filter subnets and child blocks by tag"
          />
          <span className="text-[10px] uppercase tracking-wide text-muted-foreground">
            role:
          </span>
          {SUBNET_ROLES.map((r) => {
            const active = roleFilters.has(r);
            return (
              <button
                key={r}
                type="button"
                aria-pressed={active}
                onClick={() =>
                  setRoleFilters((prev) => {
                    const next = new Set(prev);
                    if (next.has(r)) next.delete(r);
                    else next.add(r);
                    return next;
                  })
                }
                className={cn(
                  "inline-flex rounded-full border px-2 py-0.5 text-[11px]",
                  active
                    ? "border-primary/40 bg-primary/10 text-primary"
                    : "text-muted-foreground hover:bg-accent",
                )}
                title={`Show subnets tagged ${SUBNET_ROLE_LABELS[r]}`}
              >
                {SUBNET_ROLE_LABELS[r]}
              </button>
            );
          })}
          {roleFilters.size > 0 && (
            <button
              type="button"
              onClick={(e) => {
                handOffFocusOnRemove(e.currentTarget);
                setRoleFilters(new Set());
              }}
              className="text-[11px] text-muted-foreground hover:text-foreground"
            >
              clear
            </button>
          )}
        </div>
      </div>
      <div className="flex-1 overflow-auto">
        {space && (
          <div className="space-y-3 px-6 pt-3">
            <MulticastGroupsPanel space={space} block={block} />
            <BgpBlockPanel block={block} />
          </div>
        )}
        {(() => {
          // Build a synthetic BlockNode for the current block so flattenToTableRows
          // renders its full subtree (child blocks + direct subnets) at depth 0
          const syntheticNode: BlockNode = {
            block,
            children: buildBlockTree(allBlocks, allSubnets, block.id),
            subnets: directSubnets,
          };
          // flattenToTableRows renders: block_row, children..., subnets...
          // but we don't want a row for the block itself — skip it (depth -1 trick)
          const rawRows = flattenToTableRows([syntheticNode], -1);
          // The first row is the block itself at depth -1 — skip it
          let allRows = rawRows
            .slice(1)
            .map((r) => ({ ...r, depth: Math.max(0, r.depth) }));

          const rowsBeforeFilters = allRows.length;

          // Apply filters
          const hasBlockFilter = Object.values(blockFilter).some(Boolean);
          const hasTagFilter = tagFilters.length > 0;
          const hasRoleFilter = roleFilters.size > 0;
          if (hasBlockFilter || hasTagFilter || hasRoleFilter) {
            allRows = allRows.filter((r) => {
              if (r.type === "block" && r.block) {
                const b = r.block;
                // Tag chips on a block row match the block's own tags;
                // an unmatched block hides the whole subtree, which is
                // the operator-expected "show only env=prod gear" view.
                if (hasTagFilter && !matchesAllTagChips(b.tags, tagFilters))
                  return false;
                if (
                  blockFilter.network &&
                  !b.network.includes(blockFilter.network)
                )
                  return false;
                if (
                  blockFilter.name &&
                  !(b.name ?? "")
                    .toLowerCase()
                    .includes(blockFilter.name.toLowerCase())
                )
                  return false;
                return true;
              }
              if (r.type === "subnet" && r.subnet) {
                const s = r.subnet;
                if (hasTagFilter && !matchesAllTagChips(s.tags, tagFilters))
                  return false;
                if (
                  hasRoleFilter &&
                  !(
                    s.subnet_role &&
                    roleFilters.has(s.subnet_role as SubnetRole)
                  )
                )
                  return false;
                if (
                  blockFilter.network &&
                  !s.network.includes(blockFilter.network)
                )
                  return false;
                if (
                  blockFilter.name &&
                  !(s.name ?? "")
                    .toLowerCase()
                    .includes(blockFilter.name.toLowerCase())
                )
                  return false;
                if (
                  blockFilter.router &&
                  !(s.vlan?.router_name ?? "")
                    .toLowerCase()
                    .includes(blockFilter.router.toLowerCase())
                )
                  return false;
                if (
                  blockFilter.vlan &&
                  !(
                    String(s.vlan_id ?? "").includes(blockFilter.vlan) ||
                    (s.vlan?.name ?? "")
                      .toLowerCase()
                      .includes(blockFilter.vlan.toLowerCase())
                  )
                )
                  return false;
                if (blockFilter.status && s.status !== blockFilter.status)
                  return false;
                return true;
              }
              return true;
            });
          }

          // #6635 — a column filter that matches nothing keeps the table: its
          // head holds the boxes and "Clear all filters".
          if (
            allRows.length === 0 &&
            !(hasBlockFilter && rowsBeforeFilters > 0)
          ) {
            return (
              <div className="flex flex-col items-center justify-center py-16 text-center">
                <Layers className="mb-3 h-10 w-10 text-muted-foreground/20" />
                <p className="text-sm text-muted-foreground">
                  {readError != null ? (
                    <ListReadError
                      error={readError}
                      what="this block's child blocks and subnets"
                    />
                  ) : hasBlockFilter || hasTagFilter || hasRoleFilter ? (
                    "No results match the active filters."
                  ) : listsNarrowed(perms) ? (
                    NARROWED_NOTE
                  ) : (
                    "This block has no child blocks or subnets yet."
                  )}
                </p>
              </div>
            );
          }

          return (
            <div className="overflow-x-auto">
              {/* Child blocks read, subnets refused: the rows shown are not
                  the whole block, so say so above them (#3337). */}
              {readError != null && (
                <p className="px-4 py-2 text-xs">
                  <ListReadError
                    error={readError}
                    what="all of this block's contents"
                  />
                </p>
              )}
              {readError == null && listsNarrowed(perms) && (
                <p className="px-4 py-2 text-xs text-muted-foreground">
                  {NARROWED_NOTE}
                </p>
              )}
              <table className="w-full min-w-[720px] text-sm">
                <thead>
                  <tr className="border-b bg-muted/40 text-xs">
                    <th className="w-8 px-2 py-2 text-left">
                      {(() => {
                        const selectableKeys = [
                          ...allRows
                            .filter((r) => r.type === "subnet" && r.subnet)
                            .map((r) => `subnet:${r.subnet!.id}`),
                          ...allRows
                            .filter(
                              (r) =>
                                r.type === "block" &&
                                r.block &&
                                leafBlockIds.has(r.block.id),
                            )
                            .map((r) => `block:${r.block!.id}`),
                        ];
                        const allSelected =
                          selectableKeys.length > 0 &&
                          selectableKeys.every((k) => selected.has(k));
                        return (
                          <input
                            type="checkbox"
                            aria-label="Select all selectable rows"
                            checked={allSelected}
                            disabled={selectableKeys.length === 0}
                            onChange={() =>
                              setSelected(
                                allSelected
                                  ? new Set()
                                  : new Set(selectableKeys),
                              )
                            }
                          />
                        );
                      })()}
                    </th>
                    {(
                      [
                        "Network",
                        "Name",
                        "Router",
                        "VLAN",
                        "Used IPs",
                        "Utilization",
                        "Size",
                        "Status",
                      ] as const
                    ).map((col) => {
                      const filterKey =
                        col === "Network"
                          ? "network"
                          : col === "Name"
                            ? "name"
                            : col === "Router"
                              ? "router"
                              : col === "VLAN"
                                ? "vlan"
                                : col === "Status"
                                  ? "status"
                                  : null;
                      const hasFilter = filterKey
                        ? !!blockFilter[filterKey as keyof typeof blockFilter]
                        : false;
                      const isFilterable = filterKey !== null;
                      return (
                        <th
                          key={col}
                          className={cn(
                            "px-4 py-2 font-medium text-muted-foreground",
                            col === "Size" ? "text-right" : "text-left",
                          )}
                        >
                          <span className="inline-flex items-center gap-1">
                            {col}
                            {isFilterable && (
                              <button
                                onClick={() => setShowBlockFilters((v) => !v)}
                                title={`Filter by ${col}`}
                                className={cn(
                                  "rounded p-0.5 hover:bg-accent",
                                  hasFilter
                                    ? "text-primary"
                                    : showBlockFilters ||
                                        Object.values(blockFilter).some(Boolean)
                                      ? "text-primary/50"
                                      : "text-muted-foreground/40 hover:text-muted-foreground",
                                )}
                              >
                                <Filter className="h-2.5 w-2.5" />
                              </button>
                            )}
                          </span>
                        </th>
                      );
                    })}
                    {subnetCfDefs.map((def) => (
                      <th
                        key={def.name}
                        className="px-4 py-2 text-left font-medium text-muted-foreground"
                      >
                        {def.label}
                      </th>
                    ))}
                    <th className="px-4 py-2 text-right">
                      {Object.values(blockFilter).some(Boolean) && (
                        <button
                          onClick={(e) => {
                            handOffFocusOnRemove(e.currentTarget);
                            setBlockFilter({
                              network: "",
                              name: "",
                              router: "",
                              vlan: "",
                              status: "",
                            });
                          }}
                          title="Clear all filters"
                          className="rounded p-0.5 text-primary hover:text-destructive"
                        >
                          <X className="h-3 w-3" />
                        </button>
                      )}
                    </th>
                  </tr>
                  {showBlockFilters && (
                    <tr className="border-b bg-muted/10 text-xs">
                      <td />
                      {(
                        [
                          "Network",
                          "Name",
                          "Router",
                          "VLAN",
                          "Used IPs",
                          "Utilization",
                          "Size",
                          "Status",
                        ] as const
                      ).map((col) => {
                        const filterKey =
                          col === "Network"
                            ? "network"
                            : col === "Name"
                              ? "name"
                              : col === "Router"
                                ? "router"
                                : col === "VLAN"
                                  ? "vlan"
                                  : col === "Status"
                                    ? "status"
                                    : null;
                        if (!filterKey) return <td key={col} />;
                        if (filterKey === "status") {
                          return (
                            <td key={col} className="px-2 py-1">
                              <select
                                value={blockFilter.status}
                                onChange={(e) =>
                                  setBlockFilter((p) => ({
                                    ...p,
                                    status: e.target.value,
                                  }))
                                }
                                className="w-full rounded border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                              >
                                <option value="">All</option>
                                {SUBNET_STATUSES.map((s) => (
                                  <option key={s} value={s}>
                                    {s}
                                  </option>
                                ))}
                              </select>
                            </td>
                          );
                        }
                        return (
                          <td key={col} className="px-2 py-1">
                            <input
                              type="text"
                              value={
                                blockFilter[
                                  filterKey as keyof typeof blockFilter
                                ]
                              }
                              onChange={(e) =>
                                setBlockFilter((p) => ({
                                  ...p,
                                  [filterKey]: e.target.value,
                                }))
                              }
                              placeholder="Filter…"
                              aria-label="Filter"
                              className="w-full rounded border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                            />
                          </td>
                        );
                      })}
                      {subnetCfDefs.map((def) => (
                        <td key={def.name} />
                      ))}
                      <td />
                    </tr>
                  )}
                </thead>
                <tbody className={zebraBodyCls}>
                  {allRows.length === 0 && (
                    <tr>
                      <td
                        colSpan={10 + subnetCfDefs.length}
                        className="px-6 py-6 text-left text-sm text-muted-foreground"
                      >
                        No results match the active filters.
                      </td>
                    </tr>
                  )}
                  {allRows.map((item) => {
                    const indent = item.depth * 20;
                    if (item.type === "block" && item.block) {
                      const b = item.block;
                      const isLeaf = leafBlockIds.has(b.id);
                      const blockKey = `block:${b.id}`;
                      return (
                        <tr
                          key={item.key}
                          onClick={() => onSelectBlock(b)}
                          className={cn(
                            "border-b last:border-0 cursor-pointer hover:bg-muted/30 bg-muted/10",
                            selectedRowClass(selected.has(blockKey)),
                          )}
                        >
                          <td
                            className="w-8 px-2 py-2"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {isLeaf ? (
                              <input
                                type="checkbox"
                                aria-label={`Select block ${b.network}`}
                                checked={selected.has(blockKey)}
                                onChange={() => toggleOne(blockKey)}
                              />
                            ) : (
                              <span
                                className="inline-block h-3.5 w-3.5"
                                title={`Block has child blocks or subnets${selectionDeleteGateFor(perms, true, true).disabled ? "" : " — delete those first"}`}
                              />
                            )}
                          </td>
                          <td
                            className="py-2 pr-4"
                            style={{ paddingLeft: `${indent + 16}px` }}
                          >
                            <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-foreground">
                              <Layers className="h-3.5 w-3.5 flex-shrink-0 text-violet-500" />
                              {b.network}
                              <RowTypeBadge kind="block" />
                            </span>
                          </td>
                          <td className="min-w-[10rem] px-4 py-2 break-words text-muted-foreground">
                            {b.name || (
                              <span className="text-muted-foreground/40">
                                —
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-2 text-muted-foreground/40">
                            —
                          </td>
                          <td className="px-4 py-2 text-muted-foreground/40">
                            —
                          </td>
                          <td className="px-4 py-2 tabular-nums text-muted-foreground">
                            <UsedIps
                              allocated={b.allocated_ips ?? 0}
                              total={b.total_ips ?? cidrSize(b.network)}
                            />
                          </td>
                          <td className="px-4 py-2">
                            <UtilizationBar
                              percent={b.utilization_percent}
                              uncountable={isUncountable(
                                b.total_ips ?? cidrSize(b.network),
                              )}
                            />
                          </td>
                          <td className="px-4 py-2 text-right tabular-nums text-muted-foreground">
                            {subnetSizeLabel(
                              b.total_ips ?? cidrSize(b.network),
                              b.network,
                            )}
                          </td>
                          <td className="px-4 py-2 text-muted-foreground/40">
                            —
                          </td>
                          {subnetCfDefs.map((def) => (
                            <td
                              key={def.name}
                              className="px-4 py-2 text-muted-foreground/40"
                            >
                              —
                            </td>
                          ))}
                          <td />
                        </tr>
                      );
                    }
                    if (item.type === "subnet" && item.subnet) {
                      const s = item.subnet;
                      return (
                        <tr
                          key={item.key}
                          onClick={() => onSelectSubnet(s)}
                          className={cn(
                            "border-b last:border-0 cursor-pointer hover:bg-muted/30",
                            selectedRowClass(selected.has(`subnet:${s.id}`)),
                          )}
                        >
                          <td
                            className="w-8 px-2 py-2"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <input
                              type="checkbox"
                              aria-label={`Select ${s.network}`}
                              checked={selected.has(`subnet:${s.id}`)}
                              onChange={() => toggleOne(`subnet:${s.id}`)}
                            />
                          </td>
                          <td
                            className="py-2 pr-4"
                            style={{ paddingLeft: `${indent + 16}px` }}
                          >
                            <span className="inline-flex items-center gap-1.5 font-mono font-medium">
                              <Network className="h-3.5 w-3.5 flex-shrink-0 text-blue-500" />
                              {s.network}
                              <RowTypeBadge kind="subnet" />
                            </span>
                          </td>
                          <td className="min-w-[10rem] px-4 py-2 break-words text-muted-foreground">
                            {s.name || (
                              <span className="text-muted-foreground/40">
                                —
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-2 text-muted-foreground">
                            {s.vlan?.router_name ?? (
                              <span className="text-muted-foreground/40">
                                —
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-2 text-muted-foreground">
                            {s.vlan ? (
                              <span>
                                {s.vlan.vlan_id}
                                {s.vlan.name && (
                                  <span className="ml-1 text-muted-foreground/70">
                                    ({s.vlan.name})
                                  </span>
                                )}
                              </span>
                            ) : s.vlan_id != null ? (
                              <span
                                className="text-muted-foreground/70"
                                title={`Legacy tag${canWriteSubnets ? " — assign a Router/VLAN from the Edit modal" : ""}`}
                              >
                                {s.vlan_id}
                              </span>
                            ) : (
                              <span className="text-muted-foreground/40">
                                —
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-2 tabular-nums text-muted-foreground">
                            <UsedIps
                              allocated={s.allocated_ips}
                              total={s.total_ips}
                            />
                          </td>
                          <td className="px-4 py-2">
                            <UtilizationBar
                              percent={s.utilization_percent}
                              uncountable={isUncountable(s.total_ips)}
                            />
                            <DaysToFull subnetId={s.id} />
                          </td>
                          <td className="px-4 py-2 text-right tabular-nums text-muted-foreground">
                            {subnetSizeLabel(s.total_ips, s.network)}
                          </td>
                          <td className="px-4 py-2">
                            <StatusBadge status={s.status} />
                          </td>
                          {subnetCfDefs.map((def) => (
                            <td
                              key={def.name}
                              className="px-4 py-2 text-muted-foreground"
                            >
                              {s.custom_fields?.[def.name] != null ? (
                                customFieldDisplay(s.custom_fields[def.name])
                              ) : (
                                <span className="text-muted-foreground/40">
                                  —
                                </span>
                              )}
                            </td>
                          ))}
                          <td />
                        </tr>
                      );
                    }
                    return null;
                  })}
                </tbody>
              </table>
            </div>
          );
        })()}
      </div>
    </div>
  );
}

// ─── Space Table View (right panel when space is selected) ────────────────────

// Flatten a block tree into ordered rows for the table view
interface TreeTableItem {
  type: "block" | "subnet";
  depth: number;
  block?: IPBlock;
  subnet?: Subnet;
  key: string;
}

function flattenToTableRows(nodes: BlockNode[], depth = 0): TreeTableItem[] {
  return nodes.flatMap((node) => [
    {
      type: "block" as const,
      depth,
      block: node.block,
      key: `b-${node.block.id}`,
    },
    ...flattenToTableRows(node.children, depth + 1),
    ...node.subnets.map(
      (s): TreeTableItem => ({
        type: "subnet",
        depth: depth + 1,
        subnet: s,
        key: `s-${s.id}`,
      }),
    ),
  ]);
}

function cidrSize(network: string): number {
  // #516 — pick the width from the address family. Using 32 for an IPv6
  // network (e.g. a /48) yielded 2^(32-48) = 2^-16, feeding garbage into
  // UsedIps whenever total_ips was null.
  const bits = network.includes(":") ? 128 : 32;
  const prefix = parseInt(network.split("/")[1] ?? String(bits));
  // Clamp out-of-range prefixes (e.g. /33 on IPv4, /129 on IPv6) to 0 so a
  // negative exponent can't feed a fractional "size" into UsedIps/UI.
  if (Number.isNaN(prefix) || prefix < 0 || prefix > bits) return 0;
  return Math.pow(2, bits - prefix);
}

/**
 * Renders multicast groups whose addresses fall within an IPBlock's
 * CIDR. Multicast groups are first-class entities (their own
 * ``multicast_group`` table) and don't fit the block/subnet/IP tree,
 * so this panel surfaces them in the block detail view with
 * click-through to ``/network/multicast?space=<space.id>`` for full
 * management.
 *
 * Hidden when the block contains zero matching groups so unicast
 * blocks stay clean. Wave-1 surface — wave 2 will render groups
 * inline as a row kind in the main tree alongside subnets.
 */
function ipv4InCidr(addr: string, cidr: string): boolean {
  // Ignore IPv6 / non-v4 addresses; multicast IPv6 ff00::/8 needs
  // a separate path in wave 2.
  const [base, prefStr] = cidr.split("/");
  const prefix = parseInt(prefStr ?? "32", 10);
  const toInt = (s: string): number | null => {
    const parts = s.split(".");
    if (parts.length !== 4) return null;
    let n = 0;
    for (const p of parts) {
      const v = parseInt(p, 10);
      if (Number.isNaN(v) || v < 0 || v > 255) return null;
      n = (n << 8) | v;
    }
    return n >>> 0;
  };
  const ai = toInt(addr);
  const bi = toInt(base);
  if (ai === null || bi === null) return false;
  if (prefix === 0) return true;
  const mask = prefix === 32 ? 0xffffffff : ~((1 << (32 - prefix)) - 1) >>> 0;
  return (ai & mask) === (bi & mask);
}

/**
 * True when ``cidr`` lies inside the multicast range — IPv4
 * ``224.0.0.0/4`` or IPv6 ``ff00::/8``. Used to swap the
 * tree-row icon from ``Layers`` to ``Radio`` for multicast
 * blocks so they're visually distinct.
 */
function isMulticastCidr(cidr: string): boolean {
  if (!cidr) return false;
  const base = cidr.split("/")[0] ?? "";
  if (base.includes(":")) {
    // IPv6 ff00::/8 — anything starting with "ff" (case-insensitive)
    return base.toLowerCase().startsWith("ff");
  }
  // IPv4: first octet 224..239 lies inside 224.0.0.0/4
  const first = parseInt(base.split(".")[0] ?? "0", 10);
  return first >= 224 && first <= 239;
}

function BgpBlockPanel({ block }: { block: IPBlock }) {
  const tenantUser = useTenantUser();
  const canRead = usePermissions().can("read", "bgp_lg_peer") && !tenantUser;
  const { data, isLoading } = useQuery({
    queryKey: ["bgp-lg-routes-by-block", block.id],
    queryFn: () =>
      lookingGlassApi.searchRoutes({
        matched_block_id: block.id,
        withdrawn: false,
        limit: 200,
      }),
    staleTime: 15_000,
    enabled: canRead,
  });
  if (!canRead || isLoading) return null;
  const items = data?.items ?? [];
  if (items.length === 0) return null;

  return (
    <div className="mb-3 rounded-md border bg-sky-50/40 dark:bg-sky-950/20">
      <div className="flex items-center justify-between gap-3 border-b px-4 py-2">
        <div className="flex items-center gap-2 text-sm font-semibold">
          BGP Routes
          <span className="text-xs font-normal text-muted-foreground">
            {items.length} route{items.length === 1 ? "" : "s"} covering{" "}
            {block.network}
          </span>
        </div>
        <Link
          to="/network/looking-glass"
          className="inline-flex items-center gap-1 rounded-md border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted"
        >
          Open Looking Glass →
        </Link>
      </div>
      <div className="p-2">
        <BgpRouteMiniTable items={items} />
      </div>
    </div>
  );
}

function MulticastGroupsPanel({
  space,
  block,
}: {
  space: IPSpace;
  block: IPBlock;
}) {
  const tenantUser = useTenantUser();
  const canRead = usePermissions().can("read", "multicast") && !tenantUser;
  const { data, isLoading } = useQuery({
    queryKey: ["multicast-groups", "by-space", space.id],
    queryFn: () =>
      multicastApi.list({ space_id: space.id, limit: 500, offset: 0 }),
    staleTime: 30_000,
    enabled: canRead,
  });

  if (!canRead || isLoading) return null;
  const allItems = data?.items ?? [];
  // Filter to addresses that fall inside this block's CIDR. The
  // backend list endpoint doesn't have a "by-CIDR" filter, so we
  // pull the per-space set (capped at 500) and slice client-side.
  const items = allItems.filter((g) => ipv4InCidr(g.address, block.network));
  const total = items.length;
  if (total === 0) return null;

  return (
    <div className="mb-3 rounded-md border bg-violet-50/40 dark:bg-violet-950/20">
      <div className="flex items-center justify-between gap-3 border-b px-4 py-2">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <Radio className="h-4 w-4 text-violet-600 dark:text-violet-400" />
          Multicast Groups
          <span className="text-xs font-normal text-muted-foreground">
            {total} group{total === 1 ? "" : "s"} in {block.network}
          </span>
        </div>
        <Link
          to={`/network/multicast?space=${space.id}`}
          className="inline-flex items-center gap-1 rounded-md border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted"
        >
          Manage Groups →
        </Link>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[480px] text-sm">
          <thead>
            <tr className="border-b text-xs text-muted-foreground">
              <th className="px-2 py-1.5 text-left font-medium">Address</th>
              <th className="px-2 py-1.5 text-left font-medium">Name</th>
              <th className="px-2 py-1.5 text-left font-medium">Application</th>
              <th className="w-24 px-2 py-1.5 text-right font-medium">VLAN</th>
            </tr>
          </thead>
          <tbody>
            {items.slice(0, 50).map((g) => (
              <tr
                key={g.id}
                className="border-b last:border-b-0 hover:bg-violet-100/40 dark:hover:bg-violet-900/30"
              >
                <td className="px-2 py-1.5 font-mono text-xs">
                  <Link
                    to={`/network/multicast?space=${space.id}`}
                    className="hover:underline"
                  >
                    {g.address}
                  </Link>
                </td>
                <td className="px-2 py-1.5">{g.name || "—"}</td>
                <td className="px-2 py-1.5 text-xs text-muted-foreground">
                  {g.application || "—"}
                </td>
                <td className="px-2 py-1.5 text-right text-xs text-muted-foreground">
                  {g.vlan_id ? "set" : "—"}
                </td>
              </tr>
            ))}
            {items.length > 50 && (
              <tr>
                <td
                  colSpan={4}
                  className="px-2 py-1.5 text-center text-xs text-muted-foreground"
                >
                  + {total - 50} more — use Manage Groups to see all
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function SpaceTableView({
  space,
  onSelectSubnet,
  onSelectBlock,
  onSpaceDeleted,
}: {
  space: IPSpace;
  onSelectSubnet: (subnet: Subnet) => void;
  onSelectBlock: (block: IPBlock) => void;
  onSpaceDeleted?: () => void;
}) {
  const qc = useQueryClient();
  // #1155 — the header's write actions, each on the write the server asks
  // for: PUT /spaces/{id} (Edit Space) takes a grant scoped to this one space
  // (#3039, #3134); POST /blocks (Add block) and POST /subnets (Add Subnet)
  // want the type-level write. The VRF badge's edit stays type-level: a
  // scoped holder may not repoint the space at another VRF.
  const perms = usePermissions();
  const canWriteSpaces = perms.can("write", "ip_space");
  const canEditSpace = perms.can("write", "ip_space", space.id);
  const canWriteBlocks = perms.can("write", "ip_block");
  const canWriteSubnets = perms.can("write", "subnet");
  // #3334: Sync DNS, as on a block: read on IP spaces and IP addresses for
  // the preview, write on IP spaces for Apply, all at the type level.
  const tenantRefusal = useTenantRefusal();
  const canDnsSync =
    !tenantRefusal &&
    perms.can("read", "ip_space") &&
    perms.can("read", "ip_address") &&
    canWriteSpaces;
  const {
    data: blocks,
    isLoading: blocksLoading,
    error: blocksError,
  } = useQuery({
    queryKey: ["blocks", space.id],
    queryFn: () => ipamApi.listBlocks(space.id),
  });

  const {
    data: subnets,
    isLoading: subnetsLoading,
    error: subnetsError,
  } = useQuery({
    queryKey: ["subnets", space.id],
    queryFn: () => ipamApi.listSubnets({ space_id: space.id }),
  });

  const tenantUser = useTenantUser();
  const { data: subnetCfDefs = [] } = useQuery({
    queryKey: ["custom-fields", "subnet"],
    queryFn: () => customFieldsApi.list("subnet"),
    enabled: !tenantUser,
  });

  // Selection holds either ``subnet:<id>`` or ``block:<id>`` so a single
  // bulk action can delete a mixed set. Only *leaf* blocks (no child blocks
  // or subnets) get a checkbox — deleting a non-leaf block would cascade
  // unpredictably or hit the FK RESTRICT on subnet.block_id.
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkOpen, setBulkOpen] = useState(false);
  const [showBulkDelete, setShowBulkDelete] = useState(false);
  // #2046 — what the delete dialog describes, frozen when it opens.
  const [bulkDeleteKeys, setBulkDeleteKeys] = useState<string[]>([]);
  const [bulkDeleteNetworks, setBulkDeleteNetworks] = useState(
    () => new Map<string, string>(),
  );
  const [showEditSpace, setShowEditSpace] = useState(false);
  const [showCreateBlock, setShowCreateBlock] = useState(false);
  const [showCreateSubnet, setShowCreateSubnet] = useState(false);
  const [showFindFree, setShowFindFree] = useState(false);
  const [findFreePrefill, setFindFreePrefill] = useState<{
    network: string;
    blockId: string;
  } | null>(null);
  const [showSplitSubnet, setShowSplitSubnet] = useState(false);
  const [showMergeSubnet, setShowMergeSubnet] = useState(false);
  const [showSpaceFilters, setShowSpaceFilters] = useState(false);
  const [spaceFilter, setSpaceFilter] = useState({
    network: "",
    name: "",
    router: "",
    vlan: "",
    status: "",
  });
  const [showDnsSync, setShowDnsSync] = useState(false);
  // #2135 — Sync DNS reads and writes the DNS server: hidden with core.dns off.
  const dnsOn = useModuleOn("core.dns");

  const [spaceBulkDeleteError, setSpaceBulkDeleteError] = useState<
    string | null
  >(null);
  const [spaceBulkDeleteNotice, setSpaceBulkDeleteNotice] = useState<
    string | null
  >(null);
  const bulkDeleteMut = useMutation({
    // allSettled on both phases so a single 409 (non-empty subnet/block)
    // doesn't hide the rest. Subnets first — a subnet hanging off a leaf
    // block would otherwise trip the block's RESTRICT FK.
    // #2046 — sends the keys the dialog was opened with (`bulkDeleteKeys`),
    // not the live selection, so the confirm describes exactly what goes out.
    mutationFn: async (keys: string[]) => {
      const subnetIds: string[] = [];
      const blockIds: string[] = [];
      for (const key of keys) {
        if (key.startsWith("subnet:"))
          subnetIds.push(key.slice("subnet:".length));
        else if (key.startsWith("block:"))
          blockIds.push(key.slice("block:".length));
      }
      const subnetResults = await Promise.allSettled(
        // The bulk-delete confirmation modal already made the
        // cascade explicit; pass force=true so we cascade through
        // any non-empty subnets the operator has acknowledged.
        subnetIds.map((id) => ipamApi.deleteSubnet(id, true)),
      );
      const blockResults = await Promise.allSettled(
        blockIds.map((id) => ipamApi.deleteBlock(id)),
      );
      type Fail = { id: string; kind: "subnet" | "block"; message: string };
      const failures: Fail[] = [];
      // #62: a covered delete returns 202 (a *fulfilled* response, not a
      // rejection) with a queued change-request instead of executing. The
      // old logic counted every non-rejected promise as deleted, silently
      // swallowing the queue. Inspect each fulfilled response's status.
      let queued = 0;
      const collect = (
        ids: string[],
        results: PromiseSettledResult<unknown>[],
        kind: "subnet" | "block",
      ) => {
        ids.forEach((id, i) => {
          const r = results[i];
          if (r.status === "rejected") {
            failures.push({
              id,
              kind,
              message: formatApiError(r.reason, "Unknown error"),
            });
          } else if (handleApprovalQueued(r.value)) {
            queued += 1;
          }
        });
      };
      collect(subnetIds, subnetResults, "subnet");
      collect(blockIds, blockResults, "block");
      return { failures, queued, total: subnetIds.length + blockIds.length };
    },
    onSuccess: ({ failures, queued, total }) => {
      qc.invalidateQueries({ queryKey: ["subnets", space.id] });
      qc.invalidateQueries({ queryKey: ["blocks", space.id] });
      if (queued > 0)
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
      const queuedNote =
        queued > 0 ? `${queued} of ${total} submitted for approval.` : null;
      if (failures.length === 0) {
        setSpaceBulkDeleteError(null);
        if (queued > 0) {
          // Some/all were queued — keep the modal open to show the
          // approval notice instead of reporting them deleted.
          setSpaceBulkDeleteNotice(queuedNote);
          setSelected(new Set());
          return;
        }
        setSelected(new Set());
        setShowBulkDelete(false);
        setSpaceBulkDeleteNotice(null);
        return;
      }
      if (queued === 0) {
        // #2046 — a retry resends only what failed: the rest are already in
        // Trash, and resending them would report them as new failures.
        const failed = failures.map((f) => `${f.kind}:${f.id}`);
        setBulkDeleteKeys(failed);
        setSelected(new Set(failed));
      }
      const lookup = new Map<string, string>();
      (subnets ?? []).forEach((s) => lookup.set(s.id, s.network));
      (blocks ?? []).forEach((b) => lookup.set(b.id, b.network));
      const detail = failures
        .map((f) => `• ${f.kind} ${lookup.get(f.id) ?? f.id}: ${f.message}`)
        .join("\n");
      setSpaceBulkDeleteNotice(queuedNote);
      setSpaceBulkDeleteError(
        `${failures.length} of ${countNoun(total, "item")} could not be deleted:\n${detail}`,
      );
    },
  });

  const toggleOne = (key: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const isLoading = blocksLoading || subnetsLoading;
  const rows =
    blocks && subnets
      ? flattenToTableRows(buildBlockTree(blocks, subnets, null))
      : [];

  // A block is a "leaf" when nothing else is anchored to it. Safe to delete
  // directly; the FK RESTRICT on child subnets and the CASCADE on child
  // blocks both stay dormant when the set is empty.
  const leafBlockIds = new Set<string>();
  if (blocks && subnets) {
    const subnetBlockParents = new Set(subnets.map((s) => s.block_id));
    const blockParents = new Set(
      blocks.map((b) => b.parent_block_id).filter((p): p is string => !!p),
    );
    for (const b of blocks) {
      if (!subnetBlockParents.has(b.id) && !blockParents.has(b.id)) {
        leafBlockIds.add(b.id);
      }
    }
  }
  const selectedCount = selected.size;
  const hasBlocksSelected = [...selected].some((k) => k.startsWith("block:"));
  const selectedSubnetIds = [...selected]
    .filter((k) => k.startsWith("subnet:"))
    .map((k) => k.slice("subnet:".length));
  // #3384: Bulk Edit, Split… and Merge… ask write on subnets at the type
  // level, as on a block's selection.
  const subnetWriteGate = permissionGate(canWriteSubnets, NEEDS_SUBNET_WRITE);
  // #3884: Delete (n), as on a block's selection.
  const selectionDeleteGate = selectionDeleteGateFor(
    perms,
    selectedSubnetIds.length > 0,
    hasBlocksSelected,
  );

  const hasSpaceFilter = Object.values(spaceFilter).some(Boolean);
  const filteredSpaceRows = hasSpaceFilter
    ? rows.filter((item) => {
        if (item.type === "block" && item.block) {
          const b = item.block;
          if (spaceFilter.network && !b.network.includes(spaceFilter.network))
            return false;
          if (
            spaceFilter.name &&
            !(b.name ?? "")
              .toLowerCase()
              .includes(spaceFilter.name.toLowerCase())
          )
            return false;
          return true;
        }
        if (item.type === "subnet" && item.subnet) {
          const s = item.subnet;
          if (spaceFilter.network && !s.network.includes(spaceFilter.network))
            return false;
          if (
            spaceFilter.name &&
            !(s.name ?? "")
              .toLowerCase()
              .includes(spaceFilter.name.toLowerCase())
          )
            return false;
          if (
            spaceFilter.router &&
            !(s.vlan?.router_name ?? "")
              .toLowerCase()
              .includes(spaceFilter.router.toLowerCase())
          )
            return false;
          if (
            spaceFilter.vlan &&
            !(
              String(s.vlan_id ?? "").includes(spaceFilter.vlan) ||
              (s.vlan?.name ?? "")
                .toLowerCase()
                .includes(spaceFilter.vlan.toLowerCase())
            )
          )
            return false;
          if (spaceFilter.status && s.status !== spaceFilter.status)
            return false;
          return true;
        }
        return true;
      })
    : rows;

  // #6635 — the space's own rows, not the filtered ones: a filter that matches
  // nothing keeps the table and its boxes.
  const isEmpty = !isLoading && rows.length === 0;

  const selectableKeysInView = [
    ...filteredSpaceRows
      .filter((r) => r.type === "subnet" && r.subnet)
      .map((r) => `subnet:${r.subnet!.id}`),
    ...filteredSpaceRows
      .filter(
        (r) => r.type === "block" && r.block && leafBlockIds.has(r.block.id),
      )
      .map((r) => `block:${r.block!.id}`),
  ];
  const allSelected =
    selectableKeysInView.length > 0 &&
    selectableKeysInView.every((k) => selected.has(k));
  const toggleAll = () =>
    setSelected(allSelected ? new Set() : new Set(selectableKeysInView));

  return (
    <div className="flex flex-1 flex-col overflow-hidden">
      <div className="border-b px-6 py-3">
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 pb-2">
          <div className="min-w-[12rem] flex-1">
            <BreadcrumbPills
              items={[{ label: space.name, variant: "space" }]}
            />
          </div>
          <div className="flex max-w-full shrink-0 flex-wrap items-center justify-end gap-2">
            {selected.size > 0 && (
              <>
                {!hasBlocksSelected && (
                  <HeaderButton
                    icon={Pencil}
                    onClick={() => setBulkOpen(true)}
                    title="Bulk-edit applies to subnets only"
                    {...subnetWriteGate}
                  >
                    Bulk Edit ({selectedCount})
                  </HeaderButton>
                )}
                {!hasBlocksSelected && selectedSubnetIds.length === 1 && (
                  <HeaderButton
                    onClick={() => setShowSplitSubnet(true)}
                    title="Split this subnet into 2^k aligned children"
                    {...subnetWriteGate}
                  >
                    Split…
                  </HeaderButton>
                )}
                {!hasBlocksSelected && selectedSubnetIds.length >= 2 && (
                  <HeaderButton
                    onClick={() => setShowMergeSubnet(true)}
                    title="Merge contiguous sibling subnets"
                    {...subnetWriteGate}
                  >
                    Merge…
                  </HeaderButton>
                )}
                <HeaderButton
                  variant="destructive"
                  icon={Trash2}
                  onClick={() => {
                    setBulkDeleteKeys([...selected]);
                    setBulkDeleteNetworks(
                      networksByKey(subnets ?? [], blocks ?? []),
                    );
                    setShowBulkDelete(true);
                  }}
                  {...selectionDeleteGate}
                >
                  Delete ({selectedCount})
                </HeaderButton>
              </>
            )}
            {dnsOn && (
              <HeaderButton
                icon={Globe2}
                onClick={() => setShowDnsSync(true)}
                title="Reconcile IPAM-managed DNS records across every subnet in this space"
                {...permissionGate(
                  canDnsSync,
                  tenantRefusal ?? NEEDS_SPACE_DNS_SYNC,
                )}
              >
                Sync DNS
              </HeaderButton>
            )}
            <ExportButton scope={{ space_id: space.id }} label="Export" />
            <PopulateFromDnsButton
              scope={{ space_id: space.id }}
              label={space.name}
              canWrite={perms.can("write", "subnet")}
              onCommitted={() => {
                qc.invalidateQueries({ queryKey: ["addresses"] });
                qc.invalidateQueries({ queryKey: ["subnets"] });
                qc.invalidateQueries({ queryKey: ["blocks"] });
              }}
            />
            {/* Add block is a primary space-level structural action (blocks are
                the top-level child of a space), so it sits as a visible button
                next to Add Subnet rather than hidden in a Tools ▾ dropdown
                (#538). Find Free is a low-frequency read; promoted out too so we
                don't leave a single-item dropdown. Ordering grammar per #465. */}
            <HeaderButton
              icon={Search}
              onClick={() => setShowFindFree(true)}
              title="Find unused CIDRs in this space"
            >
              Find Free…
            </HeaderButton>
            <HeaderButton
              icon={Pencil}
              onClick={() => setShowEditSpace(true)}
              {...permissionGate(canEditSpace, NEEDS_SPACE_WRITE)}
            >
              Edit Space
            </HeaderButton>
            <HeaderButton
              icon={Layers}
              onClick={() => setShowCreateBlock(true)}
              title="Add a top-level block to this space"
              {...permissionGate(canWriteBlocks, NEEDS_BLOCK_WRITE)}
            >
              Add block
            </HeaderButton>
            <HeaderButton
              variant="primary"
              icon={Plus}
              onClick={() => setShowCreateSubnet(true)}
              {...permissionGate(canWriteSubnets, NEEDS_SUBNET_WRITE)}
            >
              Add Subnet
            </HeaderButton>
          </div>
        </div>
        <div>
          <h2 className="text-base font-semibold">{space.name}</h2>
          {space.description && (
            <p className="text-xs text-muted-foreground">{space.description}</p>
          )}
          <SpaceVrfBadges
            space={space}
            onEdit={canWriteSpaces ? () => setShowEditSpace(true) : undefined}
          />
        </div>
      </div>
      <div className="flex-1 overflow-auto">
        {isLoading ? (
          <p className="px-6 py-4 text-sm text-muted-foreground">Loading…</p>
        ) : isEmpty ? (
          <p className="px-6 py-4 text-sm text-muted-foreground">
            {blocksError != null || subnetsError != null ? (
              <ListReadError
                error={blocksError ?? subnetsError}
                what={
                  blocksError != null && subnetsError != null
                    ? "this space's blocks and subnets"
                    : blocksError != null
                      ? "this space's blocks"
                      : "this space's subnets"
                }
              />
            ) : listsNarrowed(perms) ? (
              NARROWED_NOTE
            ) : (
              "No blocks or subnets in this space yet."
            )}
          </p>
        ) : (
          <div className="overflow-x-auto">
            {blocksError == null &&
              subnetsError == null &&
              listsNarrowed(perms) && (
                <p className="px-6 py-2 text-xs text-muted-foreground">
                  {NARROWED_NOTE}
                </p>
              )}
            {/* One of the two reads answered and the other was refused: the
                rows shown are not the whole space (#3337). */}
            {(blocksError != null || subnetsError != null) && (
              <p className="px-6 py-2 text-xs">
                <ListReadError
                  error={blocksError ?? subnetsError}
                  what={
                    blocksError != null
                      ? "this space's blocks"
                      : "this space's subnets"
                  }
                />
              </p>
            )}
            <table className="w-full min-w-[720px] text-sm">
              <thead>
                <tr className="border-b bg-muted/40 text-xs">
                  <th className="w-8 px-2 py-2 text-left">
                    <input
                      type="checkbox"
                      aria-label="Select all selectable rows"
                      checked={allSelected}
                      onChange={toggleAll}
                      disabled={selectableKeysInView.length === 0}
                    />
                  </th>
                  {(
                    [
                      "Network",
                      "Name",
                      "Router",
                      "VLAN",
                      "Used IPs",
                      "Utilization",
                      "Size",
                      "Status",
                    ] as const
                  ).map((col) => {
                    const filterKey =
                      col === "Network"
                        ? "network"
                        : col === "Name"
                          ? "name"
                          : col === "Router"
                            ? "router"
                            : col === "VLAN"
                              ? "vlan"
                              : col === "Status"
                                ? "status"
                                : null;
                    const hasFilter = filterKey
                      ? !!spaceFilter[filterKey as keyof typeof spaceFilter]
                      : false;
                    const isFilterable = filterKey !== null;
                    return (
                      <th
                        key={col}
                        className={cn(
                          "px-4 py-2 font-medium text-muted-foreground",
                          col === "Size" ? "text-right" : "text-left",
                        )}
                      >
                        <span className="inline-flex items-center gap-1">
                          {col}
                          {isFilterable && (
                            <button
                              onClick={() => setShowSpaceFilters((v) => !v)}
                              title={`Filter by ${col}`}
                              className={cn(
                                "rounded p-0.5 hover:bg-accent",
                                hasFilter
                                  ? "text-primary"
                                  : showSpaceFilters || hasSpaceFilter
                                    ? "text-primary/50"
                                    : "text-muted-foreground/40 hover:text-muted-foreground",
                              )}
                            >
                              <Filter className="h-2.5 w-2.5" />
                            </button>
                          )}
                        </span>
                      </th>
                    );
                  })}
                  {subnetCfDefs.map((def) => (
                    <th
                      key={def.name}
                      className="px-4 py-2 text-left font-medium text-muted-foreground"
                    >
                      {def.label}
                    </th>
                  ))}
                  <th className="px-4 py-2 text-right">
                    {hasSpaceFilter && (
                      <button
                        onClick={(e) => {
                          handOffFocusOnRemove(e.currentTarget);
                          setSpaceFilter({
                            network: "",
                            name: "",
                            router: "",
                            vlan: "",
                            status: "",
                          });
                        }}
                        title="Clear all filters"
                        className="rounded p-0.5 text-primary hover:text-destructive"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    )}
                  </th>
                </tr>
                {showSpaceFilters && (
                  <tr className="border-b bg-muted/10 text-xs">
                    <td />
                    {(
                      [
                        "Network",
                        "Name",
                        "Router",
                        "VLAN",
                        "Used IPs",
                        "Utilization",
                        "Size",
                        "Status",
                      ] as const
                    ).map((col) => {
                      const filterKey =
                        col === "Network"
                          ? "network"
                          : col === "Name"
                            ? "name"
                            : col === "Router"
                              ? "router"
                              : col === "VLAN"
                                ? "vlan"
                                : col === "Status"
                                  ? "status"
                                  : null;
                      if (!filterKey) return <td key={col} />;
                      if (filterKey === "status") {
                        return (
                          <td key={col} className="px-2 py-1">
                            <select
                              value={spaceFilter.status}
                              onChange={(e) =>
                                setSpaceFilter((f) => ({
                                  ...f,
                                  status: e.target.value,
                                }))
                              }
                              className="w-full rounded border border-border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                            >
                              <option value="">All</option>
                              {SUBNET_STATUSES.map((s) => (
                                <option key={s} value={s}>
                                  {s}
                                </option>
                              ))}
                            </select>
                          </td>
                        );
                      }
                      return (
                        <td key={col} className="px-2 py-1">
                          <input
                            type="text"
                            value={
                              spaceFilter[filterKey as keyof typeof spaceFilter]
                            }
                            onChange={(e) =>
                              setSpaceFilter((f) => ({
                                ...f,
                                [filterKey]: e.target.value,
                              }))
                            }
                            placeholder="Filter…"
                            aria-label="Filter"
                            className="w-full rounded border border-border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                          />
                        </td>
                      );
                    })}
                    {subnetCfDefs.map((def) => (
                      <td key={def.name} />
                    ))}
                    <td />
                  </tr>
                )}
              </thead>
              <tbody className={zebraBodyCls}>
                {filteredSpaceRows.length === 0 && (
                  <tr>
                    <td
                      colSpan={10 + subnetCfDefs.length}
                      className="px-6 py-6 text-left text-sm text-muted-foreground"
                    >
                      No results match the active filters.
                    </td>
                  </tr>
                )}
                {filteredSpaceRows.map((item) => {
                  const indent = item.depth * 20;
                  if (item.type === "block" && item.block) {
                    const b = item.block;
                    const size = cidrSize(b.network);
                    const isLeaf = leafBlockIds.has(b.id);
                    const key = `block:${b.id}`;
                    return (
                      <tr
                        key={item.key}
                        onClick={() => onSelectBlock(b)}
                        className={cn(
                          "border-b last:border-0 cursor-pointer hover:bg-muted/30 bg-muted/10",
                          selectedRowClass(selected.has(key)),
                        )}
                      >
                        <td
                          className="w-8 px-2 py-2"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {isLeaf ? (
                            <input
                              type="checkbox"
                              aria-label={`Select block ${b.network}`}
                              checked={selected.has(key)}
                              onChange={() => toggleOne(key)}
                            />
                          ) : (
                            <span
                              className="inline-block h-3.5 w-3.5"
                              title={`Block has child blocks or subnets${selectionDeleteGateFor(perms, true, true).disabled ? "" : " — delete those first"}`}
                            />
                          )}
                        </td>
                        <td
                          className="py-2 pr-4"
                          style={{ paddingLeft: `${indent + 16}px` }}
                        >
                          <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-foreground">
                            <Layers className="h-3.5 w-3.5 flex-shrink-0 text-violet-500" />
                            {b.network}
                            <RowTypeBadge kind="block" />
                          </span>
                        </td>
                        <td className="px-4 py-2 text-muted-foreground">
                          {b.name || (
                            <span className="text-muted-foreground/40">—</span>
                          )}
                        </td>
                        <td className="px-4 py-2 text-muted-foreground/40">
                          —
                        </td>
                        <td className="px-4 py-2 text-muted-foreground/40">
                          —
                        </td>
                        <td className="px-4 py-2 tabular-nums text-muted-foreground">
                          <UsedIps
                            allocated={b.allocated_ips ?? 0}
                            total={b.total_ips ?? size}
                          />
                        </td>
                        <td className="px-4 py-2">
                          <UtilizationBar
                            percent={b.utilization_percent}
                            uncountable={isUncountable(b.total_ips ?? size)}
                          />
                        </td>
                        <td className="px-4 py-2 text-right tabular-nums text-muted-foreground">
                          {subnetSizeLabel(b.total_ips ?? size, b.network)}
                        </td>
                        <td className="px-4 py-2 text-muted-foreground/40">
                          —
                        </td>
                        {subnetCfDefs.map((def) => (
                          <td
                            key={def.name}
                            className="px-4 py-2 text-muted-foreground/40"
                          >
                            —
                          </td>
                        ))}
                      </tr>
                    );
                  }
                  if (item.type === "subnet" && item.subnet) {
                    const s = item.subnet;
                    const key = `subnet:${s.id}`;
                    return (
                      <tr
                        key={item.key}
                        onClick={() => onSelectSubnet(s)}
                        className="border-b last:border-0 cursor-pointer hover:bg-muted/30"
                      >
                        <td
                          className="w-8 px-2 py-2"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <input
                            type="checkbox"
                            aria-label={`Select ${s.network}`}
                            checked={selected.has(key)}
                            onChange={() => toggleOne(key)}
                          />
                        </td>
                        <td
                          className="py-2 pr-4"
                          style={{ paddingLeft: `${indent + 16}px` }}
                        >
                          <span className="inline-flex items-center gap-1.5 font-mono font-medium">
                            <Network className="h-3.5 w-3.5 flex-shrink-0 text-blue-500" />
                            {s.network}
                            <RowTypeBadge kind="subnet" />
                          </span>
                        </td>
                        <td className="px-4 py-2 text-muted-foreground">
                          {s.name || (
                            <span className="text-muted-foreground/40">—</span>
                          )}
                        </td>
                        <td className="px-4 py-2 text-muted-foreground">
                          {s.vlan?.router_name ?? (
                            <span className="text-muted-foreground/40">—</span>
                          )}
                        </td>
                        <td className="px-4 py-2 text-muted-foreground">
                          {s.vlan ? (
                            <span>
                              {s.vlan.vlan_id}
                              {s.vlan.name && (
                                <span className="ml-1 text-muted-foreground/70">
                                  ({s.vlan.name})
                                </span>
                              )}
                            </span>
                          ) : s.vlan_id != null ? (
                            <span
                              className="text-muted-foreground/70"
                              title={`Legacy tag${canWriteSubnets ? " — assign a Router/VLAN from the Edit modal" : ""}`}
                            >
                              {s.vlan_id}
                            </span>
                          ) : (
                            <span className="text-muted-foreground/40">—</span>
                          )}
                        </td>
                        <td className="px-4 py-2 tabular-nums text-muted-foreground">
                          <UsedIps
                            allocated={s.allocated_ips}
                            total={s.total_ips}
                          />
                        </td>
                        <td className="px-4 py-2">
                          <UtilizationBar
                            percent={s.utilization_percent}
                            uncountable={isUncountable(s.total_ips)}
                          />
                          <DaysToFull subnetId={s.id} />
                        </td>
                        <td className="px-4 py-2 text-right tabular-nums text-muted-foreground">
                          {subnetSizeLabel(s.total_ips, s.network)}
                        </td>
                        <td className="px-4 py-2">
                          <StatusBadge status={s.status} />
                        </td>
                        {subnetCfDefs.map((def) => (
                          <td
                            key={def.name}
                            className="px-4 py-2 text-muted-foreground"
                          >
                            {s.custom_fields?.[def.name] != null ? (
                              customFieldDisplay(s.custom_fields[def.name])
                            ) : (
                              <span className="text-muted-foreground/40">
                                —
                              </span>
                            )}
                          </td>
                        ))}
                      </tr>
                    );
                  }
                  return null;
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {bulkOpen && (
        <BulkEditSubnetsModal
          subnetIds={Array.from(selected)
            .filter((k) => k.startsWith("subnet:"))
            .map((k) => k.slice("subnet:".length))}
          onClose={() => setBulkOpen(false)}
          onDone={() => {
            setBulkOpen(false);
            setSelected(new Set());
          }}
        />
      )}
      {showEditSpace && (
        <EditSpaceModal
          space={space}
          onClose={() => {
            setShowEditSpace(false);
            qc.invalidateQueries({ queryKey: ["spaces"] });
          }}
          onDeleted={() => {
            setShowEditSpace(false);
            onSpaceDeleted?.();
          }}
        />
      )}
      {showCreateBlock && (
        <CreateBlockModal
          spaceId={space.id}
          onClose={() => setShowCreateBlock(false)}
        />
      )}
      {showCreateSubnet && (
        <CreateSubnetModal
          spaceId={space.id}
          defaultBlockId={findFreePrefill?.blockId}
          defaultNetwork={findFreePrefill?.network}
          onClose={() => {
            setShowCreateSubnet(false);
            setFindFreePrefill(null);
          }}
        />
      )}
      {showFindFree && (
        <FindFreeModal
          space={space}
          canCreate={canWriteSubnets}
          onClose={() => setShowFindFree(false)}
          onPickCidr={(cidr, blockId) => {
            setFindFreePrefill({ network: cidr, blockId });
            setShowFindFree(false);
            setShowCreateSubnet(true);
          }}
        />
      )}
      {showSplitSubnet &&
        (() => {
          const sn = subnets?.find((s) => s.id === selectedSubnetIds[0]);
          return sn ? (
            <SplitSubnetModal
              subnet={sn}
              onClose={() => setShowSplitSubnet(false)}
              onCommitted={() => {
                setShowSplitSubnet(false);
                setSelected(new Set());
                qc.invalidateQueries({ queryKey: ["subnets", space.id] });
                qc.invalidateQueries({ queryKey: ["blocks"] });
              }}
            />
          ) : null;
        })()}
      {showMergeSubnet &&
        (() => {
          const sn = subnets?.find((s) => s.id === selectedSubnetIds[0]);
          return sn ? (
            <MergeSubnetSiblingPicker
              subnet={sn}
              onClose={() => setShowMergeSubnet(false)}
              onCommitted={() => {
                setShowMergeSubnet(false);
                setSelected(new Set());
                qc.invalidateQueries({ queryKey: ["subnets", space.id] });
                qc.invalidateQueries({ queryKey: ["blocks"] });
              }}
            />
          ) : null;
        })()}
      {showBulkDelete &&
        (() => {
          const subnetCount = bulkDeleteKeys.filter((k) =>
            k.startsWith("subnet:"),
          ).length;
          const blockCount = bulkDeleteKeys.filter((k) =>
            k.startsWith("block:"),
          ).length;
          const parts: string[] = [];
          if (subnetCount)
            parts.push(`${subnetCount} subnet${subnetCount === 1 ? "" : "s"}`);
          if (blockCount)
            parts.push(`${blockCount} block${blockCount === 1 ? "" : "s"}`);
          const summary = parts.join(" + ");
          return (
            <ConfirmDestroyModal
              title={`Delete ${summary}`}
              description={`This will move ${summary} to Trash.${namedSentence(bulkDeleteKeys, bulkDeleteNetworks)} A superadmin can restore them from Administration → Trash within 30 days. Only leaf blocks (no child blocks or subnets) are selectable.`}
              checkLabel={`I understand ${summary} will be moved to Trash.`}
              isPending={bulkDeleteMut.isPending}
              error={spaceBulkDeleteError}
              notice={spaceBulkDeleteNotice}
              onClose={() => {
                setShowBulkDelete(false);
                setBulkDeleteKeys([]);
                setSpaceBulkDeleteError(null);
                setSpaceBulkDeleteNotice(null);
                bulkDeleteMut.reset();
              }}
              onConfirm={() => {
                setSpaceBulkDeleteError(null);
                setSpaceBulkDeleteNotice(null);
                bulkDeleteMut.mutate(bulkDeleteKeys);
              }}
            />
          );
        })()}
      {showDnsSync && (
        <DnsSyncModal
          scope={{ kind: "space", id: space.id, label: space.name }}
          onClose={() => setShowDnsSync(false)}
        />
      )}
    </div>
  );
}

// ─── Bulk-edit Modal ─────────────────────────────────────────────────────────

export function BulkEditSubnetsModal({
  subnetIds,
  onClose,
  onDone,
}: {
  subnetIds: string[];
  onClose: () => void;
  onDone: () => void;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [statusVal, setStatusVal] = useState("");
  const [vlanId, setVlanId] = useState("");
  const [customFields, setCustomFields] = useState<Record<string, unknown>>({});
  // Per-custom-field opt-in: only ticked keys are sent in the merge payload.
  const [cfOptIn, setCfOptIn] = useState<Record<string, boolean>>({});
  const [editCustomFields, setEditCustomFields] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const tenantUser = useTenantUser();
  const { data: cfDefs = [] } = useQuery({
    queryKey: ["custom-fields", "subnet"],
    queryFn: () => customFieldsApi.list("subnet"),
    enabled: !tenantUser,
  });

  const mut = useMutation({
    mutationFn: () => {
      assertBoxesComplete();
      const changes: Record<string, unknown> = {};
      if (name.trim()) changes.name = name.trim();
      if (description.trim()) changes.description = description.trim();
      if (statusVal) changes.status = statusVal;
      if (vlanId.trim()) {
        const n = Number(vlanId);
        if (Number.isNaN(n)) throw new Error("VLAN ID must be a number");
        changes.vlan_id = n;
      }
      if (editCustomFields) {
        const cfObj = bulkCustomFieldChanges(cfOptIn, customFields);
        if (Object.keys(cfObj).length > 0) changes.custom_fields = cfObj;
      }
      if (Object.keys(changes).length === 0) {
        throw new Error("Set at least one field to apply");
      }
      return ipamApi.bulkEditSubnets(subnetIds, changes);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["subnets"] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      onDone();
    },
    // #3384: the server's reason, not axios's "Request failed with status
    // code N". The checks above throw plain errors, said word for word.
    onError: (e: Error) => setError(formatApiError(e, "Bulk edit failed")),
  });

  return (
    // #516 — use the shared draggable Modal (drag handle + Esc + correct
    // backdrop) instead of a raw fixed div, per the project modal convention.
    <Modal
      title={`Bulk edit ${subnetIds.length} subnet${subnetIds.length === 1 ? "" : "s"}`}
      onClose={onClose}
    >
      <p className="mb-3 text-xs text-muted-foreground">
        Leave a field blank to keep it unchanged. Custom fields are merged: only
        the ones you tick are written.
      </p>
      <div className="space-y-3 text-sm">
        <label className="block">
          <span className="mb-1 block text-xs text-muted-foreground">Name</span>
          <input
            className="w-full rounded border bg-background px-2 py-1"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label className="block">
          <span className="mb-1 block text-xs text-muted-foreground">
            Description
          </span>
          <input
            className="w-full rounded border bg-background px-2 py-1"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </label>
        <label className="block">
          <span className="mb-1 block text-xs text-muted-foreground">
            Status
          </span>
          <select
            className="w-full rounded border bg-background px-2 py-1"
            value={statusVal}
            onChange={(e) => setStatusVal(e.target.value)}
          >
            <option value="">—</option>
            <option value="active">active</option>
            <option value="deprecated">deprecated</option>
            <option value="reserved">reserved</option>
            <option value="quarantine">quarantine</option>
          </select>
        </label>
        <label className="block">
          <span className="mb-1 block text-xs text-muted-foreground">
            VLAN ID
          </span>
          <input
            className="w-full rounded border bg-background px-2 py-1"
            value={vlanId}
            onChange={(e) => setVlanId(e.target.value)}
            inputMode="numeric"
          />
        </label>
        <BulkCustomFieldsSection
          definitions={cfDefs}
          enabled={editCustomFields}
          onEnabledChange={setEditCustomFields}
          optIn={cfOptIn}
          onOptInChange={setCfOptIn}
          values={customFields}
          onValuesChange={setCustomFields}
          target="selected subnets"
        />
      </div>
      {error && <FormError className="mt-2">{error}</FormError>}
      <div className="mt-4 flex justify-end gap-2">
        <button
          onClick={onClose}
          className="rounded border px-3 py-1 text-xs hover:bg-muted"
        >
          Cancel
        </button>
        <button
          disabled={mut.isPending}
          onClick={() => {
            setError(null);
            mut.mutate();
          }}
          className="rounded bg-primary px-3 py-1 text-xs font-medium text-primary-foreground disabled:opacity-50"
        >
          {mut.isPending ? "Applying…" : "Apply"}
        </button>
      </div>
    </Modal>
  );
}

// ─── Space Section in tree ────────────────────────────────────────────────────

export function SpaceSection({
  space,
  selectedSubnetId,
  selectedBlockId,
  isSpaceSelected,
  onSelectSpace,
  onSelectSubnet,
  onSelectBlock,
  onAllocateIp,
  filter = "",
  onHiddenChange,
}: {
  space: IPSpace;
  selectedSubnetId: string | null;
  selectedBlockId: string | null;
  isSpaceSelected: boolean;
  onSelectSpace: () => void;
  onSelectSubnet: (subnet: Subnet | null) => void;
  onSelectBlock: (b: IPBlock) => void;
  onAllocateIp?: (s: Subnet) => void;
  // Tree quick-filter — case-insensitive substring over network + name.
  // When set, non-matching nodes are hidden, ancestors of matches are kept
  // so the path renders, and the whole space auto-expands.
  filter?: string;
  // Told whether the quick-filter hides this whole space (read, and nothing
  // in it matches), so the tree can say nothing matched (#2994).
  onHiddenChange?: (spaceId: string, hidden: boolean) => void;
}) {
  const [expanded, setExpanded] = useSessionState<boolean>(
    `spatium.ipam.expandedSpace.${space.id}`,
    true,
  );
  const filterQ = filter.trim().toLowerCase();
  const filtering = filterQ.length > 0;
  // A match on the space's own name/description reveals the entire space
  // (rather than hiding it because no inner block/subnet happened to match).
  const spaceMatches =
    filtering &&
    (space.name.toLowerCase().includes(filterQ) ||
      (space.description ?? "").toLowerCase().includes(filterQ));
  const [showAllTop, setShowAllTop] = useState(false);
  const [showCreateSubnet, setShowCreateSubnet] = useState<
    string | true | false
  >(false); // string = default block_id
  const [showCreateBlock, setShowCreateBlock] = useState<string | true | false>(
    false,
  ); // string = parent block_id
  const [showEditSpace, setShowEditSpace] = useState(false);
  const [editBlock, setEditBlock] = useState<IPBlock | null>(null);
  const [subnetToDelete, setSubnetToDelete] = useState<Subnet | null>(null);
  const [blockToDelete, setBlockToDelete] = useState<IPBlock | null>(null);
  const [dndError, setDndError] = useState<string | null>(null);
  // The move error's Dismiss hands focus back to this space's own row in
  // the tree (#5320); left to the default it would reach past the tree
  // into the detail pane's address table.
  const spaceButtonRef = useRef<HTMLButtonElement>(null);
  const qc = useQueryClient();
  // #3392 — the right-click New / Edit items ask what the header's twins ask.
  // Edit Space names the space: a grant scoped to it may edit it (#3039).
  const perms = usePermissions();
  const canEditSpace = perms.can("write", "ip_space", space.id);
  const canWriteBlocks = perms.can("write", "ip_block");
  const canWriteSubnets = perms.can("write", "subnet");
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
    useSensor(KeyboardSensor),
  );

  const {
    data: subnets,
    isLoading,
    error: subnetsError,
  } = useQuery({
    queryKey: ["subnets", space.id],
    queryFn: () => ipamApi.listSubnets({ space_id: space.id }),
    enabled: expanded || filtering,
  });

  const { data: blocks, error: blocksError } = useQuery({
    queryKey: ["blocks", space.id],
    queryFn: () => ipamApi.listBlocks(space.id),
    enabled: expanded || filtering,
  });

  // Apply the quick-filter: keep matching subnets/blocks plus every ancestor
  // block of a match (so the tree path stays intact). Returns the originals
  // untouched when no filter is active.
  const { treeBlocks, treeSubnets, matchCount } = useMemo(() => {
    const allBlocks = blocks ?? [];
    const allSubnets = subnets ?? [];
    // No filter, or the space name itself matched → show the whole space
    // unfiltered.
    if (!filtering || spaceMatches) {
      return {
        treeBlocks: allBlocks,
        treeSubnets: allSubnets,
        matchCount: allBlocks.length + allSubnets.length,
      };
    }
    const hit = (network: string, name?: string | null) =>
      network.toLowerCase().includes(filterQ) ||
      (name ?? "").toLowerCase().includes(filterQ);
    const byId = new Map(allBlocks.map((b) => [b.id, b]));
    // When a BLOCK matches, reveal its whole subtree (child blocks + their
    // subnets) so a matched container doesn't render as an empty leaf —
    // searching for a block means "show me what's in it".
    const childrenByParent = new Map<string, IPBlock[]>();
    for (const b of allBlocks) {
      if (!b.parent_block_id) continue;
      const arr = childrenByParent.get(b.parent_block_id);
      if (arr) arr.push(b);
      else childrenByParent.set(b.parent_block_id, [b]);
    }
    const inMatchedSubtree = new Set<string>();
    const stack = allBlocks
      .filter((b) => hit(b.network, b.name))
      .map((b) => b.id);
    while (stack.length) {
      const id = stack.pop() as string;
      if (inMatchedSubtree.has(id)) continue;
      inMatchedSubtree.add(id);
      for (const c of childrenByParent.get(id) ?? []) stack.push(c.id);
    }
    const keep = new Set<string>(inMatchedSubtree);
    const addAncestors = (parentId: string | null | undefined) => {
      let cur = parentId ?? null;
      while (cur && !keep.has(cur)) {
        keep.add(cur);
        cur = byId.get(cur)?.parent_block_id ?? null;
      }
    };
    // A subnet is kept if it matches by text, or it sits inside a matched
    // block's subtree.
    const keptSubnets = allSubnets.filter(
      (s) =>
        hit(s.network, s.name) ||
        (s.block_id != null && inMatchedSubtree.has(s.block_id)),
    );
    for (const s of keptSubnets) addAncestors(s.block_id);
    for (const id of inMatchedSubtree)
      addAncestors(byId.get(id)?.parent_block_id);
    const keptBlocks = allBlocks.filter((b) => keep.has(b.id));
    return {
      treeBlocks: keptBlocks,
      treeSubnets: keptSubnets,
      matchCount: keptBlocks.length + keptSubnets.length,
    };
  }, [blocks, subnets, filtering, filterQ, spaceMatches]);

  // Hidden only once both reads answered: an unread space is unknown, and
  // reporting it hidden would flash "no match" while the tree loads (#2994).
  const hiddenByFilter =
    filtering &&
    !spaceMatches &&
    matchCount === 0 &&
    subnets !== undefined &&
    blocks !== undefined;
  useEffect(() => {
    onHiddenChange?.(space.id, hiddenByFilter);
    return () => onHiddenChange?.(space.id, false);
  }, [onHiddenChange, space.id, hiddenByFilter]);

  const [subnetDeleteError, setSubnetDeleteError] = useState<string | null>(
    null,
  );
  const [subnetDeleteNotice, setSubnetDeleteNotice] = useState<string | null>(
    null,
  );
  const deleteSubnet = useMutation({
    // The single-subnet ConfirmDestroyModal already requires the
    // operator to tick "…and all its contents will be permanently
    // deleted" before this fires, so cascade is the right semantics.
    mutationFn: (id: string) => ipamApi.deleteSubnet(id, true),
    onSuccess: (resp, id) => {
      // Two-person approval (#62): queued, not deleted (#1915). Leave the
      // subnet selected and the dialog open with the notice.
      if (handleApprovalQueued(resp)) {
        setSubnetDeleteNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      if (selectedSubnetId === id) onSelectSubnet(null);
      qc.invalidateQueries({ queryKey: ["subnets", space.id] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      setSubnetToDelete(null);
      setSubnetDeleteError(null);
    },
    onError: (err: unknown) => {
      setSubnetDeleteError(formatApiError(err, "Failed to delete subnet."));
    },
  });

  // #6634 — a page open on a deleted block, or on anything inside it, closes
  // with it, as a deleted subnet's page does.
  const closeIfInside = (deletedId: string) => {
    let cur: string | null | undefined =
      selectedBlockId ??
      subnets?.find((s) => s.id === selectedSubnetId)?.block_id;
    while (cur) {
      if (cur === deletedId) return onSelectSubnet(null);
      cur = blocks?.find((b) => b.id === cur)?.parent_block_id;
    }
  };

  const [blockDeleteError, setBlockDeleteError] = useState<string | null>(null);
  const [blockDeleteNotice, setBlockDeleteNotice] = useState<string | null>(
    null,
  );
  const deleteBlockMut = useMutation({
    mutationFn: (id: string) => ipamApi.deleteBlock(id),
    onSuccess: (resp, id) => {
      // Two-person approval (#62): queued, not deleted (#1915).
      if (handleApprovalQueued(resp)) {
        setBlockDeleteNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      closeIfInside(id);
      qc.invalidateQueries({ queryKey: ["blocks", space.id] });
      qc.invalidateQueries({ queryKey: ["subnets", space.id] });
      setBlockToDelete(null);
      setBlockDeleteError(null);
    },
    onError: (err: unknown) => {
      setBlockDeleteError(formatApiError(err, "Failed to delete block."));
    },
  });

  const moveSubnet = useMutation({
    mutationFn: ({ id, block_id }: { id: string; block_id: string }) =>
      ipamApi.updateSubnet(id, { block_id } as Partial<Subnet>),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["subnets", space.id] });
      qc.invalidateQueries({ queryKey: ["blocks", space.id] });
    },
    onError: (err: unknown) => {
      setDndError(formatApiError(err, "Move failed"));
    },
  });

  const moveBlock = useMutation({
    mutationFn: ({
      id,
      parent_block_id,
    }: {
      id: string;
      parent_block_id: string | null;
    }) => ipamApi.updateBlock(id, { parent_block_id }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["blocks", space.id] });
    },
    onError: (err: unknown) => {
      setDndError(formatApiError(err, "Move failed"));
    },
  });

  function handleDragEnd(event: DragEndEvent) {
    const { active, over } = event;
    if (!over) return;
    const srcData = active.data.current as
      | { kind: "block" | "subnet"; block?: IPBlock; subnet?: Subnet }
      | undefined;
    const dstData = over.data.current as
      | { kind: "block"; block: IPBlock }
      | undefined;
    if (!srcData || !dstData) return;
    const targetBlock = dstData.block;
    // #3392 — a drag is a write; the rows are not draggable without the grant,
    // and a drop that gets here without it is refused here, not by the server.
    if (srcData.kind === "subnet" && srcData.subnet) {
      if (!perms.can("write", "subnet", srcData.subnet.id)) return;
    } else if (srcData.kind === "block" && srcData.block) {
      if (!perms.can("write", "ip_block", srcData.block.id)) return;
    }

    if (srcData.kind === "subnet" && srcData.subnet) {
      const sn = srcData.subnet;
      if (sn.block_id === targetBlock.id) return;
      if (sn.space_id !== targetBlock.space_id) {
        setDndError("Cannot move subnet across IP spaces");
        return;
      }
      if (!cidrContains(targetBlock.network, sn.network)) {
        setDndError(`${sn.network} does not fit inside ${targetBlock.network}`);
        return;
      }
      moveSubnet.mutate({ id: sn.id, block_id: targetBlock.id });
      return;
    }

    if (srcData.kind === "block" && srcData.block) {
      const b = srcData.block;
      if (b.id === targetBlock.id) return;
      if (b.parent_block_id === targetBlock.id) return;
      if (b.space_id !== targetBlock.space_id) {
        setDndError("Cannot move block across IP spaces");
        return;
      }
      if (!cidrContains(targetBlock.network, b.network)) {
        setDndError(`${b.network} does not fit inside ${targetBlock.network}`);
        return;
      }
      // Prevent making a block a descendant of itself (client-side; backend also checks)
      if (blocks) {
        let cursor: IPBlock | undefined = targetBlock;
        while (cursor) {
          if (cursor.id === b.id) {
            setDndError("Cannot move a block into its own descendant");
            return;
          }
          cursor = cursor.parent_block_id
            ? blocks.find((bl) => bl.id === cursor!.parent_block_id)
            : undefined;
        }
      }
      moveBlock.mutate({ id: b.id, parent_block_id: targetBlock.id });
    }
  }

  // (block_id is now required; all subnets appear under their block)

  // Hide a whole space from the sidebar when a quick-filter is active and
  // nothing inside it matches — keeps the filtered tree to just the hits.
  if (filtering && matchCount === 0 && !spaceMatches) return null;

  return (
    <div>
      {/* Space header */}
      <ContextMenu>
        <ContextMenuTrigger asChild>
          <div
            className={cn(
              "group flex items-center gap-1 rounded-md px-1 py-1.5 hover:bg-muted/50",
              swatchTintCls(space.color),
              // Ring lets the color tint stay visible while still marking the
              // row as selected; fall back to bg-primary/5 only when no
              // color is set so an uncolored space still has a selected look.
              isSpaceSelected && !space.color && "bg-primary/5",
              isSpaceSelected && "ring-1 ring-primary/60",
            )}
            title={space.color ? `color: ${space.color}` : undefined}
          >
            <button
              onClick={() => setExpanded((v) => !v)}
              className="flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-sm border border-border bg-background text-[10px] font-bold text-muted-foreground hover:border-primary hover:text-primary"
              aria-expanded={expanded}
              aria-label={`${expanded ? "Collapse" : "Expand"} ${space.name}`}
              title={expanded ? "Collapse" : "Expand"}
            >
              {expanded ? "−" : "+"}
            </button>
            <button
              ref={spaceButtonRef}
              aria-current={isSpaceSelected ? "page" : undefined}
              onClick={onSelectSpace}
              className="flex flex-1 items-center gap-1 min-w-0"
            >
              <Layers className="h-3.5 w-3.5 flex-shrink-0 text-muted-foreground" />
              <span
                className={cn(
                  "flex-1 truncate text-left text-sm font-medium",
                  isSpaceSelected && "text-primary",
                )}
              >
                {space.name}
              </span>
              <TenantChip tenantId={space.tenant_id} />
              <CustomerChip customerId={space.customer_id} />
            </button>
          </div>
        </ContextMenuTrigger>
        <ContextMenuContent>
          <ContextMenuLabel>{space.name}</ContextMenuLabel>
          <ContextMenuSeparator />
          <ContextMenuItem
            onSelect={() => setShowCreateBlock(true)}
            {...permissionGate(canWriteBlocks, NEEDS_BLOCK_WRITE)}
          >
            New Block…
          </ContextMenuItem>
          <ContextMenuItem
            onSelect={() => setShowCreateSubnet(true)}
            {...permissionGate(canWriteSubnets, NEEDS_SUBNET_WRITE)}
          >
            New Subnet…
          </ContextMenuItem>
          <ContextMenuSeparator />
          <ContextMenuItem onSelect={() => setExpanded((v) => !v)}>
            {expanded ? "Collapse" : "Expand"}
          </ContextMenuItem>
          <ContextMenuItem
            onSelect={() => setShowEditSpace(true)}
            {...permissionGate(canEditSpace, NEEDS_SPACE_WRITE)}
          >
            Edit Space…
          </ContextMenuItem>
        </ContextMenuContent>
      </ContextMenu>

      {/* Tree with vertical connecting line */}
      {(expanded || filtering) && (
        <DndContext
          sensors={sensors}
          accessibility={treeDndAccessibility}
          onDragEnd={handleDragEnd}
        >
          <div
            role="tree"
            aria-label={`${space.name} — blocks and subnets`}
            className="ml-[9px] pl-2 border-l border-border/40 space-y-0.5"
          >
            {isLoading && (
              <p className="py-1 pl-2 text-xs text-muted-foreground">
                Loading…
              </p>
            )}

            {/* Block tree (recursive) — filtered + force-expanded when a
                quick-filter is active, and capped to TREE_GROUP_CAP top-level
                rows with a reveal (never capped while filtering). A refused
                subnet read still draws the blocks it can see (#3337). */}
            {blocks &&
              (subnets || subnetsError != null) &&
              (() => {
                const top = buildBlockTree(treeBlocks, treeSubnets, null);
                const capped =
                  !filtering && !showAllTop && top.length > TREE_GROUP_CAP;
                const shown = capped ? top.slice(0, TREE_GROUP_CAP) : top;
                return (
                  <>
                    {shown.map((node) => (
                      <BlockTreeRow
                        key={node.block.id}
                        node={node}
                        forceExpand={filtering && !spaceMatches}
                        selectedSubnetId={selectedSubnetId}
                        selectedBlockId={selectedBlockId}
                        onSelectBlock={onSelectBlock}
                        onSelectSubnet={onSelectSubnet}
                        onDeleteSubnet={(s) => setSubnetToDelete(s)}
                        onDeleteBlock={(b) => setBlockToDelete(b)}
                        onEditBlock={(b) => setEditBlock(b)}
                        onCreateSubnet={(blockId) =>
                          setShowCreateSubnet(blockId)
                        }
                        onCreateChildBlock={(parentId) =>
                          setShowCreateBlock(parentId)
                        }
                        onAllocateIp={onAllocateIp}
                        depth={0}
                      />
                    ))}
                    {capped && (
                      <button
                        type="button"
                        onClick={() => setShowAllTop(true)}
                        className="w-full rounded px-2 py-1 text-left text-xs text-primary hover:bg-muted/40"
                      >
                        Show {(top.length - TREE_GROUP_CAP).toLocaleString()}{" "}
                        more…
                      </button>
                    )}
                  </>
                );
              })()}

            {/* A refused or failed read says so, not "No blocks yet", and
                beside the blocks it could read when only subnets were
                refused (#3337). */}
            {!isLoading && (blocksError != null || subnetsError != null) && (
              <p className="py-1 pl-2 text-xs">
                <ListReadError
                  error={blocksError ?? subnetsError}
                  what={
                    blocksError != null && subnetsError != null
                      ? "this space's blocks and subnets"
                      : blocksError != null
                        ? "this space's blocks"
                        : "this space's subnets"
                  }
                />
              </p>
            )}
            {!isLoading &&
              !subnets?.length &&
              !blocks?.length &&
              blocksError == null &&
              subnetsError == null && (
                <p className="py-1 pl-2 text-xs text-muted-foreground">
                  {listsNarrowed(perms) ? NARROWED_NOTE : "No blocks yet."}
                </p>
              )}
          </div>
        </DndContext>
      )}

      {dndError && (
        <div
          role="alert"
          className="mx-2 mt-2 flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-2 py-1.5 text-xs text-destructive"
        >
          <span className="flex-1">{dndError}</span>
          <button
            aria-label="Dismiss"
            title="Dismiss"
            onClick={(e) => {
              handOffFocusOnRemove(
                e.currentTarget,
                () => spaceButtonRef.current,
              );
              setDndError(null);
            }}
            className="text-destructive hover:opacity-70"
          >
            <X className="h-3 w-3" />
          </button>
        </div>
      )}

      {editBlock && (
        <EditBlockModal
          block={editBlock}
          onClose={(updated) => {
            setEditBlock(null);
            if (updated)
              qc.invalidateQueries({ queryKey: ["blocks", space.id] });
          }}
          onDeleted={() => {
            closeIfInside(editBlock.id);
            setEditBlock(null);
          }}
        />
      )}

      {blockToDelete && (
        <ConfirmDestroyModal
          title="Delete Block"
          description={`Delete block ${blockToDelete.network}${blockToDelete.name ? ` (${blockToDelete.name})` : ""}?`}
          checkLabel={`I understand ${blockToDelete.network} and everything inside it will be moved to Trash.`}
          isPending={deleteBlockMut.isPending}
          error={blockDeleteError}
          notice={blockDeleteNotice}
          onClose={() => {
            setBlockToDelete(null);
            setBlockDeleteError(null);
            setBlockDeleteNotice(null);
          }}
          onConfirm={() => {
            setBlockDeleteError(null);
            setBlockDeleteNotice(null);
            deleteBlockMut.mutate(blockToDelete.id);
          }}
        />
      )}

      {showCreateSubnet && (
        <CreateSubnetModal
          spaceId={space.id}
          defaultBlockId={
            typeof showCreateSubnet === "string" ? showCreateSubnet : undefined
          }
          onClose={() => setShowCreateSubnet(false)}
        />
      )}
      {showCreateBlock && (
        <CreateBlockModal
          spaceId={space.id}
          defaultParentBlockId={
            typeof showCreateBlock === "string" ? showCreateBlock : undefined
          }
          onClose={() => setShowCreateBlock(false)}
        />
      )}

      {showEditSpace && (
        <EditSpaceModal
          space={space}
          onClose={() => setShowEditSpace(false)}
          onDeleted={() => {
            setShowEditSpace(false);
            onSelectSubnet(null);
          }}
        />
      )}

      {subnetToDelete && (
        <ConfirmDestroyModal
          title="Delete Subnet"
          description={`Delete subnet ${subnetToDelete.network}${subnetToDelete.name ? ` (${subnetToDelete.name})` : ""}?`}
          checkLabel={`I understand ${subnetToDelete.network} and its contents will be moved to Trash.`}
          isPending={deleteSubnet.isPending}
          error={subnetDeleteError}
          notice={subnetDeleteNotice}
          onClose={() => {
            setSubnetToDelete(null);
            setSubnetDeleteError(null);
            setSubnetDeleteNotice(null);
          }}
          onConfirm={() => {
            setSubnetDeleteError(null);
            setSubnetDeleteNotice(null);
            deleteSubnet.mutate(subnetToDelete.id);
          }}
        />
      )}
    </div>
  );
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function getBlockAncestors(block: IPBlock, allBlocks: IPBlock[]): IPBlock[] {
  const ancestors: IPBlock[] = [];
  let current: IPBlock | undefined = block;
  while (current?.parent_block_id) {
    const parent = allBlocks.find((b) => b.id === current!.parent_block_id);
    if (!parent) break;
    ancestors.unshift(parent);
    current = parent;
  }
  return ancestors;
}

// Opt-in glossary for the IPAM visual vocabulary (progressive disclosure,
// #465). Hidden by default — toggled by the Help button so the dense view
// stays uncluttered for experts while newcomers can decode the icons.
function IpamHelpLegend() {
  // The gap row is inert for a reader who may not allocate (#4003), so the
  // legend only says to click it for one who may (#4116).
  const legendPerms = usePermissions();
  const mayAllocate =
    legendPerms.can("write", "subnet") ||
    legendPerms.can("write", "ip_address");
  const seen: Array<[string, string]> = [
    ["alive", "bg-emerald-500"],
    ["stale", "bg-amber-500"],
    ["cold", "bg-rose-500"],
    ["never", "bg-zinc-300 dark:bg-zinc-600"],
  ];
  return (
    <div className="border-b bg-muted/20 px-3 py-2 text-[11px] leading-relaxed text-muted-foreground">
      <p className="mb-1.5 font-semibold text-foreground">
        What the icons mean
      </p>
      <ul className="space-y-1.5">
        <li className="flex items-center gap-1.5">
          <Layers className="h-3 w-3 flex-shrink-0 text-violet-500" />
          <span>
            <span className="font-medium text-foreground">Block</span> — a
            container that holds child blocks / subnets
          </span>
        </li>
        <li className="flex items-center gap-1.5">
          <Network className="h-3 w-3 flex-shrink-0 text-blue-500" />
          <span>
            <span className="font-medium text-foreground">Subnet</span> — holds
            individual IP addresses
          </span>
        </li>
        <li className="flex items-center gap-1.5">
          <StatusTag status="allocated" />
          <span>
            Status — the IP's lifecycle (icon + colour, never colour alone)
          </span>
        </li>
        <li className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="font-medium text-foreground">Seen</span>
          <span>on the wire (separate from status):</span>
          {seen.map(([label, cls]) => (
            <span key={label} className="inline-flex items-center gap-1">
              <span className={cn("h-2 w-2 rounded-full", cls)} />
              {label}
            </span>
          ))}
        </li>
        <li className="flex items-center gap-1.5">
          <span className="inline-block h-2 w-2 flex-shrink-0 rounded-full bg-green-500" />
          <span>
            Utilization — green &lt;80%, amber 80–95%, red ≥95% (an em-dash
            means an IPv6 prefix too large to count)
          </span>
        </li>
        <li className="flex items-center gap-1.5">
          <span className="flex-shrink-0 rounded border border-dashed border-emerald-500/60 px-1 text-emerald-600 dark:text-emerald-400">
            free
          </span>
          <span>
            Dashed gap row — unused addresses
            {mayAllocate && "; click it to allocate"}
          </span>
        </li>
      </ul>
    </div>
  );
}

// ─── Global cross-subnet IP search (issue #520) ──────────────────────────────
//
// A "find IP anywhere" surface: search every subnet the operator can read
// (server enforces read-permission scoping), group hits by subnet, select
// rows across pages (or "select all N matches" via the ids endpoint), then
// hand the selection to the EXISTING cross-subnet-safe bulk edit / delete
// modals. No bulk plumbing is duplicated — only the selection is gathered.
function GlobalIpSearchModal({ onClose }: { onClose: () => void }) {
  const SEARCH_PAGE_SIZE = 100;
  // Draft inputs vs. the applied query (applied on Search / Enter) so we
  // don't fire a request on every keystroke.
  const [qDraft, setQDraft] = useState("");
  const [statusDraft, setStatusDraft] = useState("");
  const [applied, setApplied] = useState<{ q: string; status: string }>({
    q: "",
    status: "",
  });
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [selectAllError, setSelectAllError] = useState<string | null>(null);
  const [selectingAll, setSelectingAll] = useState(false);
  const [showBulkEdit, setShowBulkEdit] = useState(false);
  const [showBulkDelete, setShowBulkDelete] = useState(false);
  const perms = usePermissions();
  const canDeleteIpam = canDeleteInIpam(perms);
  // ``POST /addresses/bulk-edit`` lets through any write grant on subnets or
  // on address sets, scoped to one or not (#103, #5338); its handler then
  // skips each address the caller cannot write. Anyone else is refused at the
  // gate (#3423).
  const canBulkEdit =
    perms.hasAnyGrantFor("write", "subnet") ||
    perms.hasAnyGrantFor("write", "address_set");

  const params = {
    q: applied.q || undefined,
    status_filter: applied.status || undefined,
    limit: SEARCH_PAGE_SIZE,
    offset,
  };
  const hasQuery = !!(applied.q || applied.status);
  const { data, isFetching, error } = useQuery({
    queryKey: ["ip-search", applied.q, applied.status, offset],
    queryFn: () => ipamApi.searchAddresses(params),
    enabled: hasQuery,
    placeholderData: (prev) => prev,
  });

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  // #7396 — which ids seen so far have a DHCP reservation. A selection spans
  // pages (and "select all"), so the current page alone cannot count them.
  const reserved = useRef(new Set<string>());
  useEffect(() => {
    for (const it of data?.items ?? []) {
      if (it.static_assignment_id) reserved.current.add(it.id);
      else reserved.current.delete(it.id);
    }
  }, [data]);
  // A search that was refused or failed has no count and no "no match" (#6498).
  const failed = !!error && !data;

  const runSearch = () => {
    setOffset(0);
    // Clear any prior selection — a stale selection from the previous query
    // would otherwise stay live under a new result set, so a bulk delete/edit
    // would act on IPs the operator is no longer looking at.
    setSelected(new Set());
    setSelectAllError(null);
    setApplied({ q: qDraft.trim(), status: statusDraft });
  };

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const selectAllMatches = async () => {
    setSelectAllError(null);
    setSelectingAll(true);
    try {
      const res = await ipamApi.searchAddressIds({
        q: applied.q || undefined,
        status_filter: applied.status || undefined,
      });
      const held = new Set(res.reservation_ids ?? []);
      for (const id of res.ids) {
        if (held.has(id)) reserved.current.add(id);
        else reserved.current.delete(id);
      }
      setSelected(new Set(res.ids));
      if (res.capped)
        setSelectAllError(
          `Selection capped at ${res.ids.length.toLocaleString()} of ${res.total.toLocaleString()} ${pluralize(res.total, "match", "matches")} (server limit). Narrow the search to act on the rest.`,
        );
    } catch (e) {
      setSelectAllError(formatApiError(e, "Failed to gather matching IPs."));
    } finally {
      setSelectingAll(false);
    }
  };

  // Group the current page by subnet for readable rendering.
  const grouped = useMemo(() => {
    const map = new Map<
      string,
      {
        id: string;
        cidr: string;
        name: string | null;
        space: string | null;
        rows: IPAddressSearchItem[];
      }
    >();
    for (const it of items) {
      const key = it.subnet_id;
      if (!map.has(key))
        map.set(key, {
          id: it.subnet_id,
          cidr: it.subnet_cidr,
          name: it.subnet_name,
          space: it.space_name,
          rows: [],
        });
      map.get(key)!.rows.push(it);
    }
    return [...map.values()];
  }, [items]);

  const pageStart = total === 0 ? 0 : offset + 1;
  const pageEnd = Math.min(offset + SEARCH_PAGE_SIZE, total);

  return (
    <>
      <Modal title="Find IP addresses — all subnets" onClose={onClose} wide>
        <div className="space-y-3">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              runSearch();
            }}
            className="flex flex-wrap items-end gap-2"
          >
            <div className="min-w-[12rem] flex-1">
              <label
                htmlFor="ipampage-search"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Search (IP · hostname · MAC · description)
              </label>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground/60" />
                <input
                  id="ipampage-search"
                  autoFocus
                  value={qDraft}
                  onChange={(e) => setQDraft(e.target.value)}
                  placeholder="e.g. 10.0.5 · db01 · aa:bb:cc"
                  className="w-full rounded-md border bg-background py-1.5 pl-7 pr-2 text-sm focus:outline-none focus:ring-1 focus:ring-ring"
                />
              </div>
            </div>
            <div>
              <label
                htmlFor="ipampage-status"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Status
              </label>
              <select
                id="ipampage-status"
                value={statusDraft}
                onChange={(e) => setStatusDraft(e.target.value)}
                className="rounded-md border bg-background px-2 py-1.5 text-sm focus:outline-none focus:ring-1 focus:ring-ring"
              >
                <option value="">Any</option>
                {IP_STATUS_OPTIONS.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <button
              type="submit"
              className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90"
            >
              Search
            </button>
          </form>

          {!hasQuery && (
            <p className="py-8 text-center text-sm text-muted-foreground">
              Enter a search above to find IP addresses across every subnet you
              can read.
            </p>
          )}

          {error && (
            <FormError className="text-sm">
              {formatApiError(error, "Search failed.")}
            </FormError>
          )}

          {hasQuery && !failed && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
              <span>
                {isFetching ? (
                  "Searching…"
                ) : (
                  <>
                    Showing {pageStart.toLocaleString()}–
                    {pageEnd.toLocaleString()} of {total.toLocaleString()} match
                    {total === 1 ? "" : "es"}
                  </>
                )}
              </span>
              <div className="flex items-center gap-2">
                {selected.size > 0 && (
                  <span className="font-medium text-foreground">
                    {selected.size.toLocaleString()} selected
                  </span>
                )}
                {total > 0 && (
                  <button
                    type="button"
                    onClick={selectAllMatches}
                    disabled={selectingAll}
                    className="rounded border px-2 py-0.5 hover:bg-muted disabled:opacity-50"
                  >
                    {selectingAll
                      ? "Selecting…"
                      : `Select all ${total.toLocaleString()} ${pluralize(total, "match", "matches")}`}
                  </button>
                )}
                {selected.size > 0 && (
                  <button
                    type="button"
                    onClick={() => setSelected(new Set())}
                    className="rounded border px-2 py-0.5 hover:bg-muted"
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>
          )}

          {selectAllError && (
            <p className="text-xs text-amber-600">{selectAllError}</p>
          )}

          {hasQuery && !failed && (
            <div className="max-h-[45vh] overflow-auto rounded-md border">
              {items.length === 0 && !isFetching ? (
                <p className="px-3 py-6 text-center text-sm text-muted-foreground">
                  No IP addresses match.
                </p>
              ) : (
                grouped.map((g) => (
                  <div key={g.id} className="border-b last:border-0">
                    <div className="sticky top-0 flex items-center gap-2 bg-muted/60 px-3 py-1 text-xs font-medium backdrop-blur">
                      <Network className="h-3 w-3 text-blue-500" />
                      <span className="font-mono">{g.cidr}</span>
                      {g.name && (
                        <span className="text-muted-foreground">
                          — {g.name}
                        </span>
                      )}
                      {g.space && (
                        <span className="ml-auto text-muted-foreground/70">
                          {g.space}
                        </span>
                      )}
                    </div>
                    {g.rows.map((it) => (
                      <label
                        key={it.id}
                        className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-sm hover:bg-muted/30"
                      >
                        <input
                          type="checkbox"
                          checked={selected.has(it.id)}
                          onChange={() => toggle(it.id)}
                        />
                        <span className="w-36 font-mono font-medium">
                          {it.address}
                        </span>
                        <span className="w-40 truncate text-muted-foreground">
                          {displayHost(it.hostname, it.fqdn) || "—"}
                        </span>
                        <span className="w-32 truncate font-mono text-xs text-muted-foreground">
                          {it.mac_address || "—"}
                        </span>
                        <StatusTag status={it.status} />
                      </label>
                    ))}
                  </div>
                ))
              )}
            </div>
          )}

          {hasQuery && total > SEARCH_PAGE_SIZE && (
            <div className="flex items-center justify-between text-xs">
              <button
                type="button"
                disabled={offset === 0 || isFetching}
                onClick={() =>
                  setOffset((o) => Math.max(0, o - SEARCH_PAGE_SIZE))
                }
                className="rounded border px-2 py-1 hover:bg-muted disabled:opacity-40"
              >
                ← Prev
              </button>
              <span className="text-muted-foreground">
                Page {Math.floor(offset / SEARCH_PAGE_SIZE) + 1} of{" "}
                {Math.ceil(total / SEARCH_PAGE_SIZE)}
              </span>
              <button
                type="button"
                disabled={pageEnd >= total || isFetching}
                onClick={() => setOffset((o) => o + SEARCH_PAGE_SIZE)}
                className="rounded border px-2 py-1 hover:bg-muted disabled:opacity-40"
              >
                Next →
              </button>
            </div>
          )}

          <div className="flex items-center justify-end gap-2 border-t pt-3">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              Close
            </button>
            <button
              type="button"
              onClick={() => setShowBulkDelete(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-destructive/40 px-3 py-1.5 text-sm text-destructive hover:bg-destructive/10 disabled:opacity-40"
              {...disabledBecause(
                selected.size === 0,
                "Select at least one address first.",
              )}
              {...permissionGate(canDeleteIpam, NEEDS_ADDRESS_DELETE)}
            >
              <Trash2 className="h-3.5 w-3.5" />
              Delete {selected.size > 0 ? selected.size.toLocaleString() : ""}…
            </button>
            <button
              type="button"
              onClick={() => setShowBulkEdit(true)}
              className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-40"
              {...disabledBecause(
                selected.size === 0,
                "Select at least one address first.",
              )}
              {...permissionGate(canBulkEdit, NEEDS_ADDRESS_WRITE)}
            >
              <Pencil className="h-3.5 w-3.5" />
              Bulk edit{" "}
              {selected.size > 0 ? selected.size.toLocaleString() : ""}…
            </button>
          </div>
        </div>
      </Modal>

      {showBulkEdit && (
        <BulkEditAddressesModal
          ipIds={[...selected]}
          reservationCount={
            [...selected].filter((id) => reserved.current.has(id)).length
          }
          onClose={() => setShowBulkEdit(false)}
          onDone={() => {
            setShowBulkEdit(false);
            setSelected(new Set());
          }}
        />
      )}
      {showBulkDelete && (
        <BulkDeleteAddressesModal
          ipIds={[...selected]}
          addresses={items}
          onClose={() => setShowBulkDelete(false)}
          onDone={() => {
            setShowBulkDelete(false);
            setSelected(new Set());
          }}
        />
      )}
    </>
  );
}

// ─── Main IPAM Page ───────────────────────────────────────────────────────────

export function IPAMPage() {
  useStickyLocation("spatium.lastUrl.ipam");
  const [selectedSubnet, setSelectedSubnet] = useState<Subnet | null>(null);
  const [selectedSpace, setSelectedSpace] = useState<IPSpace | null>(null);
  const [selectedBlock, setSelectedBlock] = useState<IPBlock | null>(null);
  const [showCreateSpace, setShowCreateSpace] = useState(false);
  const [showImport, setShowImport] = useState(false);
  // Global cross-subnet IP search + bulk (issue #520).
  const [showIpSearch, setShowIpSearch] = useState(false);
  // Tree quick-filter (network / name substring across every space).
  const [treeFilter, setTreeFilter] = useState("");
  const [hiddenSpaces, setHiddenSpaces] = useState<Record<string, boolean>>({});
  const onSpaceHiddenChange = useCallback(
    (id: string, hidden: boolean) =>
      setHiddenSpaces((prev) =>
        !!prev[id] === hidden ? prev : { ...prev, [id]: hidden },
      ),
    [],
  );
  // Progressive disclosure: dense by default, opt-in help layer. When on, a
  // glossary of the IPAM visual vocabulary appears so newcomers aren't lost
  // while experts keep the uncluttered default (#465). Sticky per-user.
  const [helpMode, setHelpMode] = useSessionState<boolean>(
    "ipam-help-mode",
    false,
  );
  const qc = useQueryClient();
  // #1155 — the tree header's writes, on the type-level write the server
  // asks for: POST /spaces (New IP Space), and the subnet import, which
  // creates subnets (as POST /subnets does).
  const perms = usePermissions();
  const canWriteSpaces = perms.can("write", "ip_space");
  const canImportSubnets = perms.can("write", "subnet");
  // #6807 — the subnet whose Allocate IP dialog the tree asked for.
  const [allocateFor, setAllocateFor] = useState<string | null>(null);
  const clearAllocateFor = useCallback(() => setAllocateFor(null), []);
  const canSearchAddresses = perms.can("read", "ip_address");
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  // Location key of the palette navigation already applied. A boolean latch
  // opened only the FIRST hit picked while /ipam stayed mounted (#2988); each
  // navigate() carries a fresh key, so later picks are applied too.
  const deepLinkHandledKey = useRef<string | null>(null);
  const urlRestored = useRef(false);
  // Captured from ``location.state`` on the first deep-link read and
  // passed down to ``SubnetDetail``. Can't be read lazily by
  // ``SubnetDetail`` itself because ``selectSubnet`` calls
  // ``setSearchParams(..., { replace: true })`` which drops
  // ``location.state`` before ``SubnetDetail`` ever mounts.
  const [pendingHighlightAddress, setPendingHighlightAddress] = useState<
    string | null
  >(null);
  // Subnet id the deep-link targeted — used below to clear the
  // highlight as soon as the operator navigates to a different subnet,
  // so coming back to the original subnet doesn't re-flash the row
  // (one-shot semantics).
  const highlightTargetSubnetRef = useRef<string | null>(null);

  const {
    data: spaces,
    isLoading,
    error: spacesError,
  } = useQuery({
    queryKey: ["spaces"],
    queryFn: ipamApi.listSpaces,
  });

  // Fetch ALL blocks so deep-link can look up any block by ID
  const { data: allBlocks, error: blocksError } = useQuery({
    queryKey: ["blocks"],
    queryFn: () => ipamApi.listBlocks(),
  });

  // Fetch ALL subnets (limited) for deep-link resolution
  const { data: allSubnets, error: subnetsError } = useQuery({
    queryKey: ["subnets"],
    queryFn: () => ipamApi.listSubnets(),
  });

  // Deep-link: read router state set by GlobalSearch navigation
  useEffect(() => {
    if (deepLinkHandledKey.current === location.key) return;
    const state = location.state as {
      selectSpace?: string;
      selectBlock?: string;
      selectSubnet?: string;
      highlightAddress?: string;
    } | null;
    if (!state) return;
    if (state.selectSpace && spaces) {
      const sp = spaces.find((s) => s.id === state.selectSpace);
      if (sp) {
        selectSpace(sp);
        deepLinkHandledKey.current = location.key;
        urlRestored.current = true;
      }
    } else if (state.selectBlock && allBlocks) {
      const bl = allBlocks.find((b) => b.id === state.selectBlock);
      if (bl) {
        selectBlock(bl);
        deepLinkHandledKey.current = location.key;
        urlRestored.current = true;
      }
    } else if (state.selectSubnet && allSubnets) {
      const sn = allSubnets.find((s) => s.id === state.selectSubnet);
      if (sn) {
        // Capture the highlight BEFORE selectSubnet fires — the setter
        // replaces the history entry via setSearchParams and drops
        // ``location.state``, so SubnetDetail can't read it later.
        if (state.highlightAddress) {
          setPendingHighlightAddress(state.highlightAddress);
          highlightTargetSubnetRef.current = sn.id;
        }
        selectSubnet(sn);
        deepLinkHandledKey.current = location.key;
        urlRestored.current = true;
      }
    }
  }, [location.state, spaces, allBlocks, allSubnets]);

  // One-shot semantics: as soon as the operator navigates to a subnet
  // other than the deep-link target (or to a block / space), clear the
  // pending highlight. Re-visiting the original subnet later should
  // not re-flash the row.
  useEffect(() => {
    if (!pendingHighlightAddress) return;
    if (selectedSubnet?.id !== highlightTargetSubnetRef.current) {
      setPendingHighlightAddress(null);
    }
  }, [selectedSubnet, pendingHighlightAddress]);

  // #2569 — a holder whose grant names one subnet reads that subnet but not
  // the spaces or blocks above it (both lists answer 403), so the restore
  // below, which waits for all three lists, never fires and ``?subnet=X`` shows
  // an empty page. When a parent list is refused, open the URL's subnet from
  // ``GET /ipam/subnets/X`` itself; the tree may stay empty.
  const urlSubnetId = searchParams.get("subnet");
  const parentsRefused = spacesError != null || blocksError != null;
  const { data: urlSubnet } = useQuery({
    queryKey: ["subnet", urlSubnetId],
    queryFn: () => ipamApi.getSubnet(urlSubnetId!),
    enabled: !!urlSubnetId && parentsRefused,
    retry: false,
  });
  useEffect(() => {
    if (urlRestored.current || !urlSubnet || !parentsRefused) return;
    if (urlSubnet.id !== urlSubnetId) return;
    urlRestored.current = true;
    setSelectedSubnet(urlSubnet);
    setSelectedBlock(null);
    setSelectedSpace(null);
  }, [urlSubnet, urlSubnetId, parentsRefused]);

  // URL-state restore: reopen last-visited space/block/subnet on back-navigation
  // Depends on searchParams so that when `useStickyLocation` navigates from
  // bare `/ipam` → `/ipam?subnet=…` after mount, this effect re-runs and picks
  // up the now-populated params. The `urlRestored` guard is only set once
  // we've actually matched a param, so an early run with empty searchParams
  // doesn't latch us into "nothing to restore".
  //
  // #3134 — a holder whose grant names one block or space is refused the
  // other lists, so a refused list counts as settled here and the item is
  // looked up in the lists that did answer (each narrowed to the granted
  // rows). With a list refused, latch only on a match, so #2569's
  // single-subnet fetch above can still open ``?subnet=X``.
  const listsSettled =
    (spaces != null || spacesError != null) &&
    (allBlocks != null || blocksError != null) &&
    (allSubnets != null || subnetsError != null);
  const anyListRefused = parentsRefused || subnetsError != null;
  useEffect(() => {
    if (urlRestored.current) return;
    if (!listsSettled) return;
    const subnetId = searchParams.get("subnet");
    const blockId = searchParams.get("block");
    const spaceId = searchParams.get("space");
    if (!subnetId && !blockId && !spaceId) return;
    if (!anyListRefused) urlRestored.current = true;
    if (subnetId) {
      const sn = allSubnets?.find((s: Subnet) => s.id === subnetId);
      if (sn) {
        urlRestored.current = true;
        setSelectedSubnet(sn);
        setSelectedBlock(null);
        setSelectedSpace(null);
        return;
      }
    }
    if (blockId) {
      const bl = allBlocks?.find((b) => b.id === blockId);
      if (bl) {
        urlRestored.current = true;
        setSelectedBlock(bl);
        setSelectedSubnet(null);
        setSelectedSpace(null);
        return;
      }
    }
    if (spaceId) {
      const sp = spaces?.find((s) => s.id === spaceId);
      if (sp) {
        urlRestored.current = true;
        setSelectedSpace(sp);
        setSelectedSubnet(null);
        setSelectedBlock(null);
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    listsSettled,
    anyListRefused,
    spaces,
    allBlocks,
    allSubnets,
    searchParams,
  ]);

  // #5069 — a lone IP space opens selected, as if clicked. The space's own
  // section is open by default and shows its top-level blocks.
  useAutoSelectOnly({
    ready: spaces !== undefined,
    entries: spaces ?? [],
    hasSelection: !!(selectedSubnet || selectedBlock || selectedSpace),
    urlParams: ["subnet", "block", "space"],
    stickyKey: "spatium.lastUrl.ipam",
    onSelect: (sp: IPSpace) => selectSpace(sp),
  });

  // Fetch blocks + subnets for whichever space the selected item belongs to
  const activeSpaceId =
    selectedBlock?.space_id ?? selectedSubnet?.space_id ?? selectedSpace?.id;

  const { data: detailBlocks, error: detailBlocksError } = useQuery({
    queryKey: ["blocks", activeSpaceId],
    queryFn: () => ipamApi.listBlocks(activeSpaceId!),
    enabled: !!activeSpaceId,
  });

  const { data: detailSubnets, error: detailSubnetsError } = useQuery({
    queryKey: ["subnets", activeSpaceId],
    queryFn: () => ipamApi.listSubnets({ space_id: activeSpaceId }),
    enabled: !!activeSpaceId,
  });

  // Keep the subnet-detail header in sync with the refetched list.
  // selectedSubnet is a snapshot set only on click/edit, so IP mutations that
  // invalidate ["subnets"] refreshed the tree but left the header's
  // "Allocated N / M" + utilization bar (and the Ask-AI context) stale (#509).
  useEffect(() => {
    if (!selectedSubnet || !detailSubnets) return;
    const fresh = detailSubnets.find((s) => s.id === selectedSubnet.id);
    if (fresh && JSON.stringify(fresh) !== JSON.stringify(selectedSubnet)) {
      setSelectedSubnet(fresh);
    }
  }, [detailSubnets, selectedSubnet]);

  // The block selection follows the refetched list as well (#3369): the
  // breadcrumb's ancestors are computed from it, so a block moved or edited
  // from the tree kept its old parent chain until clicked again.
  useEffect(() => {
    if (!selectedBlock || !detailBlocks) return;
    const fresh = detailBlocks.find((b) => b.id === selectedBlock.id);
    if (fresh && JSON.stringify(fresh) !== JSON.stringify(selectedBlock)) {
      setSelectedBlock(fresh);
    }
  }, [detailBlocks, selectedBlock]);

  // The space panel's snapshot follows the refetched list too (#3075), as the
  // subnet's does (#509): an Edit IP Space Save refreshed the list and left
  // the panel header on the old values.
  useEffect(() => {
    if (!selectedSpace || !spaces) return;
    const fresh = spaces.find((s: IPSpace) => s.id === selectedSpace.id);
    if (fresh && JSON.stringify(fresh) !== JSON.stringify(selectedSpace)) {
      setSelectedSpace(fresh);
    }
  }, [spaces, selectedSpace]);

  function selectSubnet(subnet: Subnet | null) {
    setSelectedSubnet(subnet);
    setSelectedBlock(null);
    if (subnet) setSelectedSpace(null);
    setSearchParams(subnet ? { subnet: subnet.id } : {}, { replace: true });
  }

  function selectSpace(space: IPSpace) {
    setSelectedSpace(space);
    setSelectedSubnet(null);
    setSelectedBlock(null);
    setSearchParams({ space: space.id }, { replace: true });
  }

  function selectBlock(block: IPBlock) {
    setSelectedBlock(block);
    setSelectedSubnet(null);
    setSelectedSpace(null);
    setSearchParams({ block: block.id }, { replace: true });
  }

  // #6207 — below md the tree folds behind a button naming the selection.
  const selectedNet = selectedSubnet ?? selectedBlock;
  const fold = useFoldingPane(
    selectedNet
      ? [selectedNet.network, selectedNet.name].filter(Boolean).join(" · ")
      : (selectedSpace?.name ?? null),
  );

  const selectedSubnetBlock = detailBlocks?.find(
    (b) => b.id === selectedSubnet?.block_id,
  );
  const selectedSubnetBlockAncestors =
    selectedSubnetBlock && detailBlocks
      ? getBlockAncestors(selectedSubnetBlock, detailBlocks)
      : [];
  const selectedBlockAncestors =
    selectedBlock && detailBlocks
      ? getBlockAncestors(selectedBlock, detailBlocks)
      : [];

  return (
    <div className="flex h-full max-md:flex-col">
      {/* ── Left tree panel ── */}
      <ResizablePane
        fold={fold}
        foldName={
          selectedSubnet ? "Subnet" : selectedBlock ? "Block" : "IP space"
        }
        storageKey="ipam"
        defaultWidth={288}
        label="Resize IP spaces tree"
        className="flex flex-col border-r"
      >
        <div className="flex h-12 items-center justify-between border-b px-3">
          <span className="text-sm font-semibold">IP Spaces</span>
          <div className="flex gap-1">
            <button
              onClick={() => setHelpMode((v) => !v)}
              className={cn(
                "rounded p-1 hover:text-foreground",
                helpMode ? "text-primary" : "text-muted-foreground",
              )}
              title={helpMode ? "Hide help" : "Show help — explain the icons"}
              aria-label="Toggle IPAM help layer"
              aria-pressed={helpMode}
            >
              <HelpCircle className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => {
                // Force refetch — bare invalidate only marks queries stale,
                // which isn't enough when the user pressed Refresh after
                // creating resources via the API directly.
                qc.refetchQueries({ queryKey: ["spaces"] });
                qc.refetchQueries({ queryKey: ["blocks"] });
                qc.refetchQueries({ queryKey: ["subnets"] });
              }}
              className="rounded p-1 text-muted-foreground hover:text-foreground"
              title="Refresh"
              aria-label="Refresh IP spaces"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => setShowIpSearch(true)}
              className="rounded p-1 text-muted-foreground hover:text-foreground disabled:opacity-40"
              title="Find IP addresses across all subnets"
              aria-label="Find IP addresses across all subnets"
              // ``GET /addresses/search`` takes read on IP addresses as a type
              // (#3058): a grant on one subnet does not open it (#6498).
              {...permissionGate(canSearchAddresses, NEEDS_ADDRESS_SEARCH)}
            >
              <Search className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => setShowImport(true)}
              className="rounded p-1 text-muted-foreground hover:text-foreground disabled:opacity-40"
              title="Import subnets from a CSV, JSON or XLSX file. You see a preview before anything is created."
              aria-label="Import subnets"
              {...disabledBecause(
                !spaces || spaces.length === 0,
                "Create an IP space first; imported subnets need a space to land in.",
              )}
              {...permissionGate(canImportSubnets, NEEDS_SUBNET_WRITE)}
            >
              <Upload className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => setShowCreateSpace(true)}
              className="rounded p-1 text-muted-foreground hover:text-foreground disabled:opacity-40"
              title="New IP Space"
              aria-label="New IP Space"
              {...permissionGate(canWriteSpaces, NEEDS_SPACE_WRITE)}
            >
              <Plus className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Tree quick-filter — narrows every space's tree to matching
            blocks / subnets (by CIDR or name) and force-expands the path. */}
        <div className="border-b px-2 py-1.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground/60" />
            <input
              value={treeFilter}
              onChange={(e) => setTreeFilter(e.target.value)}
              placeholder="Filter tree — CIDR or name…"
              aria-label="Filter the IP space tree by CIDR or name"
              className="w-full rounded-md border bg-background py-1 pl-7 pr-7 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
            />
            {treeFilter && (
              <button
                type="button"
                onClick={(e) => {
                  const box = e.currentTarget.parentElement;
                  handOffFocusOnRemove(
                    e.currentTarget,
                    () => box?.querySelector("input") ?? null,
                  );
                  setTreeFilter("");
                }}
                aria-label="Clear tree filter"
                title="Clear filter"
                className="absolute right-1.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-muted-foreground/60 hover:text-foreground"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>

        {helpMode && <IpamHelpLegend />}

        <div className="flex-1 overflow-y-auto p-2 space-y-1">
          {isLoading && (
            <p className="px-2 py-3 text-xs text-muted-foreground">Loading…</p>
          )}
          {/* A refused or failed read says so, not an empty tree (#2437). */}
          {!isLoading && !spaces && spacesError != null && (
            <p className="px-2 py-3 text-xs">
              <ListReadError error={spacesError} what="IP spaces" />
            </p>
          )}
          {/* #3134 — a holder whose grant names one block (or subnet, #2569)
              is refused the spaces above it, but the block and subnet lists
              answer with the rows it was granted. List those, so the item is
              one click away rather than reachable only through search. */}
          {!spaces &&
            spacesError != null &&
            ((allBlocks?.length ?? 0) > 0 || (allSubnets?.length ?? 0) > 0) && (
              <div role="list" aria-label="Blocks and subnets you can open">
                <p className="px-2 pb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                  You can open
                </p>
                {allBlocks?.map((b) => (
                  <button
                    key={b.id}
                    type="button"
                    role="listitem"
                    onClick={() => {
                      selectBlock(b);
                      fold.pick();
                    }}
                    aria-current={selectedBlock?.id === b.id || undefined}
                    className={cn(
                      "flex w-full min-w-0 items-center gap-1.5 rounded px-2 py-1 text-left text-xs hover:bg-muted",
                      selectedBlock?.id === b.id && "bg-muted font-medium",
                    )}
                  >
                    <Layers className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    <span className="font-mono">{b.network}</span>
                    {b.name && (
                      <span className="truncate text-muted-foreground">
                        {b.name}
                      </span>
                    )}
                  </button>
                ))}
                {allSubnets?.map((sn: Subnet) => (
                  <button
                    key={sn.id}
                    type="button"
                    role="listitem"
                    onClick={() => {
                      selectSubnet(sn);
                      fold.pick();
                    }}
                    aria-current={selectedSubnet?.id === sn.id || undefined}
                    className={cn(
                      "flex w-full min-w-0 items-center gap-1.5 rounded px-2 py-1 text-left text-xs hover:bg-muted",
                      selectedSubnet?.id === sn.id && "bg-muted font-medium",
                    )}
                  >
                    <Network className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    <span className="font-mono">{sn.network}</span>
                    {sn.name && (
                      <span className="truncate text-muted-foreground">
                        {sn.name}
                      </span>
                    )}
                  </button>
                ))}
              </div>
            )}
          {spaces?.length === 0 && !isLoading && (
            <div className="flex flex-col items-center justify-center py-10 text-center">
              <Layers className="mb-2 h-8 w-8 text-muted-foreground/30" />
              <p className="text-xs text-muted-foreground">No IP spaces yet.</p>
              {canWriteSpaces && (
                <button
                  onClick={() => setShowCreateSpace(true)}
                  className="mt-2 text-xs text-primary hover:underline"
                >
                  Create one
                </button>
              )}
            </div>
          )}
          {spaces?.map((space: IPSpace) => (
            <SpaceSection
              key={space.id}
              space={space}
              selectedSubnetId={selectedSubnet?.id ?? null}
              selectedBlockId={selectedBlock?.id ?? null}
              isSpaceSelected={selectedSpace?.id === space.id}
              onSelectSpace={() => {
                selectSpace(space);
                fold.pick();
              }}
              onSelectSubnet={(sn) => {
                selectSubnet(sn);
                // null: the tree deleted the selected subnet; stay open.
                if (sn) fold.pick();
              }}
              onSelectBlock={(bl) => {
                selectBlock(bl);
                fold.pick();
              }}
              onAllocateIp={(sn) => {
                selectSubnet(sn);
                setAllocateFor(sn.id);
                fold.pick();
              }}
              filter={treeFilter}
              onHiddenChange={onSpaceHiddenChange}
            />
          ))}
          {treeFilter.trim() &&
            spaces != null &&
            spaces.length > 0 &&
            spaces.every((sp) => hiddenSpaces[sp.id]) && (
              <p
                role="status"
                className="px-2 py-3 text-xs text-muted-foreground"
              >
                Nothing in the tree matches “{treeFilter.trim()}”.{" "}
                <button
                  type="button"
                  onClick={(e) => {
                    // Hand focus to the filter box before the line (and this
                    // button) unmount, as the box's own clear button does.
                    handOffFocusOnRemove(e.currentTarget, () =>
                      document.querySelector<HTMLInputElement>(
                        'input[aria-label="Filter the IP space tree by CIDR or name"]',
                      ),
                    );
                    setTreeFilter("");
                  }}
                  className="text-primary hover:underline"
                >
                  Clear the filter
                </button>
              </p>
            )}
        </div>
      </ResizablePane>

      {/* ── Right detail panel ── */}
      <div
        {...fold.detailProps}
        className={cn(
          "flex flex-1 flex-col overflow-hidden",
          fold.detailClassName,
        )}
      >
        {selectedSubnet ? (
          <SubnetDetail
            subnet={selectedSubnet}
            spaceName={
              spaces?.find((s: IPSpace) => s.id === selectedSubnet.space_id)
                ?.name
            }
            block={selectedSubnetBlock}
            blockAncestors={selectedSubnetBlockAncestors}
            highlightAddressId={pendingHighlightAddress}
            onSelectSpace={() => {
              const sp = spaces?.find(
                (s: IPSpace) => s.id === selectedSubnet.space_id,
              );
              if (sp) selectSpace(sp);
            }}
            onSelectBlock={selectBlock}
            onSubnetEdited={(updated) => setSelectedSubnet(updated)}
            onSubnetDeleted={() => selectSubnet(null)}
            openAllocate={allocateFor === selectedSubnet.id}
            onAllocateOpened={clearAllocateFor}
          />
        ) : selectedBlock ? (
          <BlockDetailView
            // #6622 — per-block state (the ticked rows and typed filters) must
            // not follow the operator to another block.
            key={selectedBlock.id}
            block={selectedBlock}
            spaceName={
              spaces?.find((s: IPSpace) => s.id === selectedBlock.space_id)
                ?.name ?? ""
            }
            space={spaces?.find(
              (s: IPSpace) => s.id === selectedBlock.space_id,
            )}
            ancestors={selectedBlockAncestors}
            allBlocks={detailBlocks ?? []}
            allSubnets={detailSubnets ?? []}
            readError={detailSubnetsError ?? detailBlocksError}
            onSelectSpace={() => {
              const sp = spaces?.find(
                (s: IPSpace) => s.id === selectedBlock.space_id,
              );
              if (sp) {
                selectSpace(sp);
                return;
              }
              // The spaces list was refused: there is no space page to go
              // to, so leave the block (a deleted block's dialog closes).
              setSelectedBlock(null);
              setSelectedSubnet(null);
              setSelectedSpace(null);
              setSearchParams({}, { replace: true });
            }}
            onSelectBlock={selectBlock}
            onSelectSubnet={selectSubnet}
          />
        ) : selectedSpace ? (
          <SpaceTableView
            // #6622 — as the block view above.
            key={selectedSpace.id}
            space={selectedSpace}
            onSelectSubnet={selectSubnet}
            onSelectBlock={selectBlock}
            onSpaceDeleted={() => {
              setSelectedSpace(null);
              setSearchParams({}, { replace: true });
            }}
          />
        ) : (
          <div className="flex flex-1 flex-col items-center justify-center text-center">
            <Network className="mb-3 h-12 w-12 text-muted-foreground/20" />
            <p className="text-sm text-muted-foreground">
              {spacesError != null && !spaces ? (
                <ListReadError error={spacesError} what="IP spaces" />
              ) : (
                "Select a space, block, or subnet from the tree."
              )}
            </p>
          </div>
        )}
      </div>

      {showCreateSpace && (
        <CreateSpaceModal onClose={() => setShowCreateSpace(false)} />
      )}
      {showIpSearch && (
        <GlobalIpSearchModal onClose={() => setShowIpSearch(false)} />
      )}
      {showImport && spaces && (
        <ImportModal
          spaces={spaces}
          defaultSpaceId={
            selectedSpace?.id ??
            selectedBlock?.space_id ??
            selectedSubnet?.space_id
          }
          onClose={() => setShowImport(false)}
          onCommitted={() => {
            qc.invalidateQueries({ queryKey: ["spaces"] });
            qc.invalidateQueries({ queryKey: ["blocks"] });
            qc.invalidateQueries({ queryKey: ["subnets"] });
          }}
        />
      )}
    </div>
  );
}
