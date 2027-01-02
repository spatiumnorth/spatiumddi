import {
  armRemovalFocus,
  handOffFocusOnRemove,
} from "@/components/ui/focus-return";
import { tabButtonProps, tabListProps } from "@/components/ui/tabs";
import { addressSortKey } from "@/lib/cidr";
import { countNoun } from "@/lib/count-noun";
import { ListEmpty, ListReadError } from "@/components/ui/list-read-error";
import { ServerDeleteAgentNote } from "@/pages/serverDeleteAgentNote";
import { useEffect, useMemo, useRef, useState } from "react";
import { humanTime } from "../network/_shared";
import { useNavigate, useSearchParams } from "react-router-dom";
import { AgentVersionCell } from "@/components/AgentVersionCell";
import { AgentVersionSkewList } from "@/components/AgentVersionSkewList";
import { VersionDiffersToggle } from "@/components/VersionDiffersToggle";
import { useVersionDiffersFilter } from "@/hooks/useVersionDiffersFilter";
import { versionDiffers } from "@/lib/agentVersionSkew";
import { useStickyLocation } from "@/lib/stickyLocation";
import { useAutoSelectOnly } from "@/lib/useAutoSelectOnly";
import {
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  Cpu,
  HardDrive,
  Pause,
  Pencil,
  Phone,
  Play,
  Plus,
  RefreshCw,
  Server,
  Trash2,
  Wifi,
} from "lucide-react";
import {
  dhcpApi,
  dhcpLeaseHistoryApi,
  ipamApi,
  type DHCPPool,
  type DHCPPoolOccupancy,
  type DHCPScope,
  type DHCPServer,
  type DHCPServerGroup,
  type DHCPStaticAssignment,
  type DHCPClientClass,
  type DHCPOptionTemplate,
  type DHCPLease,
  formatApiError,
} from "@/lib/api";
import {
  ResizablePane,
  useFoldingPane,
  type FoldingPane,
} from "@/components/ui/resizable-pane";
import { useSessionState } from "@/lib/useSessionState";
import { copyToClipboard } from "@/lib/clipboard";
import { cn, zebraBodyCls } from "@/lib/utils";
import { useTableSort, SortableTh } from "@/lib/useTableSort";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu";
import { HeaderButton } from "@/components/ui/header-button";
import { Modal } from "@/components/ui/modal";
import { Pager } from "@/components/ui/pager";
import { TagFilterChips } from "@/components/TagFilterChips";
import { AskAIButton } from "@/components/copilot/AskAIButton";
import { ServicesUsingButton } from "@/components/ServicesUsingButton";
import { CreateServerGroupModal } from "./CreateServerGroupModal";
import { CreateServerModal } from "./CreateServerModal";
import { ServerDetailModal } from "./ServerDetailModal";
import { ReprovisionLeaseModal } from "./ReprovisionLeaseModal";
import { PauseServerModal } from "@/components/ui/pause-server-modal";
import { ConfigApplyChip } from "@/components/ConfigApplyChip";
import { DaemonStateChip } from "@/components/DaemonStateChip";
import { DuplicateAgentChip } from "@/components/DuplicateAgentChip";
import { AgentMemoryCell } from "@/components/AgentMemoryCell";
import { SpoolChip } from "@/components/SpoolChip";
import { CreateScopeModal } from "./CreateScopeModal";
import { CreateClientClassModal } from "./CreateClientClassModal";
import { CreateOptionTemplateModal } from "./CreateOptionTemplateModal";
import { CreateStaticAssignmentModal } from "./CreateStaticAssignmentModal";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import {
  NEEDS_SUPERADMIN,
  permissionGate,
  usePermissions,
} from "@/hooks/usePermissions";
import { MacBlocksTab } from "./MacBlocksTab";
import { DevicePoliciesTab } from "./DevicePoliciesTab";
import { PhoneProfilesTab } from "./PhoneProfilesTab";
import {
  ServingVerdictTag,
  WindowsFailoverPanel,
} from "./WindowsFailoverPanel";
import {
  GROUP_FAILOVER_QUERY_KEY,
  servingByScopeId,
  useGroupFailover,
} from "./windowsFailover";
import { deleteServerDescription } from "./serverDeleteCopy";
import { DeleteConfirmModal, isGone, StatusDot, V6NoHaTag } from "./_shared";
import { fromLocalInputValue, toLocalInputValue } from "@/lib/localTime";
import { scopeDeleteCopy } from "@/lib/dhcp-scope-delete";
import { syncLabel } from "@/lib/dhcp-sync-label";
import { scopePickerLabel } from "@/lib/dhcp-scope-label";
import { poolOccupancyTone } from "@/lib/pool-occupancy-tone";
import { haPillTitle, v6ScopeLacksHa } from "@/lib/dhcpHa";
import {
  APPROVAL_QUEUED_MESSAGE,
  CHANGE_REQUEST_QUERY_KEY,
  handleApprovalQueued,
} from "@/lib/approvalQueue";
import { UngroupedServerNote } from "./UngroupedServerNote";

// #1861 — the DHCP data surfaces (scopes, statics, client classes, option
// templates) gate each control on the route's own resource permission; the
// server, server-group and failover controls stay superadmin-only.
const DHCP_LABELS: Record<string, string> = {
  dhcp_scope: "DHCP scopes",
  dhcp_static: "DHCP static assignments",
  dhcp_client_class: "DHCP client classes",
  dhcp_option_template: "DHCP option templates",
};

/** Every DHCP list on the page; only those on screen are read again. */
function isDhcpQuery(query: { queryKey: readonly unknown[] }): boolean {
  return String(query.queryKey[0]).startsWith("dhcp-");
}

function useDhcpGate() {
  const perms = usePermissions();
  return (action: "write" | "delete", resourceType: string) =>
    permissionGate(
      perms.can(action, resourceType),
      `Requires ${action} permission on ${DHCP_LABELS[resourceType] ?? resourceType}`,
    );
}

type Selection =
  | { type: "group"; group: DHCPServerGroup }
  | { type: "server"; group: DHCPServerGroup | null; server: DHCPServer }
  | null;

type Tab =
  | "scopes"
  | "pools"
  | "statics"
  | "classes"
  | "option-templates"
  | "mac-blocks"
  | "leases"
  | "history"
  | "options";

// ─────────────────────────────────────────────────────────────────────────────
// Sidebar
// ─────────────────────────────────────────────────────────────────────────────

function GroupSidebar({
  selection,
  onSelect,
  onCreateGroup,
  autoExpandGroupId,
  fold,
}: {
  fold: FoldingPane;
  selection: Selection;
  onSelect: (s: Selection) => void;
  onCreateGroup: () => void;
  // #5069 — a group the page just auto-selected; open it like a click would.
  autoExpandGroupId?: string | null;
}) {
  // #1339 — every DHCP server group, server and Kea-tab write takes a
  // superadmin (the DHCP routers' handlers take SuperAdmin).
  const superadminGate = permissionGate(
    usePermissions().isSuperadmin,
    NEEDS_SUPERADMIN,
  );
  const qc = useQueryClient();
  const [expanded, setExpanded] = useSessionState<Set<string>>(
    "spatium.dhcp.expandedGroups",
    new Set(),
  );
  const {
    data: groups = [],
    isLoading,
    error: groupsError,
  } = useQuery({
    queryKey: ["dhcp-groups"],
    queryFn: dhcpApi.listGroups,
  });
  const { data: serversData, error: serversError } = useQuery({
    queryKey: ["dhcp-servers", "all"],
    queryFn: () => dhcpApi.listServers(),
    // While a delete is being worked off (#6977) poll, so "Removing…" clears.
    refetchInterval: (query) =>
      query.state.data?.some((s) => s.removing) ? 3_000 : false,
  });
  const ungrouped = (serversData ?? []).filter((s) => !s.removing);
  // Shown where they were, or with the ungrouped ones when that group is gone.
  const removing = (serversData ?? []).filter((s) => s.removing);
  const removingUngrouped = removing.filter(
    (s) => !groups.some((g) => g.id === s.removing_group_id),
  );

  useEffect(() => {
    if (autoExpandGroupId)
      setExpanded((prev) => new Set([...prev, autoExpandGroupId]));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoExpandGroupId]);

  function toggle(id: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  return (
    <ResizablePane
      fold={fold}
      foldName={selection?.type === "server" ? "Server" : "Server group"}
      storageKey="dhcp"
      defaultWidth={288}
      label="Resize DHCP server groups tree"
      className="flex flex-col border-r bg-card"
    >
      <div className="flex items-center justify-between px-4 py-3 border-b">
        <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
          DHCP Server Groups
        </span>
        <div className="flex gap-1">
          <button
            className="flex h-6 w-6 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground"
            onClick={() => {
              // Force refetch — bare invalidate only marks queries
              // stale, which isn't enough when the user pressed
              // Refresh after external changes (API, another tab).
              qc.refetchQueries({ queryKey: ["dhcp-groups"] });
              qc.refetchQueries({ queryKey: ["dhcp-servers"] });
              qc.refetchQueries({ queryKey: ["dhcp-scopes"] });
              // #7557 — and whatever list the open tab shows.
              qc.invalidateQueries({ predicate: isDhcpQuery });
            }}
            title="Reload server groups, servers and scopes from the control plane. Changes nothing."
            aria-label="Refresh"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
          <button
            className="flex h-6 w-6 items-center justify-center rounded hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
            onClick={onCreateGroup}
            title="New group"
            aria-label="New group"
            {...superadminGate}
          >
            <Plus className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto py-1">
        {isLoading && (
          <p className="px-4 py-2 text-xs text-muted-foreground">Loading…</p>
        )}
        {/* A refused or failed read says so, not an empty estate (#3337). */}
        {groups.length === 0 && !isLoading && groupsError != null && (
          <p className="px-4 pt-6 text-center text-xs">
            <ListReadError error={groupsError} what="DHCP server groups" />
          </p>
        )}
        {groups.length === 0 && !isLoading && groupsError == null && (
          <div className="px-4 pt-6 text-center">
            <Wifi className="h-8 w-8 text-muted-foreground/30 mx-auto mb-2" />
            <p className="text-xs text-muted-foreground mb-3">
              No server groups yet.
            </p>
            <button
              className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs mx-auto hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
              onClick={onCreateGroup}
              {...superadminGate}
            >
              <Plus className="h-3 w-3" /> Create Group
            </button>
          </div>
        )}

        {groups.map((g) => {
          const isExpanded = expanded.has(g.id);
          const selected =
            selection?.type === "group" && selection.group.id === g.id;
          const serversInGroup = ungrouped.filter(
            (s) => s.server_group_id === g.id,
          );
          const removingFromGroup = removing.filter(
            (s) => s.removing_group_id === g.id,
          );

          return (
            <div key={g.id}>
              <div
                className={cn(
                  "flex items-center rounded-md mx-1",
                  selected && "bg-primary text-primary-foreground",
                )}
              >
                <button
                  className={cn(
                    "ml-1 flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-sm border text-[10px] font-bold",
                    selected
                      ? "border-primary-foreground/60 bg-primary text-primary-foreground"
                      : "border-border bg-background text-muted-foreground hover:border-primary hover:text-primary",
                  )}
                  onClick={(e) => {
                    e.stopPropagation();
                    toggle(g.id);
                  }}
                  aria-expanded={isExpanded}
                  aria-label={`${isExpanded ? "Collapse" : "Expand"} ${g.name}`}
                  title={isExpanded ? "Collapse" : "Expand"}
                >
                  {isExpanded ? "−" : "+"}
                </button>
                <button
                  className="flex flex-1 items-center gap-2 py-1.5 pl-2 pr-1 min-w-0"
                  aria-current={selected ? "page" : undefined}
                  onClick={() => {
                    onSelect({ type: "group", group: g });
                    if (!isExpanded) toggle(g.id);
                  }}
                >
                  <Wifi className="h-3.5 w-3.5 flex-shrink-0" />
                  <span className="text-sm font-medium truncate">{g.name}</span>
                  <span className="ml-auto text-xs text-muted-foreground">
                    {/* A refused, failed or unanswered read has no count (#3426). */}
                    {serversData !== undefined ? serversInGroup.length : null}
                  </span>
                </button>
              </div>

              {isExpanded && (
                <div className="ml-6 mb-1">
                  {/* A refused or failed read says so, and one not answered
                      yet says nothing: neither is "No servers in this
                      group." (#3426). */}
                  {serversInGroup.length === 0 && serversError != null && (
                    <p className="py-1 text-xs">
                      <ListReadError error={serversError} what="DHCP servers" />
                    </p>
                  )}
                  {serversInGroup.length === 0 &&
                    removingFromGroup.length === 0 &&
                    serversData !== undefined &&
                    serversError == null && (
                      <p className="py-1 text-xs text-muted-foreground/70">
                        No servers in this group.
                      </p>
                    )}
                  {serversInGroup.map((s) => {
                    const active =
                      selection?.type === "server" &&
                      selection.server.id === s.id;
                    return (
                      <button
                        key={s.id}
                        aria-current={active ? "page" : undefined}
                        onClick={() =>
                          onSelect({ type: "server", group: g, server: s })
                        }
                        className={cn(
                          "flex w-full items-center gap-2 rounded-md px-2 py-1 text-xs",
                          active
                            ? "bg-primary/10 text-primary font-medium"
                            : "hover:bg-accent",
                        )}
                      >
                        <StatusDot status={s.status} />
                        <span className="truncate">{s.name}</span>
                      </button>
                    );
                  })}
                  {removingFromGroup.map((s) => (
                    <RemovingServer
                      key={s.id}
                      server={s}
                      className="px-2 py-1"
                    />
                  ))}
                </div>
              )}
            </div>
          );
        })}

        {/* Ungrouped servers */}
        {(ungrouped.some((s) => !s.server_group_id) ||
          removingUngrouped.length > 0) && (
          <div className="mt-3 border-t pt-2">
            <p className="px-4 pb-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground/60">
              Ungrouped Servers
            </p>
            {ungrouped
              .filter((s) => !s.server_group_id)
              .map((s) => {
                const active =
                  selection?.type === "server" && selection.server.id === s.id;
                return (
                  <button
                    key={s.id}
                    aria-current={active ? "page" : undefined}
                    onClick={() =>
                      onSelect({ type: "server", group: null, server: s })
                    }
                    className={cn(
                      "flex w-full items-center gap-2 rounded-md px-3 py-1.5 text-xs mx-1",
                      active
                        ? "bg-primary/10 text-primary font-medium"
                        : "hover:bg-accent",
                    )}
                  >
                    <StatusDot status={s.status} />
                    <span className="truncate">{s.name}</span>
                  </button>
                );
              })}
            {removingUngrouped.map((s) => (
              <RemovingServer
                key={s.id}
                server={s}
                className="mx-1 px-3 py-1.5"
              />
            ))}
          </div>
        )}
      </div>
    </ResizablePane>
  );
}

/** "Removing…" as on the DNS page (#4173): a worker is taking the server out. */
function RemovingChip() {
  return (
    <span
      className="inline-flex flex-shrink-0 items-center rounded bg-amber-500/15 px-1.5 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-400"
      title="Being deleted in the background: it serves nothing any more, its agent is refused, and it disappears here when done"
    >
      Removing…
    </span>
  );
}

/** A server on its way out (#6977). There is nothing to open: no page of it
 * takes a change any more. */
function RemovingServer({
  server,
  className,
}: {
  server: DHCPServer;
  className: string;
}) {
  return (
    <div
      className={cn(
        "flex items-center gap-2 text-xs text-muted-foreground",
        className,
      )}
    >
      <span className="truncate">{server.name}</span>
      <RemovingChip />
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Group detail view
// ─────────────────────────────────────────────────────────────────────────────

/**
 * A group is "Kea-managed" when it has at least one Kea member. Those
 * groups host the canonical config tabs (scopes / pools / statics /
 * classes / option templates / MAC blocks / PXE profiles) on the group
 * detail page, since every Kea peer in the group renders the same
 * config bundle.
 *
 * Windows-DHCP groups (or groups with no members yet) keep the legacy
 * per-server layout — Windows operators expect to see scopes on the
 * server they're administering, and group membership for Windows DHCP
 * is typically a one-server group anyway. Per the project model,
 * groups are single-vendor today (Kea OR Windows, not mixed), so the
 * `kea_member_count >= 1` test is sufficient.
 */
/** A lease's client identity (#1141): the MAC where there is one, otherwise
 * the DUID (DHCPv6, and DHCPv4 clients that send one, #6194) or, for a DHCPv4
 * client with neither, its client id. These run to 40+ characters, so the cell
 * truncates and the tooltip carries the whole value and the IAID. */
function LeaseClientId({
  mac,
  duid,
  iaid,
}: {
  mac: string | null;
  duid?: string | null;
  iaid?: number | null;
}) {
  if (mac) return <>{mac}</>;
  if (!duid) return <span className="text-muted-foreground">—</span>;
  // A DUID comes with an IAID; a bare client id does not.
  const label = iaid != null ? "DUID" : "Client ID";
  const title = `${label} ${duid}${iaid != null ? ` · IAID ${iaid}` : ""}`;
  return (
    <span
      title={title}
      className="inline-block max-w-[16rem] truncate align-bottom"
    >
      <span className="text-muted-foreground">{label} </span>
      {duid}
    </span>
  );
}

function groupIsKeaManaged(group: DHCPServerGroup): boolean {
  return group.kea_member_count > 0;
}

function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      {...tabButtonProps(active)}
      onClick={onClick}
      className={cn(
        "px-3 py-2 text-xs font-medium border-b-2 -mb-px transition-colors",
        active
          ? "border-primary text-foreground"
          : "border-transparent text-muted-foreground hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

type GroupTab =
  | "servers"
  | "scopes"
  | "pools"
  | "statics"
  | "classes"
  | "option-templates"
  | "mac-blocks"
  | "phone-profiles"
  | "device-policies"
  | "responders"
  | "router-advertisements";

function GroupDetailView({
  group,
  onEdit,
  onDelete,
  onAddServer,
  onSelectServer,
  onEditServer,
  onDeleteServer,
}: {
  group: DHCPServerGroup;
  onEdit: () => void;
  onDelete: () => void;
  onAddServer: () => void;
  onSelectServer: (s: DHCPServer) => void;
  onEditServer: (s: DHCPServer) => void;
  onDeleteServer: (s: DHCPServer) => void;
}) {
  // #1339 — every DHCP server group, server and Kea-tab write takes a
  // superadmin (the DHCP routers' handlers take SuperAdmin).
  const superadminGate = permissionGate(
    usePermissions().isSuperadmin,
    NEEDS_SUPERADMIN,
  );
  const qc = useQueryClient();
  const navigate = useNavigate();
  // Per-group tab persistence keyed on group id so navigating between
  // groups in the sidebar doesn't bounce the operator off the tab they
  // were just working on.
  const [tab, setTab] = useSessionStateGroupTab(group.id);
  // #5941 — a "version differs" link shows the servers, not whichever tab
  // this group was last left on.
  const [versionLink] = useVersionDiffersFilter();
  useEffect(() => {
    if (versionLink) setTab("servers");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const { enabled: moduleEnabled } = useFeatureModules();
  const raEnabled = moduleEnabled("ipv6.router_advertisements");
  const {
    data: servers = [],
    isFetching,
    error: groupServersError,
  } = useQuery({
    queryKey: ["dhcp-servers", group.id],
    queryFn: () => dhcpApi.listServers(group.id),
    refetchInterval: 30_000,
  });
  const isKea = groupIsKeaManaged(group);

  // Server list carries ha_state and agent_last_seen, which both
  // change after a group mode edit (hot-standby ↔ load-balancing)
  // once each agent re-renders and its status-get poll fires. Also
  // invalidate dhcp-groups in case the group itself was just edited
  // from another tab / modal and we want the HA mode pill + tuning
  // to be fresh.
  const handleRefresh = () => {
    qc.invalidateQueries({ queryKey: ["dhcp-servers", group.id] });
    qc.invalidateQueries({ queryKey: ["dhcp-groups"] });
    qc.invalidateQueries({ queryKey: [GROUP_FAILOVER_QUERY_KEY, group.id] });
    // #7557 — the open tab's own list (scopes, pools, reservations, …).
    qc.invalidateQueries({ predicate: isDhcpQuery });
  };

  return (
    <div className="flex flex-col h-full overflow-hidden">
      <div className="border-b px-6 py-4 bg-card">
        <div className="flex items-start justify-between gap-4 max-md:flex-wrap">
          <div>
            <div className="flex items-center gap-3 max-md:flex-wrap">
              <h1 className="text-lg font-semibold">{group.name}</h1>
              <span className="rounded-full bg-muted px-2 py-0.5 text-xs">
                {group.mode}
              </span>
              <span className="text-xs text-muted-foreground">
                {servers.length} server{servers.length !== 1 ? "s" : ""}
              </span>
            </div>
            {group.description && (
              <p className="mt-1 text-xs text-muted-foreground">
                {group.description}
              </p>
            )}
            {(group.ha_sidelined_members?.length ?? 0) > 0 && (
              <p
                className="mt-1 text-xs text-amber-700 dark:text-amber-400"
                data-testid="ha-sidelined-members"
              >
                More than two Kea members: HA runs between the members that have
                an HA Peer URL, and {group.ha_sidelined_members!.join(", ")}{" "}
                {group.ha_sidelined_members!.length > 1
                  ? "serve no scopes until each has one"
                  : "serves no scopes until it has one"}{" "}
                (Edit server → HA Peer URL), so nothing hands out the same pool
                uncoordinated.
                {group.ha_autofill_skipped_reason ===
                  "more_than_two_kea_members" &&
                  " Not filled automatically: a third Kea member joins as an HA backup, and roles follow server order, so it could take the primary role from the existing pair."}
                {group.ha_autofill_skipped_reason === "bridged_network_mode" &&
                  " Not filled automatically: in bridged mode the node address is not where Kea listens."}
              </p>
            )}
            {(group.ha_peer_urls_missing?.length ?? 0) > 0 &&
              (group.ha_sidelined_members?.length ?? 0) === 0 && (
                <p
                  className="mt-1 text-xs text-amber-700 dark:text-amber-400"
                  data-testid="ha-peer-urls-missing"
                >
                  HA is not running: no HA Peer URL on{" "}
                  {group.ha_peer_urls_missing!.join(", ")}. Set it on each
                  server (Edit server → HA Peer URL), e.g.{" "}
                  <span className="font-mono">http://&lt;host&gt;:8000/</span>.
                  {group.ha_autofill_skipped_reason ===
                    "more_than_two_kea_members" &&
                    " Not filled automatically: a third Kea member joins as an HA backup, and roles follow server order, so it could take the primary role from the existing pair."}
                  {group.ha_autofill_skipped_reason ===
                    "bridged_network_mode" &&
                    " Not filled automatically: in bridged mode the node address is not where Kea listens."}
                </p>
              )}
          </div>
          <div className="flex items-center gap-2 max-md:flex-wrap">
            <AskAIButton
              context={[
                `DHCP server group ${group.name}`,
                `mode: ${group.mode}`,
                `${servers.length} server${servers.length !== 1 ? "s" : ""}`,
                group.description ? `description: ${group.description}` : null,
                `group_id: ${group.id}`,
              ]
                .filter(Boolean)
                .join(", ")}
              tooltip="Ask AI about this DHCP group"
              prompt="Summarise this DHCP group — its servers, scopes, recent leases, and anything notable."
            />
            <HeaderButton
              icon={RefreshCw}
              iconClassName={isFetching ? "animate-spin" : ""}
              onClick={handleRefresh}
              title="Refresh server list, HA state and this tab"
            >
              Refresh
            </HeaderButton>
            <HeaderButton
              icon={HardDrive}
              onClick={() =>
                navigate(`/dhcp/groups/${encodeURIComponent(group.id)}/pxe`)
              }
              title="PXE / iPXE provisioning profiles for this group"
            >
              PXE Profiles
            </HeaderButton>
            <HeaderButton icon={Pencil} onClick={onEdit} {...superadminGate}>
              Edit Group
            </HeaderButton>
            <HeaderButton
              variant="destructive"
              icon={Trash2}
              onClick={onDelete}
              {...superadminGate}
            >
              Delete Group
            </HeaderButton>
          </div>
        </div>
      </div>

      {isKea && (
        <div className="border-b px-6 bg-card">
          <div
            className="flex gap-1 max-md:flex-wrap"
            {...tabListProps("Group sections")}
          >
            <TabButton
              active={tab === "servers"}
              onClick={() => setTab("servers")}
            >
              Servers
            </TabButton>
            <TabButton
              active={tab === "scopes"}
              onClick={() => setTab("scopes")}
            >
              Scopes
            </TabButton>
            <TabButton active={tab === "pools"} onClick={() => setTab("pools")}>
              Pools
            </TabButton>
            <TabButton
              active={tab === "statics"}
              onClick={() => setTab("statics")}
            >
              Static Assignments
            </TabButton>
            <TabButton
              active={tab === "classes"}
              onClick={() => setTab("classes")}
            >
              Client Classes
            </TabButton>
            <TabButton
              active={tab === "option-templates"}
              onClick={() => setTab("option-templates")}
            >
              Option Templates
            </TabButton>
            <TabButton
              active={tab === "mac-blocks"}
              onClick={() => setTab("mac-blocks")}
            >
              MAC Blocks
            </TabButton>
            <TabButton
              active={tab === "phone-profiles"}
              onClick={() => setTab("phone-profiles")}
            >
              Phone Profiles
            </TabButton>
            <TabButton
              active={tab === "device-policies"}
              onClick={() => setTab("device-policies")}
            >
              Device Policies
            </TabButton>
            <TabButton
              active={tab === "responders"}
              onClick={() => setTab("responders")}
            >
              Responders
            </TabButton>
            {raEnabled && (
              <TabButton
                active={tab === "router-advertisements"}
                onClick={() => setTab("router-advertisements")}
              >
                Router Adverts
              </TabButton>
            )}
          </div>
        </div>
      )}

      <div className="flex-1 overflow-auto p-6">
        {(!isKea || tab === "servers") && (
          <>
            <GroupServersList
              serversError={groupServersError}
              servers={servers}
              onAddServer={onAddServer}
              onSelectServer={onSelectServer}
              onEditServer={onEditServer}
              onDeleteServer={onDeleteServer}
            />
            {/* #1110 — renders nothing for a group without Windows members. */}
            <WindowsFailoverPanel groupId={group.id} />
          </>
        )}
        {isKea && tab === "scopes" && <ServerScopesTab groupId={group.id} />}
        {isKea && tab === "pools" && (
          <ServerPoolsOrStaticsTab groupId={group.id} kind="pools" />
        )}
        {isKea && tab === "statics" && (
          <ServerPoolsOrStaticsTab groupId={group.id} kind="statics" />
        )}
        {isKea && tab === "classes" && <ClientClassesTab groupId={group.id} />}
        {isKea && tab === "option-templates" && (
          <OptionTemplatesTab groupId={group.id} />
        )}
        {isKea && tab === "mac-blocks" && <MacBlocksTab groupId={group.id} />}
        {isKea && tab === "phone-profiles" && (
          <PhoneProfilesTab groupId={group.id} />
        )}
        {isKea && tab === "device-policies" && (
          <DevicePoliciesTab groupId={group.id} />
        )}
        {isKea && tab === "responders" && <RespondersTab groupId={group.id} />}
        {isKea && raEnabled && tab === "router-advertisements" && (
          <RouterAdvertisementsTab groupId={group.id} />
        )}
      </div>
    </div>
  );
}

// Rogue-DHCP observed responders (#370). Lists DHCP servers the active probe
// saw answering on this group's segments + lets the operator acknowledge a
// known-but-external one (allowlists it so the rogue alert auto-resolves).
export function RespondersTab({ groupId }: { groupId: string }) {
  const qc = useQueryClient();
  // Acknowledging allowlists the source: a POST the router gates as
  // write on dhcp_server (no SuperAdmin on the handler).
  const ackGate = permissionGate(
    usePermissions().can("write", "dhcp_server"),
    "Requires write permission on DHCP servers",
  );
  const {
    data: responders = [],
    isFetching,
    error: respondersError,
  } = useQuery({
    queryKey: ["dhcp-responders", groupId],
    queryFn: () => dhcpApi.listResponders(groupId),
  });
  const ack = useMutation({
    mutationFn: (id: string) => dhcpApi.acknowledgeResponder(groupId, id),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["dhcp-responders", groupId] }),
  });
  const badge = (c: string) =>
    c === "rogue"
      ? "bg-rose-100 text-rose-700 dark:bg-rose-900/30 dark:text-rose-300"
      : c === "acknowledged"
        ? "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-300"
        : "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-300";
  return (
    <div className="space-y-3">
      <p className="text-xs text-muted-foreground">
        DHCP servers seen answering on this group's segments by the active probe
        (enable <code>DHCP_ROGUE_PROBE_ENABLED=1</code> on the agent). Unknown
        responders classify <span className="text-rose-600">rogue</span>, and
        fire the Rogue DHCP alert once that rule is enabled (Alerts → Rules; it
        ships disabled)
        {!ackGate.disabled &&
          " — acknowledge a known-but-external one to allowlist it"}
        .
      </p>
      <div className="rounded-lg border overflow-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b bg-muted/30 text-xs">
              <th className="px-3 py-2 text-left font-medium">Source IP</th>
              <th className="px-3 py-2 text-left font-medium">Server ID</th>
              <th className="px-3 py-2 text-left font-medium">MAC</th>
              <th className="px-3 py-2 text-left font-medium">Offered</th>
              <th className="px-3 py-2 text-left font-medium">Class</th>
              <th className="px-3 py-2 text-left font-medium">Last seen</th>
              <th className="px-3 py-2 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody className={zebraBodyCls}>
            {responders.length === 0 && (
              <tr>
                <td
                  colSpan={7}
                  className="p-6 text-center text-sm text-muted-foreground"
                >
                  {isFetching ? (
                    "Loading…"
                  ) : (
                    <ListEmpty error={respondersError} what="the responders">
                      No responders observed.
                    </ListEmpty>
                  )}
                </td>
              </tr>
            )}
            {responders.map((r) => (
              <tr key={r.id} className="border-b last:border-0">
                <td className="px-3 py-1.5 font-mono text-xs">{r.source_ip}</td>
                <td className="px-3 py-1.5 font-mono text-xs">
                  {r.server_identifier}
                </td>
                <td className="px-3 py-1.5 font-mono text-xs">
                  {r.source_mac || "—"}
                </td>
                <td className="px-3 py-1.5 font-mono text-xs">
                  {r.offered_ip || "—"}
                </td>
                <td className="px-3 py-1.5">
                  <span
                    className={cn(
                      "rounded-full px-2 py-0.5 text-xs",
                      badge(r.classification),
                    )}
                  >
                    {r.classification}
                  </span>
                </td>
                <td className="px-3 py-1.5 text-xs text-muted-foreground">
                  {new Date(r.last_seen_at).toLocaleString()}
                </td>
                <td className="px-3 py-1.5 text-right">
                  {r.classification === "rogue" && (
                    <button
                      onClick={() => {
                        armRemovalFocus();
                        ack.mutate(r.id);
                      }}
                      disabled={ack.isPending}
                      className="rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
                      {...ackGate}
                    >
                      Acknowledge
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// IPv6 Router Advertisements (#524). Shows the radvd config the group's
// RA-enabled scopes render to (M/O flags, lifetimes, RDNSS/DNSSL) plus the
// routers the passive RA sniffer has observed, with an acknowledge action
// that allowlists an expected router so the rogue_ra alert auto-resolves.
export function RouterAdvertisementsTab({ groupId }: { groupId: string }) {
  const qc = useQueryClient();
  // Acknowledging allowlists the source: a POST the router gates as
  // write on dhcp_server (no SuperAdmin on the handler).
  const ackGate = permissionGate(
    usePermissions().can("write", "dhcp_server"),
    "Requires write permission on DHCP servers",
  );
  const { data: preview } = useQuery({
    queryKey: ["ra-config", groupId],
    queryFn: () => dhcpApi.raConfigPreview(groupId),
  });
  const {
    data: routers = [],
    isFetching,
    error: routersError,
  } = useQuery({
    queryKey: ["ra-routers", groupId],
    queryFn: () => dhcpApi.listObservedRARouters(groupId),
  });
  const ack = useMutation({
    mutationFn: (id: string) => dhcpApi.acknowledgeRARouter(groupId, id),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["ra-routers", groupId] }),
  });
  const badge = (c: string) =>
    c === "rogue"
      ? "bg-rose-100 text-rose-700 dark:bg-rose-900/30 dark:text-rose-300"
      : c === "acknowledged"
        ? "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-300"
        : "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-300";
  return (
    <div className="space-y-5">
      <div className="space-y-2">
        <h3 className="text-sm font-medium">
          RA configuration ({preview?.scopes.length ?? 0} subnet
          {(preview?.scopes.length ?? 0) === 1 ? "" : "s"})
        </h3>
        <p className="text-xs text-muted-foreground">
          Rendered radvd config for scopes with RA enabled. The DHCP agent runs
          radvd from this when <code>RADVD_MANAGED=1</code>. Turn RA on per
          scope in the scope's IPv6 settings.
        </p>
        {preview && preview.scopes.length > 0 ? (
          <>
            <div className="rounded-lg border overflow-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b bg-muted/30 text-xs">
                    <th className="px-3 py-2 text-left font-medium">Prefix</th>
                    <th className="px-3 py-2 text-left font-medium">Iface</th>
                    <th className="px-3 py-2 text-left font-medium">M / O</th>
                    <th className="px-3 py-2 text-left font-medium">
                      Router life
                    </th>
                    <th className="px-3 py-2 text-left font-medium">RDNSS</th>
                  </tr>
                </thead>
                <tbody className={zebraBodyCls}>
                  {preview.scopes.map((s) => (
                    <tr key={s.scope_id} className="border-b last:border-0">
                      <td className="px-3 py-1.5 font-mono text-xs">
                        {s.subnet_cidr}
                      </td>
                      <td className="px-3 py-1.5 text-xs">
                        {s.interface || "(default)"}
                      </td>
                      <td className="px-3 py-1.5 font-mono text-xs">
                        {s.managed_flag ? "1" : "0"} /{" "}
                        {s.other_flag ? "1" : "0"}
                      </td>
                      <td className="px-3 py-1.5 text-xs">
                        {s.router_lifetime}s
                      </td>
                      <td className="px-3 py-1.5 font-mono text-xs">
                        {s.rdnss.length ? s.rdnss.join(", ") : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <details className="text-xs">
              <summary className="cursor-pointer text-muted-foreground">
                Show rendered radvd.conf
              </summary>
              <pre className="mt-2 overflow-auto rounded-lg border bg-muted/30 p-3 font-mono text-xs">
                {preview.radvd_conf}
              </pre>
            </details>
          </>
        ) : (
          <p className="text-xs text-muted-foreground">
            No RA-enabled IPv6 scopes in this group yet.
          </p>
        )}
      </div>

      <div className="space-y-2">
        <h3 className="text-sm font-medium">Observed routers</h3>
        <p className="text-xs text-muted-foreground">
          IPv6 routers seen advertising on this group's segments by the passive
          RA sniffer (enable <code>DHCP_RA_SNIFFER_ENABLED=1</code> on the
          agent). Unknown routers classify{" "}
          <span className="text-rose-600">rogue</span>, and fire the Rogue IPv6
          router alert once that rule is enabled (Alerts → Rules; it ships
          disabled)
          {!ackGate.disabled &&
            " — acknowledge an expected one to allowlist it"}
          .
        </p>
        <div className="rounded-lg border overflow-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b bg-muted/30 text-xs">
                <th className="px-3 py-2 text-left font-medium">Source</th>
                <th className="px-3 py-2 text-left font-medium">MAC</th>
                <th className="px-3 py-2 text-left font-medium">Prefixes</th>
                <th className="px-3 py-2 text-left font-medium">M / O</th>
                <th className="px-3 py-2 text-left font-medium">Class</th>
                <th className="px-3 py-2 text-left font-medium">Last seen</th>
                <th className="px-3 py-2 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className={zebraBodyCls}>
              {routers.length === 0 && (
                <tr>
                  <td
                    colSpan={7}
                    className="p-6 text-center text-sm text-muted-foreground"
                  >
                    {isFetching ? (
                      "Loading…"
                    ) : (
                      <ListEmpty error={routersError} what="the routers">
                        No routers observed.
                      </ListEmpty>
                    )}
                  </td>
                </tr>
              )}
              {routers.map((r) => (
                <tr key={r.id} className="border-b last:border-0">
                  <td className="px-3 py-1.5 font-mono text-xs">
                    {r.source_ip}
                  </td>
                  <td className="px-3 py-1.5 font-mono text-xs">
                    {r.source_mac || "—"}
                  </td>
                  <td className="px-3 py-1.5 font-mono text-xs">
                    {r.prefixes.length ? r.prefixes.join(", ") : "—"}
                  </td>
                  <td className="px-3 py-1.5 font-mono text-xs">
                    {r.managed_flag ? "1" : "0"} / {r.other_flag ? "1" : "0"}
                  </td>
                  <td className="px-3 py-1.5">
                    <span
                      className={cn(
                        "rounded-full px-2 py-0.5 text-xs",
                        badge(r.classification),
                      )}
                    >
                      {r.classification}
                    </span>
                  </td>
                  <td className="px-3 py-1.5 text-xs text-muted-foreground">
                    {new Date(r.last_seen_at).toLocaleString()}
                  </td>
                  <td className="px-3 py-1.5 text-right">
                    {r.classification === "rogue" && (
                      <button
                        onClick={() => {
                          armRemovalFocus();
                          ack.mutate(r.id);
                        }}
                        disabled={ack.isPending}
                        className="rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
                        {...ackGate}
                      >
                        Acknowledge
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// Per-group sessionStorage-backed tab state so each group remembers
// the last-active tab independently. A bare `useSessionState` would key
// the same storage slot for every group; we want one per group id.
function useSessionStateGroupTab(
  groupId: string,
): [GroupTab, (next: GroupTab) => void] {
  const key = `dhcp.group.${groupId}.tab`;
  return useSessionState<GroupTab>(key, "servers");
}

// Health pill colour tokens — kept aligned with the DNS ServersTab so
// active / unreachable / syncing / error all render the same green /
// red / blue / red across both pages.
const SERVER_STATUS_PILL_CLS: Record<string, string> = {
  active: "bg-emerald-500/15 text-emerald-600",
  unreachable: "bg-red-500/15 text-red-600",
  syncing: "bg-blue-500/15 text-blue-600",
  pending: "bg-amber-500/15 text-amber-600",
  error: "bg-red-500/15 text-red-600",
  disabled: "bg-muted text-muted-foreground",
};

const SERVER_STATUS_DOT_CLS: Record<string, string> = {
  active: "bg-emerald-500",
  unreachable: "bg-red-500",
  syncing: "bg-blue-500",
  pending: "bg-amber-500",
  error: "bg-red-500",
  disabled: "bg-muted-foreground/40",
};

export function GroupServersList({
  servers,
  serversError,
  onAddServer,
  onSelectServer,
  onEditServer,
  onDeleteServer,
}: {
  servers: DHCPServer[];
  /** The server list query's error: a failed read is not "No servers." */
  serversError?: unknown;
  onAddServer: () => void;
  onSelectServer: (s: DHCPServer) => void;
  onEditServer: (s: DHCPServer) => void;
  onDeleteServer: (s: DHCPServer) => void;
}) {
  // #1339 — every DHCP server group, server and Kea-tab write takes a
  // superadmin (the DHCP routers' handlers take SuperAdmin).
  const superadminGate = permissionGate(
    usePermissions().isSuperadmin,
    NEEDS_SUPERADMIN,
  );
  const qc = useQueryClient();
  const pauseMutId = useRef<string | null>(null);
  // Pause / resume mutations — shared instance for every row so the
  // ``isPending`` flag can target a single button at a time without
  // multiplying React Query keys. The ``pauseMutId`` ref records which
  // server id is in flight so the buttons stay disabled only on the
  // row being mutated.
  const pauseMut = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      dhcpApi.pauseServer(id, reason),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["dhcp-servers"] }),
    onSettled: () => {
      pauseMutId.current = null;
    },
  });
  const resumeMut = useMutation({
    mutationFn: (id: string) => dhcpApi.resumeServer(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["dhcp-servers"] }),
    onSettled: () => {
      pauseMutId.current = null;
    },
  });
  const [pausePrompt, setPausePrompt] = useState<DHCPServer | null>(null);

  // #5941 — "version differs", from the URL so a summary can link to it.
  const [onlyDiffers, setOnlyDiffers] = useVersionDiffersFilter();
  const shownServers = onlyDiffers ? servers.filter(versionDiffers) : servers;

  // Health rollup mirrors the DNS ServersTab summary so a fleet-glance
  // matches between the two pages.
  const healthCounts = servers.reduce<Record<string, number>>((acc, s) => {
    acc[s.status] = (acc[s.status] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div>
      {servers.length > 0 && (
        <div className="mb-4 rounded-md border bg-card p-3">
          <div className="flex items-center gap-4 flex-wrap text-xs">
            <span className="font-medium text-muted-foreground uppercase tracking-wider">
              Health
            </span>
            {(
              ["active", "pending", "unreachable", "syncing", "error"] as const
            ).map((s) =>
              healthCounts[s] ? (
                <span key={s} className="flex items-center gap-1.5">
                  <span
                    className={`inline-block h-2 w-2 rounded-full ${SERVER_STATUS_DOT_CLS[s]}`}
                  />
                  {healthCounts[s]} {s}
                </span>
              ) : null,
            )}
          </div>
        </div>
      )}

      {resumeMut.isError && (
        <div
          role="alert"
          className="mb-3 flex items-center justify-between rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs text-destructive"
        >
          <span>
            Resume failed: {formatApiError(resumeMut.error, "request failed")}
          </span>
          <button
            type="button"
            onClick={(e) => {
              handOffFocusOnRemove(e.currentTarget);
              resumeMut.reset();
            }}
            className="rounded border px-2 py-0.5 hover:bg-muted"
          >
            Dismiss
          </button>
        </div>
      )}
      <div className="flex items-center justify-between mb-4">
        <div>
          <span className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
            DHCP Servers
          </span>
          <p className="text-xs text-muted-foreground mt-0.5">
            Servers can also be auto-registered by Kea agent containers using
            the <code className="font-mono">SPATIUM_AGENT_KEY</code> env var.
          </p>
        </div>
        <div className="ml-auto mr-3">
          <VersionDiffersToggle
            checked={onlyDiffers}
            onChange={setOnlyDiffers}
          />
        </div>
        <button
          className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
          onClick={onAddServer}
          {...superadminGate}
        >
          <Plus className="h-3 w-3" /> Add Server
        </button>
      </div>

      {servers.length === 0 ? (
        <p className="text-sm text-muted-foreground italic">
          <ListEmpty error={serversError} what="the servers">
            No servers.
            {!superadminGate.disabled &&
              " Add one manually or start a Kea agent container."}
          </ListEmpty>
        </p>
      ) : (
        <div className="space-y-2">
          {shownServers.length === 0 && (
            <p className="text-sm italic text-muted-foreground">
              No agent in this group runs another release than the control
              plane.
            </p>
          )}
          {shownServers.map((s) => {
            // Kea agents send heartbeats; their ``agent_last_seen`` is
            // the right liveness signal. Windows DHCP is polled, so
            // ``last_sync_at`` is meaningful. Fall back to whichever
            // is set.
            const seenAt =
              s.driver === "kea"
                ? (s.agent_last_seen ?? s.last_sync_at)
                : (s.last_sync_at ?? s.agent_last_seen);
            const seenLabel =
              s.driver === "kea"
                ? seenAt
                  ? `seen ${humanTime(seenAt)}`
                  : "never heard from"
                : seenAt
                  ? `synced ${humanTime(seenAt)}`
                  : "never synced";
            const pauseInFlight =
              (pauseMut.isPending || resumeMut.isPending) &&
              pauseMutId.current === s.id;
            return (
              <div
                key={s.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-card px-3 py-2.5 group cursor-pointer hover:bg-accent/40"
                onClick={() => onSelectServer(s)}
                title="Click to view details"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <Cpu className="h-4 w-4 text-muted-foreground flex-shrink-0" />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={`inline-block h-2 w-2 rounded-full ${SERVER_STATUS_DOT_CLS[s.status] ?? "bg-muted"}`}
                        title={`status: ${s.status}`}
                      />
                      <button
                        type="button"
                        onClick={() => onSelectServer(s)}
                        aria-label={`View details of ${s.name}`}
                        className="text-sm font-medium hover:underline focus-visible:underline focus:outline-none"
                      >
                        {s.name}
                      </button>
                      <span
                        className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ${SERVER_STATUS_PILL_CLS[s.status] ?? "bg-muted text-muted-foreground"}`}
                      >
                        {s.status}
                      </span>
                      <span className="inline-flex items-center rounded border px-1.5 py-0.5 text-xs">
                        {s.driver}
                      </span>
                      {s.ha_state && (
                        <span
                          className="inline-flex items-center rounded bg-muted/60 px-1.5 py-0.5 text-[11px] text-muted-foreground"
                          title={haPillTitle(s.ha_last_heartbeat_at)}
                        >
                          HA v4: {s.ha_state}
                        </span>
                      )}
                      {s.maintenance_mode && (
                        <span
                          className="inline-flex items-center rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-400"
                          title={
                            s.maintenance_reason
                              ? `Paused: ${s.maintenance_reason}`
                              : "In operator-set maintenance mode"
                          }
                        >
                          Maintenance
                        </span>
                      )}
                      {s.last_sync_error && (
                        <span
                          className="inline-flex items-center rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-400"
                          title={`Lease pull failing since ${s.last_sync_error_at ? new Date(s.last_sync_error_at).toLocaleString() : "unknown"}: ${s.last_sync_error}`}
                        >
                          Sync failing
                        </span>
                      )}
                      <ConfigApplyChip server={s} />
                      <SpoolChip server={s} />
                      <DaemonStateChip server={s} />
                      <DuplicateAgentChip server={s} kind="DHCP" />
                    </div>
                    <p className="text-xs text-muted-foreground truncate">
                      <span className="font-mono">
                        {s.host}:{s.port}
                      </span>
                      {s.last_seen_ip && (
                        <span
                          className="ml-1.5 font-mono"
                          title="Source IP of the most recent agent heartbeat"
                        >
                          ({s.last_seen_ip})
                        </span>
                      )}
                      {` · ${seenLabel}`}
                    </p>
                  </div>
                </div>
                <div className="ml-auto flex flex-wrap items-center justify-end gap-1">
                  <AgentVersionCell server={s} className="mr-3" />
                  <AgentMemoryCell server={s} className="mr-2" />
                  {s.maintenance_mode ? (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        pauseMutId.current = s.id;
                        resumeMut.mutate(s.id);
                      }}
                      disabled={pauseInFlight}
                      className="inline-flex items-center gap-1 rounded border border-emerald-600/40 bg-emerald-500/10 px-1.5 py-1 text-[11px] font-medium text-emerald-700 hover:bg-emerald-500/20 disabled:opacity-50 dark:text-emerald-400"
                      title="Resume — exit maintenance mode"
                      {...superadminGate}
                    >
                      <Play className="h-3 w-3" />
                      {pauseInFlight ? "…" : "Resume"}
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setPausePrompt(s);
                      }}
                      className="inline-flex items-center gap-1 rounded border border-amber-600/40 bg-amber-500/10 px-1.5 py-1 text-[11px] font-medium text-amber-700 hover:bg-amber-500/20 dark:text-amber-400 disabled:cursor-not-allowed disabled:opacity-50"
                      title="Asks for a reason, then stops config pushes to this server and mutes its stale-heartbeat alert. The service keeps running."
                      {...superadminGate}
                    >
                      <Pause className="h-3 w-3" />
                      Pause
                    </button>
                  )}
                  <button
                    className="h-7 w-7 flex items-center justify-center rounded text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
                    onClick={(e) => {
                      e.stopPropagation();
                      onEditServer(s);
                    }}
                    title="Edit server"
                    aria-label="Edit server"
                    {...superadminGate}
                  >
                    <Pencil className="h-3.5 w-3.5" />
                  </button>
                  <button
                    className="h-7 w-7 flex items-center justify-center rounded text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                    onClick={(e) => {
                      e.stopPropagation();
                      onDeleteServer(s);
                    }}
                    title="Delete server"
                    aria-label="Delete server"
                    {...superadminGate}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {pausePrompt && (
        <PauseServerModal
          serverName={pausePrompt.name}
          serverKind="DHCP"
          isPending={pauseMut.isPending}
          error={pauseMut.isError ? formatApiError(pauseMut.error) : null}
          onConfirm={(reason) => {
            pauseMutId.current = pausePrompt.id;
            pauseMut.mutate(
              { id: pausePrompt.id, reason },
              { onSuccess: () => setPausePrompt(null) },
            );
          }}
          onCancel={() => {
            setPausePrompt(null);
            pauseMut.reset();
          }}
        />
      )}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Server detail view
// ─────────────────────────────────────────────────────────────────────────────

/** Scope delete — always shows the shared ``DeleteConfirmModal`` (so the
 *  user must tick the "I understand" checkbox before the Delete button
 *  enables), but enriches the payload with dependent object counts and a
 *  windows_dhcp-specific warning so the user knows exactly what the
 *  delete will take down with it.
 */
function ScopeDeleteModal({
  scope,
  groupId,
  onConfirm,
  onClose,
  isPending,
  error,
  notice,
}: {
  scope: DHCPScope;
  groupId: string;
  onConfirm: () => void;
  onClose: () => void;
  isPending: boolean;
  // #3113 — the server's reason when it refuses the delete (a Windows
  // failover scope answers 409 with the step to take first).
  error?: string | null;
  // #62 two-person approval queue "Submitted for approval" message.
  notice?: string | null;
}) {
  const { data: pools = [] } = useQuery({
    queryKey: ["dhcp-pools", scope.id],
    queryFn: () => dhcpApi.listPools(scope.id),
  });
  const { data: statics = [] } = useQuery({
    queryKey: ["dhcp-statics", scope.id],
    queryFn: () => dhcpApi.listStatics(scope.id),
  });
  // The Windows-driver write-through note only applies when the group
  // has at least one Windows DHCP member; pull the group's server list
  // (cheap, already cached by the parent view) and check.
  const { data: groupServers = [] } = useQuery({
    queryKey: ["dhcp-servers", groupId],
    queryFn: () => (groupId ? dhcpApi.listServers(groupId) : []),
    enabled: !!groupId,
  });
  const { data: deletePreview } = useQuery({
    queryKey: ["dhcp-scope-delete-preview", scope.id],
    queryFn: () => dhcpApi.previewDeleteScope(scope.id),
  });
  const copy = scopeDeleteCopy(
    scope.name || scope.id.slice(0, 8),
    pools.length,
    statics.length,
    deletePreview?.alias_count,
  );
  const windowsNote = groupServers.some((s) => s.driver === "windows_dhcp")
    ? " The scope is also removed from the Windows DHCP server via WinRM."
    : "";
  return (
    <DeleteConfirmModal
      title="Delete DHCP Scope"
      description={copy.description + windowsNote}
      referencesTitle={copy.referencesTitle}
      references={copy.references}
      acknowledgement={copy.acknowledgement}
      onConfirm={onConfirm}
      onClose={onClose}
      isPending={isPending}
      error={error}
      notice={notice}
    />
  );
}

export function ServerScopesTab({ groupId }: { groupId: string }) {
  const qc = useQueryClient();
  // #1339, #1861 — scope create / edit take write and delete takes delete on
  // ``dhcp_scope`` (scopes.py).
  const dhcpGate = useDhcpGate();
  const [tagFilters, setTagFilters] = useState<string[]>([]);
  const { data: subnets = [] } = useQuery({
    queryKey: ["subnets"],
    queryFn: () => ipamApi.listSubnets(),
  });

  // Scopes live on the DHCP server group, not on individual servers — every
  // peer in the group renders the same set. Both the group detail view and
  // the (legacy) Windows-server detail view feed in the same group id.
  const { data: groupScopes = [], error: groupScopesError } = useQuery({
    queryKey: ["dhcp-scopes-group", groupId, tagFilters],
    queryFn: () =>
      groupId
        ? dhcpApi.listScopesByGroup(
            groupId,
            tagFilters.length > 0 ? { tag: tagFilters } : undefined,
          )
        : Promise.resolve([]),
    enabled: !!groupId,
  });
  // #3118 — the tag filter narrows the list, never what the group serves:
  // the count line, the empty line and the subnet picker read the unfiltered
  // set. Same key as the filtered query when no chip is set, so one fetch.
  const unfilteredQ = useQuery({
    queryKey: ["dhcp-scopes-group", groupId, []],
    queryFn: () =>
      groupId ? dhcpApi.listScopesByGroup(groupId) : Promise.resolve([]),
    enabled: !!groupId,
  });
  // Until the unfiltered list has loaded, which subnets the group serves is
  // unknown: the picker then offers none rather than every subnet. A server
  // with no group serves nothing, and its query never runs.
  const unfilteredScopes = groupId ? unfilteredQ.data : [];
  const unfilteredCount = unfilteredScopes?.length;
  const subnetById = new Map(subnets.map((s) => [s.id, s]));
  // #1110 — how the group's Windows members serve each scope. The column
  // only appears on a group that has Windows members.
  const { data: failover } = useGroupFailover(groupId || undefined);
  const servingById = servingByScopeId(failover);
  const showServing = (failover?.windows_member_count ?? 0) > 0;
  // #1238 — HA is DHCPv4 only, so a v6 scope on a multi-Kea group is
  // served uncoordinated by every member. Same cached list the sidebar reads.
  const { data: groups = [] } = useQuery({
    queryKey: ["dhcp-groups"],
    queryFn: dhcpApi.listGroups,
  });
  const group = groups.find((g) => g.id === groupId);
  const allScopes: (DHCPScope & { subnet_network?: string })[] =
    groupScopes.map((sc) => ({
      ...sc,
      subnet_network: subnetById.get(sc.subnet_id)?.network,
    }));

  const [createForSubnet, setCreateForSubnet] = useState<string | null>(null);
  const [editScope, setEditScope] = useState<DHCPScope | null>(null);
  const [delScope, setDelScope] = useState<DHCPScope | null>(null);
  const [delScopeNotice, setDelScopeNotice] = useState<string | null>(null);

  const delMut = useMutation({
    mutationFn: (id: string) => dhcpApi.deleteScope(id),
    onSuccess: (resp) => {
      // Two-person approval (#62): a covered delete returns 202 with a
      // queued change-request instead of deleting. Surface the message,
      // refresh the approval queue, and leave the scope in place.
      if (handleApprovalQueued(resp)) {
        setDelScopeNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      qc.invalidateQueries({ queryKey: ["dhcp-scopes-subnet"] });
      qc.invalidateQueries({ queryKey: ["dhcp-scopes-group"] });
      qc.invalidateQueries({ queryKey: ["dhcp-pools"] });
      setDelScope(null);
    },
    onError: (e) => {
      if (isGone(e)) qc.invalidateQueries({ queryKey: ["dhcp-scopes-group"] });
    },
  });

  return (
    <div className="space-y-3">
      <TagFilterChips
        value={tagFilters}
        onChange={setTagFilters}
        placeholder="Filter scopes by tag — try env or env:prod…"
      />
      <div className="flex items-center justify-between">
        <p className="text-xs text-muted-foreground">
          {groupScopesError != null ? (
            <ListReadError
              error={groupScopesError}
              what="this group's scopes"
            />
          ) : tagFilters.length === 0 ? (
            `${allScopes.length} scope${allScopes.length !== 1 ? "s" : ""} on this group.`
          ) : unfilteredCount === undefined ? (
            allScopes.length === 1 ? (
              "1 scope matches the tag filter."
            ) : (
              `${countNoun(allScopes.length, "scope")} match the tag filter.`
            )
          ) : unfilteredCount === 1 ? (
            `${allScopes.length} of 1 scope matches the tag filter.`
          ) : (
            `${allScopes.length} of ${countNoun(unfilteredCount, "scope")} match the tag filter.`
          )}
        </p>
        <div className="flex items-center gap-2">
          <select
            className="rounded-md border bg-background px-2 py-1 text-xs"
            defaultValue=""
            onChange={(e) => {
              if (e.target.value) setCreateForSubnet(e.target.value);
              e.target.value = "";
            }}
            aria-label="Serve leases on subnet"
            title="Pick the IPAM subnet you want this DHCP server to serve leases from."
            {...dhcpGate("write", "dhcp_scope")}
          >
            <option value="">+ Serve leases on subnet…</option>
            {unfilteredScopes === undefined && (
              <option value="" disabled>
                {unfilteredQ.isError
                  ? "Could not load the group's scopes"
                  : "Loading the group's scopes…"}
              </option>
            )}
            {(unfilteredScopes === undefined ? [] : subnets)
              .filter(
                (s) => !unfilteredScopes?.some((sc) => sc.subnet_id === s.id),
              )
              .map((s) => (
                <option key={s.id} value={s.id}>
                  {s.network}
                  {s.name ? ` — ${s.name}` : ""}
                </option>
              ))}
          </select>
        </div>
      </div>
      <div className="rounded-lg border">
        {allScopes.length === 0 ? (
          <p className="p-6 text-center text-sm text-muted-foreground">
            {groupScopesError != null ? (
              <ListReadError
                error={groupScopesError}
                what="this group's scopes"
              />
            ) : tagFilters.length > 0 && unfilteredCount !== 0 ? (
              "No scopes match the current tag filter."
            ) : (
              "No scopes on this server."
            )}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-sm">
              <thead>
                <tr className="border-b bg-muted/30 text-xs">
                  <th className="px-3 py-2 text-left font-medium">Subnet</th>
                  <th className="px-3 py-2 text-left font-medium">Name</th>
                  <th className="px-3 py-2 text-left font-medium">Enabled</th>
                  <th className="px-3 py-2 text-left font-medium">Lease (s)</th>
                  {showServing && (
                    <th
                      className="px-3 py-2 text-left font-medium"
                      title="Which Windows DHCP servers in this group hold the scope, and whether a failover relationship coordinates them"
                    >
                      Windows
                    </th>
                  )}
                  <th className="px-3 py-2"></th>
                </tr>
              </thead>
              <tbody className={zebraBodyCls}>
                {allScopes.map((sc) => (
                  <ContextMenu key={sc.id}>
                    <ContextMenuTrigger asChild>
                      <tr className="border-b last:border-0">
                        <td className="px-3 py-2 font-mono text-xs">
                          {sc.subnet_network ?? "—"}
                        </td>
                        <td className="px-3 py-2">
                          <span className="inline-flex flex-wrap items-center gap-1.5">
                            {sc.name}
                            {group && v6ScopeLacksHa(sc, group) && (
                              <V6NoHaTag
                                keaMemberCount={group.kea_member_count}
                              />
                            )}
                          </span>
                        </td>
                        <td className="px-3 py-2">
                          {sc.enabled ? "yes" : "no"}
                        </td>
                        <td className="px-3 py-2 tabular-nums">
                          {sc.lease_time}
                        </td>
                        {showServing && (
                          <td className="px-3 py-2">
                            {servingById.get(sc.id) ? (
                              <ServingVerdictTag
                                serving={servingById.get(sc.id)!}
                              />
                            ) : (
                              <span className="text-xs text-muted-foreground/60">
                                —
                              </span>
                            )}
                          </td>
                        )}
                        <td className="px-3 py-2 text-right">
                          <div className="inline-flex items-center justify-end gap-1">
                            <AskAIButton
                              context={[
                                `DHCP scope ${sc.name}`,
                                sc.subnet_network
                                  ? `subnet: ${sc.subnet_network}`
                                  : null,
                                `enabled: ${sc.enabled ? "yes" : "no"}`,
                                `lease time: ${sc.lease_time}s`,
                                `scope_id: ${sc.id}`,
                                sc.subnet_id
                                  ? `subnet_id: ${sc.subnet_id}`
                                  : null,
                              ]
                                .filter(Boolean)
                                .join(", ")}
                              tooltip="Ask AI about this scope"
                              prompt="Summarise this DHCP scope — utilisation, recent leases, any conflicts, anything notable."
                              iconOnly
                              className="px-1.5 py-1"
                            />
                            <ServicesUsingButton
                              kind="dhcp_scope"
                              resourceId={sc.id}
                              label={sc.name}
                              compact
                            />
                            <button
                              onClick={() => setEditScope(sc)}
                              className="rounded p-1 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-40"
                              aria-label={`Edit scope ${sc.name}`}
                              title="Edit scope"
                              {...dhcpGate("write", "dhcp_scope")}
                            >
                              <Pencil className="h-3.5 w-3.5" />
                            </button>
                            <button
                              onClick={() => setDelScope(sc)}
                              className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-40"
                              aria-label={`Delete scope ${sc.name}`}
                              title="Delete this scope and its pools and reservations after you confirm; a superadmin can restore them from Trash. Its leases are released."
                              {...dhcpGate("delete", "dhcp_scope")}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    </ContextMenuTrigger>
                    <ContextMenuContent>
                      <ContextMenuLabel>{sc.name}</ContextMenuLabel>
                      <ContextMenuSeparator />
                      <ContextMenuItem
                        onSelect={() => setEditScope(sc)}
                        {...dhcpGate("write", "dhcp_scope")}
                      >
                        Edit Scope…
                      </ContextMenuItem>
                      <ContextMenuItem
                        destructive
                        onSelect={() => setDelScope(sc)}
                        {...dhcpGate("delete", "dhcp_scope")}
                      >
                        Delete Scope…
                      </ContextMenuItem>
                      <ContextMenuSeparator />
                      <ContextMenuItem
                        onSelect={() => copyToClipboard(sc.name)}
                      >
                        Copy Scope Name
                      </ContextMenuItem>
                      {sc.subnet_network && (
                        <ContextMenuItem
                          onSelect={() => copyToClipboard(sc.subnet_network!)}
                        >
                          Copy Subnet CIDR
                        </ContextMenuItem>
                      )}
                    </ContextMenuContent>
                  </ContextMenu>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {createForSubnet && (
        <CreateScopeModal
          subnetId={createForSubnet}
          defaultGroupId={groupId || undefined}
          onClose={() => setCreateForSubnet(null)}
        />
      )}
      {editScope && (
        <CreateScopeModal
          scope={editScope}
          onClose={() => setEditScope(null)}
        />
      )}
      {delScope && (
        <ScopeDeleteModal
          scope={delScope}
          groupId={groupId}
          onConfirm={() => delMut.mutate(delScope.id)}
          onClose={() => {
            setDelScope(null);
            setDelScopeNotice(null);
            delMut.reset();
          }}
          isPending={delMut.isPending}
          error={
            delMut.isError
              ? formatApiError(delMut.error, "Delete failed")
              : null
          }
          notice={delScopeNotice}
        />
      )}
    </div>
  );
}

/**
 * Live pool occupancy (#913).
 *
 * `assigned` unions active leases with in-pool static reservations, so a
 * reserved-but-offline address reads as taken — counting leases alone
 * under-reports exhaustion, which is the failure that sends a technician
 * looking in the wrong place.
 *
 * Answered for dynamic pools only, matching the alert evaluator and the
 * copilot tool. Each other type would produce a misleading number: a pd
 * pool's start/end are placeholders for a delegated prefix rather than a
 * range, an excluded range is never offered to a client at all, and a
 * reserved range is *supposed* to fill up — colouring that red would
 * flag a correctly-configured pool as exhausted.
 */
function PoolOccupancyCell({
  occ,
  poolType,
}: {
  occ?: DHCPPoolOccupancy;
  poolType: string;
}) {
  if (poolType !== "dynamic") {
    return <span className="text-xs text-muted-foreground/60">n/a</span>;
  }
  if (!occ) {
    return <span className="text-xs text-muted-foreground/40">—</span>;
  }
  const tone = poolOccupancyTone(occ.percent);
  return (
    <div
      className="flex min-w-[9rem] items-center gap-2"
      title={`${occ.assigned} of ${countNoun(occ.total, "address", "addresses")} in use, ${occ.free} free`}
    >
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-muted">
        <div
          className={`h-full ${tone}`}
          style={{ width: `${Math.min(100, occ.percent)}%` }}
        />
      </div>
      <span className="font-mono text-xs tabular-nums text-muted-foreground">
        {occ.assigned}/{occ.total}
      </span>
      <span className="font-mono text-xs tabular-nums">
        {occ.percent.toFixed(0)}%
      </span>
    </div>
  );
}

export function ServerPoolsOrStaticsTab({
  groupId,
  kind,
}: {
  groupId: string;
  kind: "pools" | "statics";
}) {
  // Scopes belong to the group — pull them once and walk into each scope
  // for its pool / static rows. Empty when the group has no scopes yet.
  const { data: groupScopes = [], error: groupScopesError } = useQuery({
    queryKey: ["dhcp-scopes-group", groupId],
    queryFn: () =>
      groupId ? dhcpApi.listScopesByGroup(groupId) : Promise.resolve([]),
    enabled: !!groupId,
  });
  const allScopes = groupScopes;
  // #2447 — scopes are commonly left with the same name; the picker also
  // names each one's subnet so the options can be told apart.
  const { data: subnets = [] } = useQuery({
    queryKey: ["subnets"],
    queryFn: () => ipamApi.listSubnets(),
  });
  const subnetNetworkById = new Map(subnets.map((s) => [s.id, s.network]));

  const nestedQueries = useQueries({
    queries: allScopes.map((sc) => ({
      queryKey: [kind === "pools" ? "dhcp-pools" : "dhcp-statics", sc.id],
      queryFn: () =>
        kind === "pools"
          ? dhcpApi.listPools(sc.id)
          : dhcpApi.listStatics(sc.id),
    })),
  });

  // Live occupancy per pool (#913). One call per scope rather than one
  // per pool — the scope endpoint batches the lease + reservation lookup,
  // which is the reason it exists. Only fetched on the pools tab.
  const occupancyQueries = useQueries({
    queries: allScopes.map((sc) => ({
      queryKey: ["dhcp-pool-occupancy", sc.id],
      queryFn: () => dhcpApi.scopePoolOccupancy(sc.id),
      enabled: kind === "pools",
      staleTime: 15_000,
    })),
  });
  const occupancyByPool = new Map<string, DHCPPoolOccupancy>();
  for (const q of occupancyQueries) {
    for (const row of q.data ?? []) occupancyByPool.set(row.pool_id, row);
  }

  const rows: Array<{
    scope: DHCPScope;
    item: DHCPPool | DHCPStaticAssignment;
  }> = nestedQueries.flatMap((q, i) =>
    (q.data ?? []).map((item) => ({ scope: allScopes[i]!, item })),
  );
  // A refused or failed read of the scopes, or of any scope's pools /
  // statics, is not an empty list (#3337): a role that reads ``dhcp_scope``
  // but not ``dhcp_pool`` / ``dhcp_static`` is refused the next read.
  const rowsError =
    groupScopesError ?? nestedQueries.find((q) => q.error != null)?.error;
  const rowsWhat =
    groupScopesError != null
      ? "this group's scopes"
      : kind === "pools"
        ? "this group's pools"
        : "this group's static assignments";

  type PoolRow = { scope: DHCPScope; item: DHCPPool };
  type StaticRow = { scope: DHCPScope; item: DHCPStaticAssignment };

  const ipKey = (s: string | null | undefined) => (s ? addressSortKey(s) : -1);

  // Both sort hooks run on every render (hooks can't be conditional), but
  // `rows` is homogeneous per `kind` — when kind=="pools", rows are all
  // DHCPPool, so the static-row sort sees undefined fields. Guards below
  // keep the comparator null-safe either way.
  const {
    sorted: poolRows,
    sort: poolSort,
    toggle: togglePoolSort,
  } = useTableSort<PoolRow, "scope" | "name" | "start" | "end" | "type">(
    rows as PoolRow[],
    { key: "start", dir: "asc" },
    (row, key) => {
      if (key === "scope") return row.scope?.name ?? "";
      if (key === "name") return row.item?.name ?? "";
      if (key === "start") return ipKey(row.item?.start_ip);
      if (key === "end") return ipKey(row.item?.end_ip);
      if (key === "type") return row.item?.pool_type ?? "";
      return "";
    },
  );

  const {
    sorted: staticRows,
    sort: staticSort,
    toggle: toggleStaticSort,
  } = useTableSort<StaticRow, "scope" | "mac" | "ip" | "hostname">(
    rows as StaticRow[],
    { key: "ip", dir: "asc" },
    (row, key) => {
      if (key === "scope") return row.scope?.name ?? "";
      if (key === "mac") return row.item?.mac_address ?? row.item?.duid ?? "";
      if (key === "ip") return ipKey(row.item?.ip_address);
      if (key === "hostname") return row.item?.hostname ?? "";
      return "";
    },
  );

  // Static reservations are created/edited here (issue #472). Creation is
  // group-centric — the operator picks which scope the reservation lands in.
  // Backend create / update take write and delete takes delete on
  // ``dhcp_static`` (#1861), so gate the UI the same way.
  const qc = useQueryClient();
  const perms = usePermissions();
  const dhcpGate = useDhcpGate();
  const [showCreate, setShowCreate] = useState(false);
  const [createScopeId, setCreateScopeId] = useState("");
  const [editStatic, setEditStatic] = useState<StaticRow | null>(null);
  const [delStatic, setDelStatic] = useState<StaticRow | null>(null);
  const createScope =
    allScopes.find((s) => s.id === createScopeId) ?? allScopes[0] ?? null;
  const delMut = useMutation({
    mutationFn: (row: StaticRow) =>
      dhcpApi.deleteStatic(row.scope.id, row.item.id),
    onSuccess: (_r, row) => {
      qc.invalidateQueries({ queryKey: ["dhcp-statics", row.scope.id] });
      // Delete detaches the linked IPAM row + triggers DNS sync server-side,
      // so refresh the same IPAM/DNS keys the create/edit modal invalidates.
      qc.invalidateQueries({ queryKey: ["addresses", row.scope.subnet_id] });
      qc.invalidateQueries({ queryKey: ["subnets"] });
      qc.invalidateQueries({ queryKey: ["blocks"] });
      qc.invalidateQueries({
        queryKey: ["dns-sync-summary", row.scope.subnet_id],
      });
      qc.invalidateQueries({
        queryKey: ["dns-sync-preview", "subnet", row.scope.subnet_id],
      });
      setDelStatic(null);
    },
    onError: (e, row) => {
      // The dialog keeps the server's reason; the list behind it is read again.
      if (isGone(e))
        qc.invalidateQueries({ queryKey: ["dhcp-statics", row.scope.id] });
    },
  });
  // #6135 — name the aliases that leave DNS with the reservation.
  const delPreview = useQuery({
    queryKey: ["dhcp-static-delete-preview", delStatic?.item.id],
    queryFn: () => dhcpApi.previewDeleteStatic(delStatic!.item.id),
    enabled: !!delStatic,
    gcTime: 0,
    retry: false,
  });
  const delAliases = delPreview.data
    ? aliasReferences(delPreview.data)
    : undefined;
  const canManageStatics =
    kind === "statics" && perms.can("write", "dhcp_static");
  const canDeleteStatics =
    kind === "statics" && perms.can("delete", "dhcp_static");

  return (
    <div className="space-y-3">
      {canManageStatics && allScopes.length > 0 && (
        <div className="flex items-center justify-end gap-2">
          {allScopes.length > 1 && (
            <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
              Add to scope
              <select
                className="rounded-md border bg-background px-2 py-1 text-xs"
                value={createScope?.id ?? ""}
                onChange={(e) => setCreateScopeId(e.target.value)}
              >
                {allScopes.map((sc) => (
                  <option key={sc.id} value={sc.id}>
                    {scopePickerLabel(sc, subnetNetworkById.get(sc.subnet_id))}
                  </option>
                ))}
              </select>
            </label>
          )}
          <button
            onClick={() => setShowCreate(true)}
            className="flex items-center gap-1 rounded-md bg-primary px-3 py-1.5 text-xs text-primary-foreground hover:bg-primary/90"
          >
            <Plus className="h-3 w-3" /> New static assignment
          </button>
        </div>
      )}
      <div className="rounded-lg border">
        {rows.length === 0 ? (
          <p className="p-6 text-center text-sm text-muted-foreground">
            {rowsError != null ? (
              <ListReadError error={rowsError} what={rowsWhat} />
            ) : kind === "pools" ? (
              "No pools yet."
            ) : allScopes.length === 0 ? (
              // #5099 — the steps are a scope (write on dhcp_scope) then a
              // reservation (write on dhcp_static); only a user who may take
              // both is told to.
              perms.can("write", "dhcp_scope") &&
              perms.can("write", "dhcp_static") ? (
                "No DHCP scopes in this group yet — create a scope first, then add reservations here."
              ) : (
                "No DHCP scopes in this group yet. Reservations are added to a scope."
              )
            ) : (
              "No static assignments yet."
            )}
          </p>
        ) : kind === "pools" ? (
          <div className="overflow-x-auto max-md:relative">
            <table className="w-full min-w-[640px] text-sm">
              <thead>
                <tr className="border-b bg-muted/30 text-xs">
                  <SortableTh
                    sortKey="scope"
                    sort={poolSort}
                    onSort={togglePoolSort}
                    className="px-3 py-2"
                  >
                    Scope
                  </SortableTh>
                  <SortableTh
                    sortKey="name"
                    sort={poolSort}
                    onSort={togglePoolSort}
                    className="px-3 py-2"
                  >
                    Name
                  </SortableTh>
                  <SortableTh
                    sortKey="start"
                    sort={poolSort}
                    onSort={togglePoolSort}
                    className="px-3 py-2"
                  >
                    Start
                  </SortableTh>
                  <SortableTh
                    sortKey="end"
                    sort={poolSort}
                    onSort={togglePoolSort}
                    className="px-3 py-2"
                  >
                    End
                  </SortableTh>
                  <SortableTh
                    sortKey="type"
                    sort={poolSort}
                    onSort={togglePoolSort}
                    className="px-3 py-2"
                  >
                    Type
                  </SortableTh>
                  <th className="px-3 py-2 text-left font-medium">Occupancy</th>
                </tr>
              </thead>
              <tbody className={zebraBodyCls}>
                {poolRows.map(({ scope, item }) => {
                  const p = item;
                  return (
                    <tr key={p.id} className="border-b last:border-0">
                      <td className="px-3 py-2 text-xs">{scope.name}</td>
                      <td className="px-3 py-2">{p.name || "—"}</td>
                      <td className="px-3 py-2 font-mono text-xs">
                        {p.start_ip}
                      </td>
                      <td className="px-3 py-2 font-mono text-xs">
                        {p.end_ip}
                      </td>
                      <td className="px-3 py-2">
                        <span className="rounded-full bg-muted px-2 py-0.5 text-xs">
                          {p.pool_type}
                        </span>
                      </td>
                      <td className="px-3 py-2">
                        <PoolOccupancyCell
                          occ={occupancyByPool.get(p.id)}
                          poolType={p.pool_type}
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="overflow-x-auto max-md:relative">
            <table className="w-full min-w-[640px] text-sm">
              <thead>
                <tr className="border-b bg-muted/30 text-xs">
                  <SortableTh
                    sortKey="scope"
                    sort={staticSort}
                    onSort={toggleStaticSort}
                    className="px-3 py-2"
                  >
                    Scope
                  </SortableTh>
                  <SortableTh
                    sortKey="mac"
                    sort={staticSort}
                    onSort={toggleStaticSort}
                    className="px-3 py-2"
                  >
                    MAC
                  </SortableTh>
                  <SortableTh
                    sortKey="ip"
                    sort={staticSort}
                    onSort={toggleStaticSort}
                    className="px-3 py-2"
                  >
                    IP
                  </SortableTh>
                  <SortableTh
                    sortKey="hostname"
                    sort={staticSort}
                    onSort={toggleStaticSort}
                    className="px-3 py-2"
                  >
                    Hostname
                  </SortableTh>
                  <th className="px-3 py-2">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className={zebraBodyCls}>
                {staticRows.map(({ scope, item }) => {
                  const s = item;
                  return (
                    <ContextMenu key={s.id}>
                      <ContextMenuTrigger asChild>
                        <tr className="border-b last:border-0">
                          <td className="px-3 py-2 text-xs">{scope.name}</td>
                          <td className="px-3 py-2 font-mono text-xs">
                            {s.mac_address ?? (s.duid ? "" : "—")}
                            {s.duid && (
                              <div
                                className="text-[11px] text-muted-foreground"
                                title={`DHCPv6 DUID ${s.duid}`}
                              >
                                DUID {s.duid}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono text-xs">
                            {s.ip_address}
                          </td>
                          <td className="px-3 py-2">{s.hostname || "—"}</td>
                          <td className="px-3 py-2 text-right whitespace-nowrap">
                            <button
                              onClick={() => setEditStatic({ scope, item: s })}
                              className="rounded p-1 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-40"
                              aria-label={`Edit static assignment ${s.ip_address}`}
                              title="Edit static assignment"
                              {...dhcpGate("write", "dhcp_static")}
                            >
                              <Pencil className="h-3.5 w-3.5" />
                            </button>
                            <button
                              onClick={() => setDelStatic({ scope, item: s })}
                              className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-40"
                              aria-label={`Delete static assignment ${s.ip_address}`}
                              title="Delete static assignment"
                              {...dhcpGate("delete", "dhcp_static")}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </td>
                        </tr>
                      </ContextMenuTrigger>
                      <ContextMenuContent>
                        <ContextMenuLabel>{s.ip_address}</ContextMenuLabel>
                        <ContextMenuSeparator />
                        <ContextMenuItem
                          onSelect={() => copyToClipboard(s.ip_address)}
                        >
                          Copy IP
                        </ContextMenuItem>
                        <ContextMenuItem
                          onSelect={() =>
                            copyToClipboard(s.mac_address ?? s.duid ?? "")
                          }
                        >
                          {s.mac_address ? "Copy MAC" : "Copy DUID"}
                        </ContextMenuItem>
                        {s.hostname && (
                          <ContextMenuItem
                            onSelect={() => copyToClipboard(s.hostname!)}
                          >
                            Copy Hostname
                          </ContextMenuItem>
                        )}
                        {(canManageStatics || canDeleteStatics) && (
                          <ContextMenuSeparator />
                        )}
                        {canManageStatics && (
                          <ContextMenuItem
                            onSelect={() => setEditStatic({ scope, item: s })}
                          >
                            Edit…
                          </ContextMenuItem>
                        )}
                        {canDeleteStatics && (
                          <ContextMenuItem
                            onSelect={() => setDelStatic({ scope, item: s })}
                          >
                            Delete…
                          </ContextMenuItem>
                        )}
                      </ContextMenuContent>
                    </ContextMenu>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {showCreate && createScope && (
        <CreateStaticAssignmentModal
          scope={createScope}
          onClose={() => setShowCreate(false)}
        />
      )}
      {editStatic && (
        <CreateStaticAssignmentModal
          scope={editStatic.scope}
          staticAssignment={editStatic.item}
          onClose={() => setEditStatic(null)}
        />
      )}
      {delStatic && (
        <DeleteConfirmModal
          title="Delete Static Assignment"
          description={`Delete reservation ${delStatic.item.ip_address} (${delStatic.item.mac_address ?? delStatic.item.duid})?`}
          referencesTitle={
            delAliases
              ? "These DNS aliases of the address go to the Trash:"
              : delPreview.isError
                ? "DNS aliases:"
                : undefined
          }
          references={
            delPreview.isError
              ? ["They could not be read. Any the address has go to the Trash."]
              : delAliases
          }
          onConfirm={() => delMut.mutate(delStatic)}
          onClose={() => {
            setDelStatic(null);
            // A refusal must not carry over to the next row's confirm.
            delMut.reset();
          }}
          isPending={delMut.isPending}
          error={
            delMut.isError
              ? formatApiError(delMut.error, "Delete failed")
              : null
          }
        />
      )}
    </div>
  );
}

/** The list the reservation delete confirm shows: the aliases the caller may
 *  read by name, the rest as a count. */
function aliasReferences(preview: {
  alias_count: number;
  aliases: { fqdn: string; record_type: string }[];
}): string[] | undefined {
  if (!preview.alias_count) return undefined;
  const lines = preview.aliases.map(
    (a) => `${a.fqdn.replace(/\.$/, "")} ${a.record_type}`,
  );
  const hidden = preview.alias_count - lines.length;
  if (hidden > 0)
    lines.push(
      `${hidden} DNS alias${hidden === 1 ? "" : "es"} you do not have permission to view`,
    );
  return lines;
}

export function ClientClassesTab({ groupId }: { groupId: string }) {
  // #1339, #1861 — each write takes the tab's own resource permission, with
  // the HTTP method's action (``delete`` for a delete).
  const dhcpGate = useDhcpGate();
  const qc = useQueryClient();
  const { data: classes = [], error: classesError } = useQuery({
    queryKey: ["dhcp-client-classes", groupId],
    queryFn: () =>
      groupId ? dhcpApi.listClientClasses(groupId) : Promise.resolve([]),
    enabled: !!groupId,
  });
  const [showCreate, setShowCreate] = useState(false);
  const [edit, setEdit] = useState<DHCPClientClass | null>(null);
  const [del, setDel] = useState<DHCPClientClass | null>(null);
  const delMut = useMutation({
    mutationFn: (id: string) => dhcpApi.deleteClientClass(groupId, id),
    onSuccess: () => {
      qc.invalidateQueries({
        queryKey: ["dhcp-client-classes", groupId],
      });
      setDel(null);
    },
  });

  if (!groupId) {
    return <UngroupedServerNote what="Client classes" />;
  }

  return (
    <div className="space-y-3">
      <div className="flex justify-end">
        <button
          onClick={() => setShowCreate(true)}
          className="flex items-center gap-1 rounded-md bg-primary px-3 py-1.5 text-xs text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
          {...dhcpGate("write", "dhcp_client_class")}
        >
          <Plus className="h-3 w-3" /> New Client Class
        </button>
      </div>
      <div className="rounded-lg border">
        {classes.length === 0 ? (
          <p className="p-6 text-center text-sm text-muted-foreground">
            <ListEmpty error={classesError} what="the client classes">
              No client classes defined.
            </ListEmpty>
          </p>
        ) : (
          <div className="overflow-x-auto max-md:relative">
            <table className="w-full min-w-[640px] text-sm">
              <thead>
                <tr className="border-b bg-muted/30 text-xs">
                  <th className="px-3 py-2 text-left font-medium">Name</th>
                  <th className="px-3 py-2 text-left font-medium">
                    Description
                  </th>
                  <th className="px-3 py-2 text-left font-medium">Family</th>
                  <th className="px-3 py-2 text-left font-medium">Match</th>
                  <th className="px-3 py-2"></th>
                </tr>
              </thead>
              <tbody className={zebraBodyCls}>
                {classes.map((c) => (
                  <tr key={c.id} className="border-b last:border-0">
                    <td className="px-3 py-2 font-medium">
                      {c.name}
                      {c.match_spec && (
                        <span className="ml-2 rounded-full border px-1.5 py-0.5 text-[10px] font-normal text-muted-foreground">
                          Option 82
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-muted-foreground">
                      {c.description}
                    </td>
                    <td className="px-3 py-2 text-xs whitespace-nowrap">
                      {c.address_family === "dual"
                        ? "IPv4 + IPv6"
                        : c.address_family === "ipv6"
                          ? "IPv6"
                          : "IPv4"}
                    </td>
                    <td className="px-3 py-2 font-mono text-xs truncate max-w-md">
                      {c.match_expression}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        onClick={() => setEdit(c)}
                        className="rounded p-1 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
                        aria-label={`Edit client class ${c.name}`}
                        title="Edit client class"
                        {...dhcpGate("write", "dhcp_client_class")}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => setDel(c)}
                        className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                        aria-label={`Delete client class ${c.name}`}
                        title="Delete client class"
                        {...dhcpGate("delete", "dhcp_client_class")}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showCreate && (
        <CreateClientClassModal
          groupId={groupId}
          onClose={() => setShowCreate(false)}
        />
      )}
      {edit && (
        <CreateClientClassModal
          klass={edit}
          groupId={groupId}
          onClose={() => setEdit(null)}
        />
      )}
      {del && (
        <DeleteConfirmModal
          title="Delete Client Class"
          description={`Delete class "${del.name}"?`}
          onConfirm={() => delMut.mutate(del.id)}
          onClose={() => {
            delMut.reset();
            setDel(null);
          }}
          isPending={delMut.isPending}
          error={
            delMut.isError
              ? formatApiError(delMut.error, "Delete failed")
              : null
          }
        />
      )}
    </div>
  );
}

export function OptionTemplatesTab({ groupId }: { groupId: string }) {
  // #1339, #1861 — each write takes the tab's own resource permission, with
  // the HTTP method's action (``delete`` for a delete).
  const dhcpGate = useDhcpGate();
  const qc = useQueryClient();
  const { data: templates = [], error: templatesError } = useQuery({
    queryKey: ["dhcp-option-templates", groupId],
    queryFn: () =>
      groupId ? dhcpApi.listOptionTemplates(groupId) : Promise.resolve([]),
    enabled: !!groupId,
  });
  const [showCreate, setShowCreate] = useState(false);
  const [edit, setEdit] = useState<DHCPOptionTemplate | null>(null);
  const [del, setDel] = useState<DHCPOptionTemplate | null>(null);
  const delMut = useMutation({
    mutationFn: (id: string) => dhcpApi.deleteOptionTemplate(groupId, id),
    onSuccess: () => {
      qc.invalidateQueries({
        queryKey: ["dhcp-option-templates", groupId],
      });
      setDel(null);
    },
  });

  if (!groupId) {
    return <UngroupedServerNote what="Option templates" />;
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <p className="text-xs text-muted-foreground">
          Named bundles of DHCP options that can be applied to a scope in one
          click. Apply is a stamp — later edits to a template do not propagate
          back to scopes that already used it.
        </p>
        <button
          onClick={() => setShowCreate(true)}
          className="flex items-center gap-1 rounded-md bg-primary px-3 py-1.5 text-xs text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
          {...dhcpGate("write", "dhcp_option_template")}
        >
          <Plus className="h-3 w-3" /> New Template
        </button>
      </div>
      <div className="rounded-lg border">
        {templates.length === 0 ? (
          <p className="p-6 text-center text-sm text-muted-foreground">
            <ListEmpty error={templatesError} what="the option templates">
              No option templates defined.
            </ListEmpty>
          </p>
        ) : (
          <div className="overflow-x-auto max-md:relative">
            <table className="w-full min-w-[640px] text-sm">
              <thead>
                <tr className="border-b bg-muted/30 text-xs">
                  <th className="px-3 py-2 text-left font-medium">Name</th>
                  <th className="px-3 py-2 text-left font-medium">
                    Description
                  </th>
                  <th className="px-3 py-2 text-left font-medium">Family</th>
                  <th className="px-3 py-2 text-left font-medium">Options</th>
                  <th className="px-3 py-2"></th>
                </tr>
              </thead>
              <tbody className={zebraBodyCls}>
                {templates.map((t) => (
                  <tr key={t.id} className="border-b last:border-0">
                    <td className="px-3 py-2 font-medium">{t.name}</td>
                    <td className="px-3 py-2 text-muted-foreground">
                      {t.description}
                    </td>
                    <td className="px-3 py-2 font-mono text-xs">
                      {t.address_family}
                    </td>
                    <td className="px-3 py-2 font-mono text-xs text-muted-foreground">
                      {Object.keys(t.options ?? {})
                        .sort()
                        .slice(0, 5)
                        .join(", ")}
                      {Object.keys(t.options ?? {}).length > 5 && " …"}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        onClick={() => setEdit(t)}
                        className="rounded p-1 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
                        aria-label={`Edit option template ${t.name}`}
                        title="Edit option template"
                        {...dhcpGate("write", "dhcp_option_template")}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => setDel(t)}
                        className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                        aria-label={`Delete option template ${t.name}`}
                        title="Delete option template"
                        {...dhcpGate("delete", "dhcp_option_template")}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showCreate && (
        <CreateOptionTemplateModal
          groupId={groupId}
          onClose={() => setShowCreate(false)}
        />
      )}
      {edit && (
        <CreateOptionTemplateModal
          template={edit}
          groupId={groupId}
          onClose={() => setEdit(null)}
        />
      )}
      {del && (
        <DeleteConfirmModal
          title="Delete Option Template"
          description={`Delete template "${del.name}"? Scopes that already had it applied keep their options.`}
          onConfirm={() => delMut.mutate(del.id)}
          onClose={() => {
            delMut.reset();
            setDel(null);
          }}
          isPending={delMut.isPending}
          error={
            delMut.isError
              ? formatApiError(delMut.error, "Delete failed")
              : null
          }
        />
      )}
    </div>
  );
}

export function LeasesTab({ server }: { server: DHCPServer }) {
  const [state, setState] = useState<string>("");
  const [subnetId, setSubnetId] = useState<string>("");
  const [deviceClass, setDeviceClass] = useState<string>("");
  const [search, setSearch] = useState<string>("");
  const [page, setPage] = useState(1);
  const pageSize = 100;

  const qc = useQueryClient();
  const { isSuperadmin } = usePermissions();
  // Manual single-lease delete (#478). Backend is SuperAdmin-gated, so only
  // offer it to superadmins. A still-live lease may be re-learned on the next
  // poll — this is for expired/stray leases; scope deletion handles the rest.
  const [del, setDel] = useState<DHCPLease | null>(null);
  const [reprov, setReprov] = useState<DHCPLease | null>(null);
  const delMut = useMutation({
    mutationFn: (leaseId: string) => dhcpApi.deleteLease(server.id, leaseId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dhcp-leases", server.id] });
      setDel(null);
    },
  });

  const { data: subnets = [] } = useQuery({
    queryKey: ["subnets"],
    queryFn: () => ipamApi.listSubnets(),
  });

  // Server-side pagination + search (#455). `search` (ip / mac / hostname),
  // `state` and `subnet_id` (#6553) filter on the server so a busy server's
  // older leases are reachable past page 1; device-class stays a client-side
  // refinement over the current page.
  const params = useMemo(() => {
    const p: {
      page: number;
      page_size: number;
      search?: string;
      state?: string;
      subnet_id?: string;
    } = { page, page_size: pageSize };
    if (search.trim()) p.search = search.trim();
    if (state) p.state = state;
    if (subnetId) p.subnet_id = subnetId;
    return p;
  }, [page, search, state, subnetId]);

  const { data, error, isFetching, refetch } = useQuery({
    queryKey: ["dhcp-leases", server.id, params],
    queryFn: () => dhcpApi.getLeases(server.id, params),
  });

  const allLeases = data?.items ?? [];
  const total = data?.total ?? 0;
  // Distinct fingerbank device classes on the current page — drives the
  // device-class refinement (#373), client-side over the visible page.
  // The chosen class stays listed, so it can be unchosen on a page (another
  // subnet, say) that has no lease of it.
  const deviceClasses = Array.from(
    new Set(
      [...allLeases.map((l) => l.device_class), deviceClass].filter(
        (c): c is string => !!c,
      ),
    ),
  ).sort();
  const leases = allLeases.filter(
    (l) => !deviceClass || l.device_class === deviceClass,
  );

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3 max-md:flex-wrap">
        <input
          className="rounded-md border bg-background px-2 py-1 text-xs"
          placeholder="Search ip / mac / hostname…"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setPage(1);
          }}
        />
        <select
          className="rounded-md border bg-background px-2 py-1 text-xs"
          value={state}
          onChange={(e) => {
            setState(e.target.value);
            setPage(1);
          }}
        >
          <option value="">All states</option>
          <option value="active">Active</option>
          <option value="expired">Expired</option>
          <option value="released">Released</option>
          <option value="declined">Declined</option>
        </select>
        <select
          className="rounded-md border bg-background px-2 py-1 text-xs"
          value={subnetId}
          onChange={(e) => {
            setSubnetId(e.target.value);
            setPage(1);
          }}
        >
          <option value="">All subnets</option>
          {subnets.map((s) => (
            <option key={s.id} value={s.id}>
              {s.network}
            </option>
          ))}
        </select>
        {deviceClasses.length > 0 && (
          <select
            className="rounded-md border bg-background px-2 py-1 text-xs"
            value={deviceClass}
            onChange={(e) => setDeviceClass(e.target.value)}
            title="Filter by fingerbank device class"
          >
            <option value="">All device classes</option>
            {deviceClasses.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        )}
        <div className="ml-auto flex items-center gap-3 max-md:flex-wrap">
          <Pager
            page={page}
            total={total}
            answered={data !== undefined && !isFetching}
            pageSize={pageSize}
            onChange={setPage}
          />
          <button
            onClick={() => refetch()}
            className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent"
            disabled={isFetching}
          >
            <RefreshCw
              className={cn("h-3 w-3", isFetching && "animate-spin")}
            />
            Refresh
          </button>
        </div>
      </div>
      <div className="rounded-lg border overflow-auto max-md:relative">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b bg-muted/30 text-xs">
              <th className="px-3 py-2 text-left font-medium">IP</th>
              <th className="px-3 py-2 text-left font-medium">MAC</th>
              <th className="px-3 py-2 text-left font-medium">Hostname</th>
              <th className="px-3 py-2 text-left font-medium">Device</th>
              <th className="px-3 py-2 text-left font-medium">State</th>
              <th className="px-3 py-2 text-left font-medium">Expires</th>
              <th className="px-3 py-2 text-left font-medium">Last Seen</th>
              {isSuperadmin && (
                <th className="px-3 py-2 text-right font-medium">
                  <span className="sr-only">Actions</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody className={zebraBodyCls}>
            {leases.length === 0 && (
              <tr>
                <td
                  colSpan={isSuperadmin ? 8 : 7}
                  className="p-6 text-center text-sm text-muted-foreground"
                >
                  {error ? (
                    <ListReadError
                      error={error}
                      what="leases"
                      onRetry={() => refetch()}
                    />
                  ) : isFetching ? (
                    "Loading…"
                  ) : (
                    "No leases."
                  )}
                </td>
              </tr>
            )}
            {leases.map((l: DHCPLease) => (
              <ContextMenu key={l.id}>
                <ContextMenuTrigger asChild>
                  <tr className="border-b last:border-0">
                    <td className="px-3 py-1.5 font-mono text-xs">
                      {l.ip_address}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-xs">
                      <LeaseClientId
                        mac={l.mac_address}
                        duid={l.duid}
                        iaid={l.iaid}
                      />
                      {l.is_voip_phone && (
                        <span
                          title={
                            l.vendor ? `VoIP phone — ${l.vendor}` : "VoIP phone"
                          }
                          className="inline-flex"
                        >
                          <Phone
                            className="ml-1 inline h-3 w-3 align-text-bottom text-sky-600 dark:text-sky-400"
                            aria-label="VoIP phone"
                          />
                        </span>
                      )}
                      {l.vendor && (
                        <span className="ml-1 font-sans text-[11px] text-muted-foreground">
                          ({l.vendor})
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-1.5">{l.hostname || "—"}</td>
                    <td className="px-3 py-1.5 text-xs">
                      {l.device_class ? (
                        <span
                          title={
                            [
                              l.device_name,
                              l.device_manufacturer,
                              l.fingerbank_score != null
                                ? `score ${l.fingerbank_score}`
                                : null,
                            ]
                              .filter(Boolean)
                              .join(" · ") || undefined
                          }
                        >
                          {l.device_class}
                          {l.device_name && (
                            <span className="block text-[11px] text-muted-foreground">
                              {l.device_name}
                            </span>
                          )}
                        </span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </td>
                    <td className="px-3 py-1.5">
                      <span
                        className={cn(
                          "rounded-full px-2 py-0.5 text-xs",
                          l.state === "active"
                            ? "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400"
                            : "bg-muted text-muted-foreground",
                        )}
                      >
                        {l.state}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 text-xs text-muted-foreground">
                      {l.expires_at
                        ? new Date(l.expires_at).toLocaleString()
                        : "—"}
                    </td>
                    <td className="px-3 py-1.5 text-xs text-muted-foreground">
                      {l.seen_unknown_reason ? (
                        <span title={l.seen_unknown_reason}>Unknown</span>
                      ) : l.last_seen_at ? (
                        new Date(l.last_seen_at).toLocaleString()
                      ) : (
                        "—"
                      )}
                    </td>
                    {isSuperadmin && (
                      <td className="px-3 py-1.5 text-right whitespace-nowrap">
                        {/* The keyboard path to Delete lease (#3912): the
                            right-click menu has no Tab stop to open it
                            from. */}
                        <button
                          type="button"
                          onClick={() => setDel(l)}
                          className="rounded p-1 text-muted-foreground hover:text-destructive"
                          aria-label={`Delete lease ${l.ip_address}`}
                          title="Delete lease"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    )}
                  </tr>
                </ContextMenuTrigger>
                <ContextMenuContent>
                  <ContextMenuLabel>{l.ip_address}</ContextMenuLabel>
                  <ContextMenuSeparator />
                  <ContextMenuItem
                    onSelect={() => copyToClipboard(l.ip_address)}
                  >
                    Copy IP
                  </ContextMenuItem>
                  {l.mac_address && (
                    <ContextMenuItem
                      onSelect={() => copyToClipboard(l.mac_address ?? "")}
                    >
                      Copy MAC
                    </ContextMenuItem>
                  )}
                  {l.duid && (
                    <ContextMenuItem
                      onSelect={() => copyToClipboard(l.duid ?? "")}
                    >
                      Copy DUID
                    </ContextMenuItem>
                  )}
                  {l.hostname && (
                    <ContextMenuItem
                      onSelect={() => copyToClipboard(l.hostname!)}
                    >
                      Copy Hostname
                    </ContextMenuItem>
                  )}
                  {isSuperadmin && l.mac_address && l.state === "active" && (
                    <>
                      <ContextMenuSeparator />
                      <ContextMenuItem onSelect={() => setReprov(l)}>
                        Re-provision to static…
                      </ContextMenuItem>
                    </>
                  )}
                  {isSuperadmin && (
                    <>
                      <ContextMenuSeparator />
                      <ContextMenuItem
                        className="text-destructive"
                        onSelect={() => setDel(l)}
                      >
                        Delete lease
                      </ContextMenuItem>
                    </>
                  )}
                </ContextMenuContent>
              </ContextMenu>
            ))}
          </tbody>
        </table>
      </div>
      <div className="flex items-center justify-between text-xs text-muted-foreground">
        <span>
          {data && `${total.toLocaleString()} lease${total === 1 ? "" : "s"}`}
          {deviceClass && " (page filtered)"}
          {isFetching && (data ? " · loading…" : "Loading…")}
        </span>
        <Pager
          page={page}
          total={total}
          answered={data !== undefined && !isFetching}
          pageSize={pageSize}
          onChange={setPage}
        />
      </div>
      {reprov && (
        <ReprovisionLeaseModal lease={reprov} onClose={() => setReprov(null)} />
      )}
      {del && (
        <DeleteConfirmModal
          title="Delete Lease"
          description={
            `Delete the lease for ${del.ip_address} (${del.mac_address ?? `DUID ${del.duid ?? "?"}`})? ` +
            "This removes the lease and its IPAM mirror. A still-active lease " +
            "may be re-learned on the next poll — this is for stray or expired " +
            "leases; deleting the scope clears its leases automatically."
          }
          onConfirm={() => delMut.mutate(del.id)}
          onClose={() => setDel(null)}
          isPending={delMut.isPending}
          error={
            delMut.isError
              ? "Delete failed — check your permissions or refresh the list."
              : null
          }
        />
      )}
    </div>
  );
}

// Default to "last 7 days" for the History tab — operators usually
// want recent context, not the whole 90-day window. Returns an ISO
// timestamp suitable for the ``since`` query param.
function defaultHistorySince(): string {
  const d = new Date();
  d.setDate(d.getDate() - 7);
  return d.toISOString();
}

export function LeaseHistoryTab({ server }: { server: DHCPServer }) {
  const [state, setState] = useState<string>("");
  const [mac, setMac] = useState<string>("");
  const [ip, setIp] = useState<string>("");
  const [hostname, setHostname] = useState<string>("");
  const [since, setSince] = useState<string>(defaultHistorySince());
  const [page, setPage] = useState<number>(1);
  const perPage = 50;

  const params = useMemo(
    () => ({
      lease_state: state || undefined,
      mac: mac || undefined,
      ip: ip || undefined,
      hostname: hostname || undefined,
      since: since || undefined,
      page,
      per_page: perPage,
    }),
    [state, mac, ip, hostname, since, page],
  );

  const { data, error, isFetching, refetch } = useQuery({
    queryKey: ["dhcp-lease-history", server.id, params],
    queryFn: () => dhcpLeaseHistoryApi.list(server.id, params),
    placeholderData: (prev) => prev,
  });

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / perPage));

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <select
          className="rounded-md border bg-background px-2 py-1 text-xs"
          value={state}
          onChange={(e) => {
            setState(e.target.value);
            setPage(1);
          }}
        >
          <option value="">All states</option>
          <option value="expired">Expired</option>
          <option value="released">Released</option>
          <option value="declined">Declined</option>
          <option value="removed">Removed</option>
          <option value="superseded">Superseded</option>
        </select>
        <input
          className="rounded-md border bg-background px-2 py-1 text-xs"
          placeholder="MAC contains…"
          value={mac}
          onChange={(e) => {
            setMac(e.target.value);
            setPage(1);
          }}
        />
        <input
          className="rounded-md border bg-background px-2 py-1 text-xs"
          placeholder="IP / CIDR"
          value={ip}
          onChange={(e) => {
            setIp(e.target.value);
            setPage(1);
          }}
        />
        <input
          className="rounded-md border bg-background px-2 py-1 text-xs"
          placeholder="Hostname contains…"
          value={hostname}
          onChange={(e) => {
            setHostname(e.target.value);
            setPage(1);
          }}
        />
        <input
          type="datetime-local"
          className="rounded-md border bg-background px-2 py-1 text-xs"
          // ``since`` is a UTC instant; the input is local wall-clock (#2260).
          value={toLocalInputValue(since)}
          onChange={(e) => {
            setSince(fromLocalInputValue(e.target.value) ?? "");
            setPage(1);
          }}
          title="Show entries with expired_at on or after this time"
        />
        <button
          onClick={() => refetch()}
          className="ml-auto flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent"
          disabled={isFetching}
        >
          <RefreshCw className={cn("h-3 w-3", isFetching && "animate-spin")} />
          Refresh
        </button>
      </div>
      <div className="rounded-lg border overflow-auto max-md:relative">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b bg-muted/30 text-xs">
              <th className="px-3 py-2 text-left font-medium">IP</th>
              <th className="px-3 py-2 text-left font-medium">MAC</th>
              <th className="px-3 py-2 text-left font-medium">Hostname</th>
              <th className="px-3 py-2 text-left font-medium">State</th>
              <th className="px-3 py-2 text-left font-medium">Started</th>
              <th className="px-3 py-2 text-left font-medium">Ended at</th>
            </tr>
          </thead>
          <tbody className={zebraBodyCls}>
            {items.length === 0 && (
              <tr>
                <td
                  colSpan={6}
                  className="p-6 text-center text-sm text-muted-foreground"
                >
                  {error ? (
                    <ListReadError
                      error={error}
                      what="the lease history"
                      onRetry={() => refetch()}
                    />
                  ) : isFetching ? (
                    "Loading…"
                  ) : (
                    "No history entries match."
                  )}
                </td>
              </tr>
            )}
            {items.map((row) => (
              <tr key={row.id} className="border-b last:border-0">
                <td className="px-3 py-1.5 font-mono text-xs">
                  {row.ip_address}
                </td>
                <td className="px-3 py-1.5 font-mono text-xs">
                  <LeaseClientId
                    mac={row.mac_address}
                    duid={row.duid}
                    iaid={row.iaid}
                  />
                </td>
                <td className="px-3 py-1.5">{row.hostname || "—"}</td>
                <td className="px-3 py-1.5">
                  <span
                    className={cn(
                      "rounded-full px-2 py-0.5 text-xs",
                      row.lease_state === "expired"
                        ? "bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-400"
                        : row.lease_state === "removed"
                          ? "bg-rose-100 text-rose-800 dark:bg-rose-900/30 dark:text-rose-400"
                          : row.lease_state === "superseded"
                            ? "bg-indigo-100 text-indigo-800 dark:bg-indigo-900/30 dark:text-indigo-400"
                            : "bg-muted text-muted-foreground",
                    )}
                  >
                    {row.lease_state}
                  </span>
                </td>
                <td className="px-3 py-1.5 text-xs text-muted-foreground">
                  {row.started_at
                    ? new Date(row.started_at).toLocaleString()
                    : "—"}
                </td>
                <td className="px-3 py-1.5 text-xs text-muted-foreground">
                  {new Date(row.expired_at).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {total > 0 && (
        <div className="flex items-center justify-between text-xs text-muted-foreground">
          <span>
            {total} entr{total === 1 ? "y" : "ies"} • page {page} / {totalPages}
          </span>
          <div className="flex gap-2">
            <button
              className="rounded-md border px-2 py-1 hover:bg-accent disabled:opacity-50"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page <= 1}
            >
              Prev
            </button>
            <button
              className="rounded-md border px-2 py-1 hover:bg-accent disabled:opacity-50"
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={page >= totalPages}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export function ServerDetailView({
  server,
  group,
  onEdit,
  onDelete,
  onSelectGroup,
}: {
  server: DHCPServer;
  group: DHCPServerGroup | null;
  onEdit: () => void;
  onDelete: () => void;
  onSelectGroup?: (group: DHCPServerGroup) => void;
}) {
  // #1339 — every DHCP server group, server and Kea-tab write takes a
  // superadmin (the DHCP routers' handlers take SuperAdmin).
  const superadminGate = permissionGate(
    usePermissions().isSuperadmin,
    NEEDS_SUPERADMIN,
  );
  const qc = useQueryClient();
  // For Kea servers attached to a Kea-managed group, scopes / pools /
  // statics / classes / option templates / MAC blocks all live on the
  // group, not on this individual peer — we hide those tabs here and
  // surface a banner pointing the operator to the group page. Windows
  // DHCP servers keep every tab on the per-server page exactly as
  // before; that's the model their operators expect.
  const groupOwnsConfig =
    server.driver === "kea" && group !== null && groupIsKeaManaged(group);
  const [tab, setTab] = useState<Tab>(groupOwnsConfig ? "leases" : "scopes");
  const [syncBanner, setSyncBanner] = useState<string | null>(null);
  // 409 from a FortiGate sync: an operator-managed DHCP object already exists
  // on the interface. Holds the detail so we can offer an adopt-and-retry.
  const [adoptConflict, setAdoptConflict] = useState<string | null>(null);
  // This page draws the server from ["dhcp-server", id], not from the list, so
  // what changes the server has to refresh both (#7214).
  const refreshServer = () => {
    qc.invalidateQueries({ queryKey: ["dhcp-servers"] });
    qc.invalidateQueries({ queryKey: ["dhcp-server", server.id] });
  };
  const syncMut = useMutation({
    mutationFn: (adoptExisting: boolean = false) =>
      dhcpApi.syncServer(server.id, adoptExisting),
    onSuccess: () => {
      setSyncBanner(null);
      setAdoptConflict(null);
      refreshServer();
    },
    onError: (e) => {
      const response = (e as { response?: { status?: number } })?.response;
      if (response?.status === 409) {
        // The response alone, so a 409 without a detail still names the
        // conflict instead of axios's "Request failed with status code 409".
        setAdoptConflict(
          formatApiError(
            { response },
            "A DHCP server already exists on the interface.",
          ),
        );
      } else {
        setSyncBanner(formatApiError(e, "Force sync failed"));
      }
    },
  });
  const leaseSyncMut = useMutation({
    mutationFn: () => dhcpApi.syncLeasesNow(server.id),
    onSuccess: (result) => {
      refreshServer();
      qc.invalidateQueries({ queryKey: ["dhcp-leases", server.id] });
      // Lease sync mirrors leases into IPAM as status=dhcp rows; broad
      // invalidation refreshes any ["addresses", subnetId] subquery.
      qc.invalidateQueries({ queryKey: ["addresses"] });
      // Also invalidate subnet-level scope queries so the DHCP topology
      // views refresh once scopes / pools / statics get imported.
      qc.invalidateQueries({ queryKey: ["dhcp-scopes"] });
      // #1110 — the sync re-reads failover relationships + scope presence.
      qc.invalidateQueries({ queryKey: [GROUP_FAILOVER_QUERY_KEY] });
      const parts: string[] = [];
      // Agent-based no-op note (Kea) takes the whole banner — there are no
      // lease counters to report on that path.
      if (result.note) {
        setSyncBanner(result.note);
        return;
      }
      // Topology line first — only shown when the driver imports scopes.
      if (
        result.scopes_imported ||
        result.scopes_refreshed ||
        result.scopes_skipped_no_subnet
      ) {
        const scopeBits: string[] = [];
        if (result.scopes_imported)
          scopeBits.push(
            `${countNoun(result.scopes_imported, "scope")} imported`,
          );
        if (result.scopes_refreshed)
          scopeBits.push(`${result.scopes_refreshed} refreshed`);
        if (result.scopes_skipped_no_subnet)
          scopeBits.push(
            `${result.scopes_skipped_no_subnet} skipped (no matching IPAM subnet)`,
          );
        // Counts are changes, not totals: the scope reconciler diff-merges, so
        // an unchanged pool / reservation is not touched and not counted.
        if (result.pools_synced)
          scopeBits.push(`${countNoun(result.pools_synced, "pool")} changed`);
        if (result.pools_removed)
          scopeBits.push(`${countNoun(result.pools_removed, "pool")} removed`);
        if (result.statics_synced)
          scopeBits.push(
            `${countNoun(result.statics_synced, "reservation")} changed`,
          );
        if (result.statics_removed)
          scopeBits.push(
            `${countNoun(result.statics_removed, "reservation")} removed`,
          );
        if (result.addresses_kept?.length)
          scopeBits.push(
            `kept ${result.addresses_kept.join(", ")} (records attached, or reserved by another scope)`,
          );
        // #1110 — shared with another Windows member that imports them.
        if (result.scopes_deferred)
          scopeBits.push(
            `${result.scopes_deferred} imported from a partner server`,
          );
        parts.push(scopeBits.join(" / "));
      }
      parts.push(`${countNoun(result.server_leases, "lease")} on wire`);
      if (result.imported) parts.push(`${result.imported} imported`);
      if (result.refreshed) parts.push(`${result.refreshed} refreshed`);
      if (result.ipam_created || result.ipam_refreshed)
        parts.push(`IPAM ${result.ipam_created}+ / ${result.ipam_refreshed}~`);
      if (result.out_of_scope)
        parts.push(`${result.out_of_scope} out-of-scope`);
      if (result.mac_blocks_added || result.mac_blocks_removed)
        parts.push(
          `MAC blocks +${result.mac_blocks_added ?? 0}/-${result.mac_blocks_removed ?? 0}`,
        );
      if (result.errors.length)
        parts.push(`${result.errors.length} error(s): ${result.errors[0]}`);
      if (result.warnings?.length)
        parts.push(
          `${result.warnings.length} warning(s): ${result.warnings[0]}`,
        );
      setSyncBanner(parts.join(" · "));
    },
    onError: (e) => setSyncBanner(formatApiError(e, "Sync leases failed")),
  });
  const approveMut = useMutation({
    mutationFn: () => dhcpApi.approveServer(server.id),
    onSuccess: refreshServer,
  });

  return (
    <div className="flex flex-col h-full overflow-hidden">
      <div className="border-b px-6 py-4 bg-card">
        <div className="flex items-start justify-between gap-4 max-md:flex-wrap">
          <div className="min-w-0">
            <div className="flex items-center gap-3 max-md:flex-wrap">
              <StatusDot status={server.status} />
              <h1 className="text-lg font-semibold truncate">{server.name}</h1>
              <span className="rounded-full bg-muted px-2 py-0.5 text-xs">
                {server.driver}
              </span>
              {server.ha_state && (
                <span
                  title={haPillTitle(server.ha_last_heartbeat_at)}
                  className={cn(
                    "rounded-full px-2 py-0.5 text-xs font-medium",
                    server.ha_state === "partner-down" ||
                      server.ha_state === "terminated"
                      ? "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300"
                      : server.ha_state === "normal" ||
                          server.ha_state === "hot-standby" ||
                          server.ha_state === "load-balancing" ||
                          server.ha_state === "ready"
                        ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/30 dark:text-emerald-300"
                        : "bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-300",
                  )}
                >
                  HA v4: {server.ha_state}
                </span>
              )}
              {!server.agent_approved && !server.is_agentless && (
                <span className="rounded-full bg-amber-100 px-2 py-0.5 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-400">
                  pending approval
                </span>
              )}
              {server.removing && <RemovingChip />}
            </div>
            <div className="mt-1 flex items-center gap-3 text-xs text-muted-foreground">
              <span className="font-mono">
                {server.host}:{server.port}
              </span>
              {group && <span>Group: {group.name}</span>}
              <span>{syncLabel(server)}</span>
            </div>
          </div>
          <div className="flex items-center gap-2 max-md:flex-wrap">
            {!server.agent_approved && !server.is_agentless && (
              <HeaderButton
                onClick={() => approveMut.mutate()}
                disabled={approveMut.isPending}
                className="bg-emerald-600 text-white hover:bg-emerald-700"
                {...superadminGate}
              >
                Approve
              </HeaderButton>
            )}
            {server.is_read_only ? (
              <HeaderButton
                icon={RefreshCw}
                iconClassName={leaseSyncMut.isPending ? "animate-spin" : ""}
                onClick={() => {
                  setSyncBanner(null);
                  leaseSyncMut.mutate();
                }}
                disabled={leaseSyncMut.isPending}
                title="Read this server's leases, scopes and reservations into SpatiumDDI, and write the group's MAC blocks to it"
                {...superadminGate}
              >
                Sync Leases
              </HeaderButton>
            ) : (
              <HeaderButton
                icon={RefreshCw}
                iconClassName={syncMut.isPending ? "animate-spin" : ""}
                onClick={() => syncMut.mutate(false)}
                disabled={syncMut.isPending}
                {...superadminGate}
              >
                Force Sync
              </HeaderButton>
            )}
            <HeaderButton icon={Pencil} onClick={onEdit} {...superadminGate}>
              Edit
            </HeaderButton>
            <HeaderButton
              variant="destructive"
              icon={Trash2}
              onClick={onDelete}
              {...superadminGate}
            >
              Delete
            </HeaderButton>
          </div>
        </div>
        {server.driver === "windows_dhcp" && (
          <div className="mt-3 rounded border border-sky-500/30 bg-sky-500/5 px-3 py-1.5 text-[11px] text-sky-700 dark:text-sky-400">
            Saving or deleting a scope, pool or reservation in SpatiumDDI
            changes this Windows DHCP server at once, over WinRM. A lease sync
            reads its scopes and reservations back, so changes made on the
            server itself are copied into SpatiumDDI.
          </div>
        )}
        {groupOwnsConfig && group && (
          <div className="mt-3 flex items-center justify-between gap-3 rounded border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
            <span>
              Configuration (scopes, pools, reservations, classes, option
              templates, MAC blocks) is managed at the group level — every Kea
              peer in {group.name} renders the same config bundle.
            </span>
            {onSelectGroup && (
              <button
                type="button"
                onClick={() => onSelectGroup(group)}
                className="flex-shrink-0 rounded-md border border-amber-500/50 bg-amber-500/10 px-2.5 py-1 font-medium hover:bg-amber-500/20"
              >
                Open group →
              </button>
            )}
          </div>
        )}
        {adoptConflict && (
          <div
            role="alert"
            className="mt-3 flex items-center justify-between gap-2 rounded border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
          >
            <span>{adoptConflict}</span>
            <div className="flex flex-shrink-0 gap-1.5">
              <button
                type="button"
                onClick={() => syncMut.mutate(true)}
                disabled={syncMut.isPending}
                className="rounded-md border border-amber-500/50 bg-amber-500/10 px-2.5 py-1 font-medium hover:bg-amber-500/20 disabled:opacity-50"
              >
                Adopt existing &amp; sync
              </button>
              <button
                type="button"
                onClick={(e) => {
                  handOffFocusOnRemove(e.currentTarget);
                  setAdoptConflict(null);
                }}
                className="rounded border px-1.5 py-0.5 text-[10px] hover:bg-accent"
              >
                dismiss
              </button>
            </div>
          </div>
        )}
        {syncBanner && (
          <div
            role="status"
            className="mt-3 flex items-center justify-between gap-2 rounded border bg-muted/40 px-3 py-1.5 text-xs"
          >
            <span className="truncate">{syncBanner}</span>
            <button
              type="button"
              onClick={(e) => {
                handOffFocusOnRemove(e.currentTarget);
                setSyncBanner(null);
              }}
              className="rounded border px-1.5 py-0.5 text-[10px] hover:bg-accent"
            >
              dismiss
            </button>
          </div>
        )}
      </div>

      <div className="border-b px-6 bg-card">
        <div
          className="flex gap-1 max-md:flex-wrap"
          {...tabListProps("Server sections")}
        >
          {!groupOwnsConfig && (
            <>
              <TabButton
                active={tab === "scopes"}
                onClick={() => setTab("scopes")}
              >
                Scopes
              </TabButton>
              <TabButton
                active={tab === "pools"}
                onClick={() => setTab("pools")}
              >
                Pools
              </TabButton>
              <TabButton
                active={tab === "statics"}
                onClick={() => setTab("statics")}
              >
                Static Assignments
              </TabButton>
              <TabButton
                active={tab === "classes"}
                onClick={() => setTab("classes")}
              >
                Client Classes
              </TabButton>
              <TabButton
                active={tab === "option-templates"}
                onClick={() => setTab("option-templates")}
              >
                Option Templates
              </TabButton>
              <TabButton
                active={tab === "mac-blocks"}
                onClick={() => setTab("mac-blocks")}
              >
                MAC Blocks
              </TabButton>
            </>
          )}
          <TabButton active={tab === "leases"} onClick={() => setTab("leases")}>
            Leases
          </TabButton>
          <TabButton
            active={tab === "history"}
            onClick={() => setTab("history")}
          >
            History
          </TabButton>
          <TabButton
            active={tab === "options"}
            onClick={() => setTab("options")}
          >
            Server Options
          </TabButton>
        </div>
      </div>

      <div className="flex-1 overflow-auto p-6">
        {!groupOwnsConfig && tab === "scopes" && (
          <ServerScopesTab groupId={server.server_group_id ?? ""} />
        )}
        {!groupOwnsConfig && tab === "pools" && (
          <ServerPoolsOrStaticsTab
            groupId={server.server_group_id ?? ""}
            kind="pools"
          />
        )}
        {!groupOwnsConfig && tab === "statics" && (
          <ServerPoolsOrStaticsTab
            groupId={server.server_group_id ?? ""}
            kind="statics"
          />
        )}
        {!groupOwnsConfig && tab === "classes" && (
          <ClientClassesTab groupId={server.server_group_id ?? ""} />
        )}
        {!groupOwnsConfig && tab === "option-templates" && (
          <OptionTemplatesTab groupId={server.server_group_id ?? ""} />
        )}
        {!groupOwnsConfig && tab === "mac-blocks" && (
          <MacBlocksTab groupId={server.server_group_id ?? ""} />
        )}
        {tab === "leases" && <LeasesTab server={server} />}
        {tab === "history" && <LeaseHistoryTab server={server} />}
        {tab === "options" && (
          <div className="rounded-lg border p-6 text-sm text-muted-foreground">
            Server-level default options (global pool, renew times, reservation
            defaults) are managed via the driver.
            {/* A server with no config push (``is_read_only``) has no Force
                Sync, and Force Sync takes a superadmin (#5928). */}
            {!server.is_read_only &&
              (superadminGate.disabled
                ? " A superadmin pushes changes with Force Sync."
                : " Push changes with Force Sync.")}
          </div>
        )}
      </div>
    </div>
  );
}

/** The confirm sentence of Delete Server Group (#2607). `count: null` is a list
 *  that did not load: the kind is named without a number. */
function deleteGroupDescription(
  name: string,
  kinds: { one: string; many: string; count: number | null }[],
): string {
  const held = kinds
    .filter((k) => k.count === null || k.count > 0)
    .map((k) =>
      k.count === null
        ? `its ${k.many}`
        : `${k.count} ${k.count === 1 ? k.one : k.many}`,
    );
  const config =
    held.length > 0
      ? ` The group's own configuration is deleted with it, none of it into Trash: ${held.join(", ")}.`
      : "";
  return `Permanently delete group "${name}"? Scopes of this group already in Trash are deleted with it, with their pools and static assignments, and so are the addresses their reservations kept through the Trash, with their DNS aliases and the DNS records published for them, their OT devices, BACnet/IP devices and multicast memberships (their DICOM AEs are unlinked); they can no longer be restored. A scope cannot be purged while an E911 location binding names one of those addresses: remove the binding first.${config} Its rogue-DHCP responder and router-advertisement records and allowlists go too. None of this can be restored.`;
}

/** Delete Server Group (#1399). The server refuses a group that still holds
 *  servers or live scopes (409), so the dialog reads both first and, when the
 *  group holds either, says what it holds and offers no Delete: the console
 *  never sends a delete it knows will be refused. The server's refusal stays
 *  the backstop (a list read before another tab added a scope, the API, the
 *  approval queue) and its reason shows in the dialog. What a delete still
 *  takes is the group's scopes already in Trash, for good. */
export function DeleteServerGroupModal({
  group,
  onConfirm,
  onClose,
  isPending,
  error,
  notice,
}: {
  group: DHCPServerGroup;
  onConfirm: () => void;
  onClose: () => void;
  isPending?: boolean;
  error?: string | null;
  notice?: string | null;
}) {
  const serversQ = useQuery({
    queryKey: ["dhcp-servers", group.id],
    queryFn: () => dhcpApi.listServers(group.id),
  });
  const scopesQ = useQuery({
    queryKey: ["dhcp-scopes-group", group.id],
    queryFn: () => dhcpApi.listScopesByGroup(group.id),
  });
  // What else a delete destroys (#2607): the group's own configuration goes with
  // it by FK cascade and none of it goes to Trash. Counted from the lists the
  // group's tabs already read; one that fails to load is named without a number.
  const configQs = [
    {
      one: "MAC block",
      many: "MAC blocks",
      q: useQuery({
        queryKey: ["dhcp-group-delete-count", "mac-blocks", group.id],
        queryFn: () => dhcpApi.listMacBlocks(group.id),
      }),
    },
    {
      one: "client class",
      many: "client classes",
      q: useQuery({
        queryKey: ["dhcp-group-delete-count", "client-classes", group.id],
        queryFn: () => dhcpApi.listClientClasses(group.id),
      }),
    },
    {
      one: "option template",
      many: "option templates",
      q: useQuery({
        queryKey: ["dhcp-group-delete-count", "option-templates", group.id],
        queryFn: () => dhcpApi.listOptionTemplates(group.id),
      }),
    },
    {
      one: "PXE profile",
      many: "PXE profiles",
      q: useQuery({
        queryKey: ["dhcp-group-delete-count", "pxe-profiles", group.id],
        queryFn: () => dhcpApi.listPxeProfiles(group.id),
      }),
    },
    {
      one: "device policy",
      many: "device policies",
      q: useQuery({
        queryKey: ["dhcp-group-delete-count", "device-policies", group.id],
        queryFn: () => dhcpApi.listDevicePolicies(group.id),
      }),
    },
    {
      one: "phone profile",
      many: "phone profiles",
      q: useQuery({
        queryKey: ["dhcp-group-delete-count", "phone-profiles", group.id],
        queryFn: () => dhcpApi.listPhoneProfiles(group.id),
      }),
    },
  ];
  const title = "Delete Server Group";

  if (serversQ.isPending || scopesQ.isPending) {
    return (
      <Modal title={title} onClose={onClose}>
        <p className="text-sm text-muted-foreground">
          Checking what group "{group.name}" still holds…
        </p>
      </Modal>
    );
  }
  // A list that failed to load is read as empty: the server still refuses.
  const servers = serversQ.data?.length ?? 0;
  const scopes = scopesQ.data?.length ?? 0;
  if (servers || scopes) {
    const held = [
      servers ? `${servers} server${servers === 1 ? "" : "s"}` : "",
      scopes ? `${scopes} scope${scopes === 1 ? "" : "s"}` : "",
    ]
      .filter(Boolean)
      .join(" and ");
    const first = [
      servers ? "move or delete its servers" : "",
      scopes ? "delete its scopes" : "",
    ]
      .filter(Boolean)
      .join(", and ");
    return (
      <Modal title={title} onClose={onClose}>
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">
            Group "{group.name}" still holds {held}, so it cannot be deleted.
            First {first}.
            {scopes > 0 &&
              " A deleted scope goes to Trash; deleting the group then deletes its scopes in Trash for good, with their pools and reservations."}
          </p>
          <div className="flex justify-end">
            <button
              onClick={onClose}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              Close
            </button>
          </div>
        </div>
      </Modal>
    );
  }
  // Only the delete path needs the configuration counts; a refused group
  // (above) never waits for them.
  if (configQs.some(({ q }) => q.isPending)) {
    return (
      <Modal title={title} onClose={onClose}>
        <p className="text-sm text-muted-foreground">
          Checking what group "{group.name}" holds…
        </p>
      </Modal>
    );
  }
  return (
    <DeleteConfirmModal
      title={title}
      description={deleteGroupDescription(
        group.name,
        configQs.map(({ one, many, q }) => ({
          one,
          many,
          count: q.data ? q.data.length : null,
        })),
      )}
      onConfirm={onConfirm}
      onClose={onClose}
      isPending={isPending}
      error={error}
      notice={notice}
    />
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Page shell
// ─────────────────────────────────────────────────────────────────────────────

export function DHCPPage() {
  useStickyLocation("spatium.lastUrl.dhcp");
  const qc = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const [selectionState, setSelectionState] = useState<Selection>(null);
  const [showCreateGroup, setShowCreateGroup] = useState(false);
  const [editGroup, setEditGroup] = useState<DHCPServerGroup | null>(null);
  const [delGroup, setDelGroup] = useState<DHCPServerGroup | null>(null);
  const [delGroupNotice, setDelGroupNotice] = useState<string | null>(null);
  const [addServerFor, setAddServerFor] = useState<string | null>(null);
  const [editServer, setEditServer] = useState<DHCPServer | null>(null);
  const [delServer, setDelServer] = useState<DHCPServer | null>(null);
  // Issue #181: clicking a server from the GroupServersList opens the
  // ServerDetailModal as a quick read-only inspector. The full
  // standalone ServerDetailView is still reachable via the sidebar tree
  // and from the modal's "Open full view" button.
  const [modalServer, setModalServer] = useState<DHCPServer | null>(null);
  const [autoExpandGroupId, setAutoExpandGroupId] = useState<string | null>(
    null,
  );
  const urlRestored = useRef(false);
  // #5941 — with no group picked, "version differs" lists every group's.
  const [onlyDiffers, setOnlyDiffers] = useVersionDiffersFilter();

  // Pull cached group + server lists (populated by the sidebar query) so we
  // can resolve the selection from URL params on first mount.
  const { data: allGroups } = useQuery({
    queryKey: ["dhcp-groups"],
    queryFn: dhcpApi.listGroups,
  });
  const { data: allServers, error: allServersError } = useQuery({
    queryKey: ["dhcp-servers", "all"],
    queryFn: () => dhcpApi.listServers(),
  });

  // Update selection state + URL search params together so tab-switching away
  // and back reopens whatever the user last had selected. Uses `replace` to
  // avoid polluting browser history with every click.
  function setSelection(sel: Selection) {
    setSelectionState(sel);
    setSearchParams(
      (prev: URLSearchParams) => {
        const next = new URLSearchParams(prev);
        if (!sel) {
          next.delete("group");
          next.delete("server");
        } else if (sel.type === "group") {
          next.set("group", sel.group.id);
          next.delete("server");
        } else {
          if (sel.group) next.set("group", sel.group.id);
          else next.delete("group");
          next.set("server", sel.server.id);
        }
        return next;
      },
      { replace: true },
    );
  }

  const selection = selectionState;

  // URL-state restore: reopen last-visited group/server on back-navigation.
  // Depends on searchParams so that when `useStickyLocation` navigates from
  // bare `/dhcp` → `/dhcp?group=…` after mount, this effect re-runs and picks
  // up the now-populated params. The `urlRestored` guard is only set once
  // we've actually matched a param, so an early run with empty searchParams
  // doesn't latch us into "nothing to restore".
  useEffect(() => {
    if (urlRestored.current) return;
    if (!allGroups || !allServers) return;
    const groupId = searchParams.get("group");
    const serverId = searchParams.get("server");
    if (!groupId && !serverId) return;
    urlRestored.current = true;
    if (serverId) {
      const server = allServers.find((s: DHCPServer) => s.id === serverId);
      if (server) {
        const group =
          allGroups.find(
            (g: DHCPServerGroup) => g.id === server.server_group_id,
          ) ?? null;
        setSelectionState({ type: "server", group, server });
        return;
      }
    }
    if (groupId) {
      const group = allGroups.find((g: DHCPServerGroup) => g.id === groupId);
      if (group) setSelectionState({ type: "group", group });
    }
  }, [allGroups, allServers, searchParams]);

  // #5069 — a lone server group opens selected and expanded, as if clicked.
  useAutoSelectOnly({
    ready: allGroups !== undefined,
    entries: allGroups ?? [],
    hasSelection: selection != null,
    urlParams: ["group", "server"],
    stickyKey: "spatium.lastUrl.dhcp",
    onSelect: (g: DHCPServerGroup) => {
      setSelection({ type: "group", group: g });
      setAutoExpandGroupId(g.id);
    },
  });

  const deleteGroupMut = useMutation({
    mutationFn: (id: string) => dhcpApi.deleteGroup(id),
    onSuccess: (resp, id) => {
      // Two-person approval (#62): a covered delete returns 202 with a
      // queued change-request instead of deleting. Surface the message,
      // refresh the approval queue, and leave the group in place.
      if (handleApprovalQueued(resp)) {
        setDelGroupNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      qc.invalidateQueries({ queryKey: ["dhcp-groups"] });
      if (selection && "group" in selection && selection.group?.id === id)
        setSelection(null);
      setDelGroup(null);
    },
  });
  const deleteGroupError =
    deleteGroupMut.error && formatApiError(deleteGroupMut.error);
  const deleteServerMut = useMutation({
    mutationFn: (id: string) => dhcpApi.deleteServer(id),
    onSuccess: (_, id) => {
      qc.invalidateQueries({ queryKey: ["dhcp-servers"] });
      // Logs offers and validates a pick against this list (#4234).
      qc.invalidateQueries({ queryKey: ["logs-agent-sources"] });
      qc.invalidateQueries({ queryKey: ["logs-sources"] });
      if (selection?.type === "server" && selection.server.id === id)
        setSelection(null);
      setDelServer(null);
    },
  });

  // Refresh selected server on server-list invalidations so status badges
  // stay current.
  const selectedServerId =
    selection?.type === "server" ? selection.server.id : null;
  const { data: freshServer } = useQuery({
    queryKey: ["dhcp-server", selectedServerId],
    queryFn: () => dhcpApi.getServer(selectedServerId as string),
    enabled: !!selectedServerId,
    refetchInterval: 30_000,
  });
  const effectiveServer = useMemo(() => {
    if (selection?.type !== "server") return null;
    return freshServer ?? selection.server;
  }, [selection, freshServer]);
  // #3369 — the selection holds the group as it was when clicked; draw the
  // panel from the refreshed list so a saved edit shows at once. On a
  // server's page the group is the one the server is in NOW, so moving it
  // with Edit DHCP Server moves the page's "Group:" line with it.
  const liveGroup = useMemo(() => {
    if (!selection) return null;
    if (selection.type === "server" && effectiveServer) {
      const gid = effectiveServer.server_group_id;
      if (!gid) return null;
      return (
        allGroups?.find((g) => g.id === gid) ??
        (selection.group?.id === gid ? selection.group : null)
      );
    }
    if (!selection.group) return null;
    return (
      allGroups?.find((g) => g.id === selection.group!.id) ?? selection.group
    );
  }, [selection, allGroups, effectiveServer]);
  // The read-only server inspector opened from a group's server list is a
  // click-time snapshot too: its Pause / Resume refreshes the server lists,
  // so draw it from the refreshed list or the button never flips.
  const liveModalServer = useMemo(() => {
    if (!modalServer) return null;
    return allServers?.find((s) => s.id === modalServer.id) ?? modalServer;
  }, [modalServer, allServers]);

  // #6207 — below md the tree folds behind a button naming the selection.
  const fold = useFoldingPane(
    selection?.type === "server"
      ? (effectiveServer?.name ?? null)
      : selection
        ? (liveGroup?.name ?? selection.group.name)
        : null,
  );

  return (
    <div className="flex h-full overflow-hidden max-md:flex-col">
      <GroupSidebar
        fold={fold}
        selection={selection}
        onSelect={(sel) => {
          setSelection(sel);
          fold.pick();
        }}
        onCreateGroup={() => setShowCreateGroup(true)}
        autoExpandGroupId={autoExpandGroupId}
      />

      <div
        {...fold.detailProps}
        className={cn("flex-1 overflow-hidden", fold.detailClassName)}
      >
        {!selection && onlyDiffers && (
          <AgentVersionSkewList
            kind="DHCP"
            servers={(allServers ?? []).map((s) => ({
              ...s,
              groupId: s.server_group_id,
              groupName:
                allGroups?.find((g) => g.id === s.server_group_id)?.name ??
                null,
            }))}
            loading={allServers === undefined && allServersError == null}
            error={allServersError}
            onOpenGroup={(id) => {
              const group = allGroups?.find((g) => g.id === id);
              if (!group) return;
              setSelection({ type: "group", group });
              setAutoExpandGroupId(id);
            }}
            onClear={() => setOnlyDiffers(false)}
          />
        )}
        {!selection && !onlyDiffers && (
          <div className="flex h-full items-center justify-center">
            <div className="text-center">
              <Server className="h-12 w-12 text-muted-foreground/20 mx-auto mb-3" />
              <p className="text-sm text-muted-foreground">
                Select a server group or server from the sidebar.
              </p>
            </div>
          </div>
        )}
        {selection?.type === "group" && (
          <GroupDetailView
            group={liveGroup ?? selection.group}
            onEdit={() => setEditGroup(liveGroup ?? selection.group)}
            onDelete={() => setDelGroup(liveGroup ?? selection.group)}
            onAddServer={() => setAddServerFor(selection.group.id)}
            // Issue #181: open the read-only modal instead of
            // navigating to the full standalone server view. Mirrors
            // the DNS Servers tab UX.
            onSelectServer={(s) => setModalServer(s)}
            onEditServer={(s) => setEditServer(s)}
            onDeleteServer={(s) => setDelServer(s)}
          />
        )}
        {selection?.type === "server" && effectiveServer && (
          <ServerDetailView
            // One view per server: its tab is read once at mount, and a
            // tab the next server does not draw would leave none current (#5647).
            key={effectiveServer.id}
            server={effectiveServer}
            group={liveGroup}
            onEdit={() => setEditServer(effectiveServer)}
            onDelete={() => setDelServer(effectiveServer)}
            onSelectGroup={(g) => setSelection({ type: "group", group: g })}
          />
        )}
      </div>

      {showCreateGroup && (
        <CreateServerGroupModal onClose={() => setShowCreateGroup(false)} />
      )}
      {editGroup && (
        <CreateServerGroupModal
          group={editGroup}
          onClose={() => setEditGroup(null)}
        />
      )}
      {delGroup && (
        <DeleteServerGroupModal
          group={delGroup}
          onConfirm={() => deleteGroupMut.mutate(delGroup.id)}
          onClose={() => {
            setDelGroup(null);
            setDelGroupNotice(null);
            deleteGroupMut.reset();
          }}
          isPending={deleteGroupMut.isPending}
          error={deleteGroupError || null}
          notice={delGroupNotice}
        />
      )}
      {addServerFor && (
        <CreateServerModal
          defaultGroupId={addServerFor}
          onClose={() => setAddServerFor(null)}
        />
      )}
      {editServer && (
        <CreateServerModal
          server={editServer}
          onClose={() => setEditServer(null)}
        />
      )}
      {delServer && (
        <DeleteConfirmModal
          title="Delete DHCP Server"
          description={
            <>
              {deleteServerDescription(delServer.name)}
              <ServerDeleteAgentNote />
            </>
          }
          onConfirm={() => deleteServerMut.mutate(delServer.id)}
          onClose={() => {
            setDelServer(null);
            deleteServerMut.reset();
          }}
          isPending={deleteServerMut.isPending}
          error={
            deleteServerMut.isError
              ? formatApiError(deleteServerMut.error)
              : null
          }
        />
      )}
      {liveModalServer && (
        <ServerDetailModal
          server={liveModalServer}
          onClose={() => setModalServer(null)}
        />
      )}
    </div>
  );
}
