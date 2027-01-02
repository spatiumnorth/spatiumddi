import { ListReadError } from "@/components/ui/list-read-error";
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronDown,
  ChevronRight,
  Lightbulb,
  Pencil,
  Plus,
  Server,
  Trash2,
} from "lucide-react";
import {
  dhcpApi,
  formatApiError,
  type DHCPPool,
  type DHCPPoolExpansionSuggestion,
  type DHCPScope,
} from "@/lib/api";
import { zebraBodyCls } from "@/lib/utils";
import { FormError } from "@/components/ui/form-error";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";
import { useTenantRefusal } from "@/hooks/useTenantUser";
import {
  APPROVAL_QUEUED_MESSAGE,
  CHANGE_REQUEST_QUERY_KEY,
  handleApprovalQueued,
} from "@/lib/approvalQueue";
import { CreateScopeModal } from "./CreateScopeModal";
import { CreatePoolModal } from "./CreatePoolModal";
import { DeleteConfirmModal, isGone, Modal, V6NoHaTag } from "./_shared";
import { scopeDeleteCopy } from "@/lib/dhcp-scope-delete";
import { v6ScopeLacksHa } from "@/lib/dhcpHa";
import { ScopeServingStrip } from "./WindowsFailoverPanel";
import { useGroupFailover } from "./windowsFailover";

// #1155 — the scope and pool writes, each on the check the server makes:
// the DHCP scope and pool routers map POST / PUT to write and DELETE to
// delete, on ``dhcp_scope`` and ``dhcp_pool``. A control the caller's grants
// will not pass stays in place, disabled, with the reason as its tooltip.
const NEEDS_SCOPE_WRITE = "Requires write permission on DHCP scopes";
const NEEDS_SCOPE_DELETE = "Requires delete permission on DHCP scopes";
const NEEDS_POOL_WRITE = "Requires write permission on DHCP pools";
const NEEDS_POOL_DELETE = "Requires delete permission on DHCP pools";

// #4489 — read-only candidates for a nearly-full pool. Choosing one opens the
// ordinary pool dialog pre-filled; nothing changes until the operator saves.
function SuggestRangeModal({
  pool,
  scope,
  onClose,
}: {
  pool: DHCPPool;
  scope: DHCPScope;
  onClose: () => void;
}) {
  const [picked, setPicked] = useState<DHCPPoolExpansionSuggestion | null>(
    null,
  );
  const { data, isLoading, error } = useQuery({
    queryKey: ["dhcp-pool-expansion", pool.id],
    queryFn: () => dhcpApi.poolExpansionSuggestions(pool.id),
  });
  if (picked) {
    const extend = picked.kind !== "separate";
    return (
      <CreatePoolModal
        pool={extend ? pool : undefined}
        scope={scope}
        // Extending moves one end only (#5689): the other end is left to the
        // pool Edit Pool reads at open, since the suggestion's copy of it is
        // as old as the suggestion.
        prefill={
          !extend
            ? { start_ip: picked.start_ip, end_ip: picked.end_ip }
            : picked.kind === "extends_after"
              ? { end_ip: picked.resulting_end! }
              : { start_ip: picked.resulting_start! }
        }
        onClose={onClose}
      />
    );
  }
  const label = (s: DHCPPoolExpansionSuggestion) =>
    s.kind === "extends_after"
      ? "Extend upward"
      : s.kind === "extends_before"
        ? "Extend downward"
        : "Add as a new pool";
  return (
    <Modal title="Suggest a range" onClose={onClose}>
      <div className="space-y-2 text-sm">
        {isLoading && <p className="text-muted-foreground">Looking…</p>}
        {error && (
          <FormError className="text-sm">
            {formatApiError(error, "Could not compute suggestions")}
          </FormError>
        )}
        {data && data.suggestions.length === 0 && (
          <p className="text-muted-foreground">
            No free addresses are left in {data.subnet} outside allocations,
            reservations and other pools.
          </p>
        )}
        {data?.suggestions.map((s) => (
          <button
            key={`${s.start_ip}-${s.end_ip}`}
            type="button"
            onClick={() => setPicked(s)}
            className="flex w-full items-center justify-between rounded-md border px-3 py-2 text-left hover:bg-muted/40"
          >
            <span>
              <span className="font-mono text-xs">
                {s.start_ip} – {s.end_ip}
              </span>
              <span className="ml-2 text-xs text-muted-foreground">
                {s.size} address{s.size !== 1 ? "es" : ""}
                {s.seen_answering_count > 0
                  ? ` · ${s.seen_answering_count} seen answering`
                  : ""}
              </span>
            </span>
            <span className="text-xs">{label(s)}</span>
          </button>
        ))}
        <p className="text-xs text-muted-foreground">
          Choosing a range opens the pool form pre-filled; nothing is applied
          until you save.
        </p>
      </div>
    </Modal>
  );
}

function PoolRow({
  pool,
  scope,
  hasOtherDynamic,
}: {
  pool: DHCPPool;
  scope: DHCPScope;
  hasOtherDynamic: boolean;
}) {
  const qc = useQueryClient();
  const perms = usePermissions();
  const [edit, setEdit] = useState(false);
  const [suggest, setSuggest] = useState(false);
  const [del, setDel] = useState(false);
  // #7385 — what Windows does without a dynamic pool is said before the delete.
  const { data: failover } = useGroupFailover(scope.group_id);
  const lastWindowsPool =
    pool.pool_type === "dynamic" &&
    scope.address_family !== "ipv6" &&
    !hasOtherDynamic &&
    (failover?.members.length ?? 0) > 0;
  const mut = useMutation({
    mutationFn: () => dhcpApi.deletePool(scope.id, pool.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dhcp-pools", scope.id] });
      setDel(false);
    },
    onError: (e) => {
      if (isGone(e))
        qc.invalidateQueries({ queryKey: ["dhcp-pools", scope.id] });
    },
  });
  return (
    <tr className="border-b last:border-0 text-sm">
      <td className="px-3 py-1.5">{pool.name || "—"}</td>
      <td className="px-3 py-1.5 font-mono text-xs">{pool.start_ip}</td>
      <td className="px-3 py-1.5 font-mono text-xs">{pool.end_ip}</td>
      <td className="px-3 py-1.5">
        <span className="rounded-full bg-muted px-2 py-0.5 text-xs">
          {pool.pool_type}
        </span>
      </td>
      <td className="px-3 py-1.5 text-right">
        {pool.pool_type === "dynamic" && scope.address_family !== "ipv6" && (
          <button
            onClick={() => setSuggest(true)}
            className="rounded p-1 text-muted-foreground hover:text-foreground disabled:opacity-40"
            title="Suggest a range to extend or add to this pool"
            aria-label="Suggest a range"
            {...permissionGate(
              perms.can("write", "dhcp_pool"),
              NEEDS_POOL_WRITE,
            )}
          >
            <Lightbulb className="h-3.5 w-3.5" />
          </button>
        )}
        <button
          onClick={() => setEdit(true)}
          className="rounded p-1 text-muted-foreground hover:text-foreground disabled:opacity-40"
          title="Edit pool"
          aria-label="Edit pool"
          {...permissionGate(perms.can("write", "dhcp_pool"), NEEDS_POOL_WRITE)}
        >
          <Pencil className="h-3.5 w-3.5" />
        </button>
        <button
          onClick={() => setDel(true)}
          className="rounded p-1 text-muted-foreground hover:text-destructive disabled:opacity-40"
          title="Delete pool"
          aria-label="Delete pool"
          {...permissionGate(
            perms.can("delete", "dhcp_pool"),
            NEEDS_POOL_DELETE,
          )}
        >
          <Trash2 className="h-3.5 w-3.5" />
        </button>
      </td>
      {edit && (
        <CreatePoolModal
          pool={pool}
          scope={scope}
          onClose={() => setEdit(false)}
        />
      )}
      {suggest && (
        <SuggestRangeModal
          pool={pool}
          scope={scope}
          onClose={() => setSuggest(false)}
        />
      )}
      {del && (
        <DeleteConfirmModal
          title="Delete Pool"
          description={
            `Delete pool ${pool.start_ip} – ${pool.end_ip}?` +
            (lastWindowsPool
              ? " This is the scope's last dynamic pool: Windows will then hand out no address from it, except to devices with a reservation."
              : "")
          }
          onConfirm={() => mut.mutate()}
          onClose={() => {
            mut.reset();
            setDel(false);
          }}
          isPending={mut.isPending}
          error={
            mut.isError ? formatApiError(mut.error, "Delete failed") : null
          }
        />
      )}
    </tr>
  );
}

function ScopeCard({ scope }: { scope: DHCPScope }) {
  const qc = useQueryClient();
  const perms = usePermissions();
  const canWriteScope = perms.can("write", "dhcp_scope");
  const [showPools, setShowPools] = useState(true);
  const [showAddPool, setShowAddPool] = useState(false);
  const [editScope, setEditScope] = useState(false);
  const [deleteScope, setDeleteScope] = useState(false);
  const { data: deletePreview } = useQuery({
    queryKey: ["dhcp-scope-delete-preview", scope.id],
    queryFn: () => dhcpApi.previewDeleteScope(scope.id),
    enabled: deleteScope,
  });
  const [deleteNotice, setDeleteNotice] = useState<string | null>(null);

  // #4637 — the Auditor and Compliance Editor read scopes but not pools, so
  // a refused read is told, not drawn as "0 pools".
  const {
    data: poolsData,
    error: poolsError,
    isSuccess: poolsRead,
  } = useQuery({
    queryKey: ["dhcp-pools", scope.id],
    queryFn: () => dhcpApi.listPools(scope.id),
  });
  const pools = poolsData ?? [];
  // #2446 — the delete takes the scope's reservations too; count them.
  const { data: statics = [] } = useQuery({
    queryKey: ["dhcp-statics", scope.id],
    queryFn: () => dhcpApi.listStatics(scope.id),
  });
  // #1238 — HA is DHCPv4 only; flag a v6 scope on a multi-Kea group.
  const { data: groups = [] } = useQuery({
    queryKey: ["dhcp-groups"],
    queryFn: dhcpApi.listGroups,
  });
  const group = groups.find((g) => g.id === scope.group_id);

  const toggleEnabled = useMutation({
    mutationFn: (enabled: boolean) =>
      dhcpApi.updateScope(scope.id, { enabled }),
    onSuccess: () => {
      qc.invalidateQueries({
        queryKey: ["dhcp-scopes-subnet", scope.subnet_id],
      });
    },
  });

  const delMut = useMutation({
    mutationFn: () => dhcpApi.deleteScope(scope.id),
    onSuccess: (resp) => {
      // Two-person approval (#62): a covered delete returns 202 with a
      // queued change-request instead of deleting. Surface the message,
      // refresh the approval queue, and leave the scope in place.
      if (handleApprovalQueued(resp)) {
        setDeleteNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      qc.invalidateQueries({
        queryKey: ["dhcp-scopes-subnet", scope.subnet_id],
      });
      setDeleteScope(false);
    },
    onError: (e) => {
      if (isGone(e))
        qc.invalidateQueries({
          queryKey: ["dhcp-scopes-subnet", scope.subnet_id],
        });
    },
  });

  return (
    <div className="rounded-lg border bg-card">
      <div className="flex items-center justify-between border-b px-4 py-3">
        <div className="flex items-center gap-3 min-w-0">
          <Server className="h-4 w-4 text-muted-foreground flex-shrink-0" />
          <div className="min-w-0">
            <div className="flex min-w-0 items-center gap-2">
              <p className="text-sm font-semibold truncate">
                {scope.name || `Scope ${scope.id.slice(0, 8)}`}
              </p>
              {group && v6ScopeLacksHa(scope, group) && (
                <V6NoHaTag keaMemberCount={group.kea_member_count} />
              )}
            </div>
            <p className="text-xs text-muted-foreground">
              Lease {scope.lease_time}s
              {poolsRead &&
                ` · ${pools.length} pool${pools.length !== 1 ? "s" : ""}`}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-1.5 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={scope.enabled}
              onChange={(e) => toggleEnabled.mutate(e.target.checked)}
              {...permissionGate(canWriteScope, NEEDS_SCOPE_WRITE)}
            />
            {scope.enabled ? "Enabled" : "Disabled"}
          </label>
          <button
            onClick={() => setEditScope(true)}
            className="rounded p-1 text-muted-foreground hover:text-foreground disabled:opacity-40"
            title="Edit scope"
            aria-label="Edit scope"
            {...permissionGate(canWriteScope, NEEDS_SCOPE_WRITE)}
          >
            <Pencil className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={() => setDeleteScope(true)}
            className="rounded p-1 text-muted-foreground hover:text-destructive disabled:opacity-40"
            title="Delete scope"
            aria-label="Delete scope"
            {...permissionGate(
              perms.can("delete", "dhcp_scope"),
              NEEDS_SCOPE_DELETE,
            )}
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* #1110 — renders nothing when the scope's group has no Windows members. */}
      <ScopeServingStrip scopeId={scope.id} />

      <div>
        <div className="flex items-center justify-between px-4 py-2 border-b bg-muted/30">
          <button
            onClick={() => setShowPools((v) => !v)}
            className="flex items-center gap-1 text-xs font-semibold"
          >
            {showPools ? (
              <ChevronDown className="h-3.5 w-3.5" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5" />
            )}
            Pools{poolsRead && ` (${pools.length})`}
          </button>
          <button
            onClick={() => setShowAddPool(true)}
            className="flex items-center gap-1 text-xs text-primary hover:underline disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:no-underline"
            {...permissionGate(
              perms.can("write", "dhcp_pool"),
              NEEDS_POOL_WRITE,
            )}
          >
            <Plus className="h-3 w-3" /> Add Pool
          </button>
        </div>
        {showPools && poolsError && (
          <p className="px-4 py-2 text-xs">
            <ListReadError error={poolsError} what="this scope's pools" />
          </p>
        )}
        {showPools && pools.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[560px]">
              <thead>
                <tr className="border-b bg-muted/20 text-xs">
                  <th className="px-3 py-1.5 text-left font-medium">Name</th>
                  <th className="px-3 py-1.5 text-left font-medium">Start</th>
                  <th className="px-3 py-1.5 text-left font-medium">End</th>
                  <th className="px-3 py-1.5 text-left font-medium">Type</th>
                  <th className="px-3 py-1.5"></th>
                </tr>
              </thead>
              <tbody className={zebraBodyCls}>
                {pools.map((p) => (
                  <PoolRow
                    key={p.id}
                    pool={p}
                    scope={scope}
                    hasOtherDynamic={pools.some(
                      (o) => o.id !== p.id && o.pool_type === "dynamic",
                    )}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showAddPool && (
        <CreatePoolModal scope={scope} onClose={() => setShowAddPool(false)} />
      )}
      {editScope && (
        <CreateScopeModal scope={scope} onClose={() => setEditScope(false)} />
      )}
      {deleteScope && (
        <DeleteConfirmModal
          title="Delete DHCP Scope"
          {...scopeDeleteCopy(
            scope.name || scope.id.slice(0, 8),
            pools.length,
            statics.length,
            deletePreview?.alias_count,
          )}
          onConfirm={() => delMut.mutate()}
          onClose={() => {
            setDeleteScope(false);
            setDeleteNotice(null);
            delMut.reset();
          }}
          isPending={delMut.isPending}
          error={
            delMut.isError
              ? formatApiError(delMut.error, "Delete failed")
              : null
          }
          notice={deleteNotice}
        />
      )}
    </div>
  );
}

/**
 * Panel shown inside the IPAM SubnetDetail "DHCP" tab. Lists all DHCP scopes
 * defined against the given subnet, lets the user create a new scope, and
 * exposes inline pool management per scope. Static assignments are NOT managed
 * here — they are created from the IPAM "Allocate IP" modal (status
 * `static_dhcp` + scope + MAC) and viewed read-only on the DHCP server group's
 * "Static Assignments" tab.
 */
export function DHCPSubnetPanel({ subnetId }: { subnetId: string }) {
  const [showCreate, setShowCreate] = useState(false);
  const perms = usePermissions();
  // Every /dhcp route refuses a tenant user, whatever their roles (#5977).
  const tenantRefusal = useTenantRefusal();
  const {
    data: scopes = [],
    isLoading,
    error,
  } = useQuery({
    queryKey: ["dhcp-scopes-subnet", subnetId],
    queryFn: () => dhcpApi.listScopesBySubnet(subnetId),
  });

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold">DHCP Scopes</h2>
          <p className="text-xs text-muted-foreground mt-0.5">
            Scopes belong to the server group — every Kea server in the group
            serves them (one scope per subnet per group). Windows DHCP servers
            share a scope only through a failover relationship.
          </p>
        </div>
        <button
          onClick={() => setShowCreate(true)}
          className="flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
          {...permissionGate(
            !tenantRefusal && perms.can("write", "dhcp_scope"),
            tenantRefusal ?? NEEDS_SCOPE_WRITE,
          )}
        >
          <Plus className="h-3.5 w-3.5" /> Create Scope
        </button>
      </div>

      {isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}

      {!isLoading && error && (
        <p className="text-sm">
          <ListReadError error={error} what="this subnet's DHCP scopes" />
        </p>
      )}

      {!isLoading && !error && scopes.length === 0 && (
        <div className="rounded-lg border border-dashed p-10 text-center">
          <Server className="mx-auto mb-3 h-10 w-10 text-muted-foreground/30" />
          <p className="text-sm font-medium">No DHCP scopes on this subnet</p>
          <p className="mt-1 text-xs text-muted-foreground">
            {perms.can("write", "dhcp_scope")
              ? "Create a scope to start serving leases from a DHCP server."
              : "Scopes serve leases from a DHCP server."}
          </p>
        </div>
      )}

      <div className="space-y-4">
        {scopes.map((s) => (
          <ScopeCard key={s.id} scope={s} />
        ))}
      </div>

      {showCreate && (
        <CreateScopeModal
          subnetId={subnetId}
          onClose={() => setShowCreate(false)}
        />
      )}
    </div>
  );
}
