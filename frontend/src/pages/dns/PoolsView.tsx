import { poolDeleteSummary } from "@/lib/pool-delete-copy";
import { Field } from "@/components/ui/field";
import { useState } from "react";
import { humanTime } from "../network/_shared";
import { memberCheckCell } from "@/lib/pool-health";
import { memberFamilyHint } from "@/lib/pool-family";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
  X,
} from "lucide-react";
import {
  dnsApi,
  sitesApi,
  type DNSPool,
  type DNSPoolMember,
  type DNSPoolMemberWrite,
  type DNSPoolWrite,
  type DNSServerGroup,
  type DNSZone,
  type SiteRead,
  formatApiError,
} from "@/lib/api";
import { isAxiosError } from "axios";
import { Modal } from "@/components/ui/modal";
import { ListReadError } from "@/components/ui/list-read-error";
import { FreshRowError } from "@/components/FreshRowError";
import { changedFields, useFreshRow } from "@/hooks/useFreshRow";
import { mergeMemberList } from "@/lib/keyedMerge";
import {
  NEEDS_SUPERADMIN,
  permissionGate,
  usePermissions,
} from "@/hooks/usePermissions";
import { poolHealthCheckFields } from "@/lib/formPayloads";
import { defaultPoolTtl, parseTtlInput, POOL_TTL_BOUNDS } from "@/lib/dnsNames";
import {
  POOL_HC_INTERVAL_BOUNDS,
  POOL_HC_TIMEOUT_BOUNDS,
  secondsFieldError,
} from "@/lib/seconds";
import { FormError } from "@/components/ui/form-error";
import { pollUnlessRefused } from "@/lib/refusal";
import { formatStatusCodes, parseStatusCodes } from "@/lib/statusCodes";

/**
 * Pools view — manages health-checked A / AAAA pools for one zone.
 *
 * Each pool maps a DNS name (e.g. ``www``) to a set of target IPs
 * with health checks. Members render as regular ``DNSRecord`` rows
 * (one per healthy + enabled member) — the operator can toggle a
 * member out manually like a load balancer pool.
 *
 * Caveat (also surfaced in the create modal): DNS is cached
 * client-side, so a member dropping out doesn't take effect until
 * the pool's TTL expires. Default 30s, or 60s where a provider takes no
 * less (#7074). This is **not** a real
 * L4/L7 load balancer; for real LB see the LBMapping roadmap.
 */
export function PoolsView({
  group,
  zone,
}: {
  group: DNSServerGroup;
  zone: DNSZone;
}) {
  // Every pool write takes a superadmin (dns/pool_router.py).
  const poolGate = permissionGate(
    usePermissions().isSuperadmin,
    NEEDS_SUPERADMIN,
  );
  const qc = useQueryClient();
  const [showCreate, setShowCreate] = useState(false);
  // #1784 — the API refuses new pools / members on this driver.
  const technitiumApi = (group.server_drivers ?? []).includes("technitium_api");
  const [editPool, setEditPool] = useState<DNSPool | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<DNSPool | null>(null);

  const {
    data: poolsData,
    isFetching,
    error: poolsError,
  } = useQuery({
    queryKey: ["dns-pools", group.id, zone.id],
    queryFn: () => dnsApi.listPools(group.id, zone.id),
    refetchInterval: pollUnlessRefused(30_000),
  });
  const pools = poolsData ?? [];

  const checkNow = useMutation({
    mutationFn: (poolId: string) => dnsApi.checkPoolNow(poolId),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["dns-pools", group.id, zone.id] }),
  });
  const del = useMutation({
    mutationFn: (poolId: string) => dnsApi.deletePool(poolId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-pools", group.id, zone.id] });
      qc.invalidateQueries({ queryKey: ["dns-records", zone.id] });
      setConfirmDelete(null);
    },
  });

  return (
    <div className="flex h-full flex-col">
      <div className="flex items-center justify-between border-b px-5 py-3">
        <div>
          <h2 className="text-sm font-semibold">Pools (GSLB-lite)</h2>
          <p className="text-xs text-muted-foreground">
            Health-checked A / AAAA targets for one DNS name. Members render as
            regular records that flip in/out of the rendered set on health
            change. Not a real load balancer — clients still cache for{" "}
            <em>ttl</em> seconds.
          </p>
        </div>
        {!technitiumApi && (
          <button
            type="button"
            onClick={() => setShowCreate(true)}
            className="flex items-center gap-1 rounded-md bg-primary px-3 py-1.5 text-xs text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
            {...poolGate}
          >
            <Plus className="h-3 w-3" /> New Pool
          </button>
        )}
      </div>
      {technitiumApi && (
        <p className="border-b bg-amber-500/10 px-5 py-2 text-xs text-amber-800 dark:text-amber-300">
          DNS pools are not supported by the experimental{" "}
          <code>technitium_api</code> driver: a pool&rsquo;s members collapse to
          one record on the Technitium server. Existing pools are listed here,
          but new pools and members are refused.
        </p>
      )}

      <div className="flex-1 overflow-auto">
        {isFetching && pools.length === 0 && (
          <p className="px-5 py-4 text-sm text-muted-foreground">Loading…</p>
        )}
        {/* A refused read (pools take `manage_dns_pools`, a grant apart from
            `dns_zone`) or a failed one says so, not "No pools yet" (#3426). */}
        {pools.length === 0 && !isFetching && poolsError != null && (
          <p className="px-5 py-4 text-sm">
            <ListReadError error={poolsError} what="this zone's pools" />
          </p>
        )}
        {pools.length === 0 && !isFetching && poolsError == null && (
          <div className="flex h-40 flex-col items-center justify-center">
            <p className="text-sm italic text-muted-foreground">
              {technitiumApi ? (
                "No pools."
              ) : (
                <>
                  No pools yet.
                  {!poolGate.disabled && (
                    <>
                      {" "}
                      Click <em>New Pool</em> to create one.
                    </>
                  )}
                </>
              )}
            </p>
          </div>
        )}
        <div className="space-y-3 p-5">
          {pools.map((p) => (
            <PoolCard
              key={p.id}
              pool={p}
              zone={zone}
              onEdit={() => setEditPool(p)}
              onDelete={() => setConfirmDelete(p)}
              onCheckNow={() => checkNow.mutate(p.id)}
            />
          ))}
        </div>
      </div>

      {showCreate && (
        <PoolModal
          group={group}
          zone={zone}
          onClose={() => setShowCreate(false)}
        />
      )}
      {editPool && (
        <PoolModal
          group={group}
          zone={zone}
          pool={editPool}
          onClose={() => setEditPool(null)}
        />
      )}
      {confirmDelete && (
        <ConfirmDelete
          pool={confirmDelete}
          zone={zone}
          onConfirm={() => del.mutate(confirmDelete.id)}
          onClose={() => {
            setConfirmDelete(null);
            del.reset();
          }}
          pending={del.isPending}
          error={del.error ? formatApiError(del.error, "Delete failed") : null}
        />
      )}
    </div>
  );
}

function PoolCard({
  pool,
  zone,
  onEdit,
  onDelete,
  onCheckNow,
}: {
  pool: DNSPool;
  zone: DNSZone;
  onEdit: () => void;
  onDelete: () => void;
  onCheckNow: () => void;
}) {
  // Every pool write takes a superadmin (dns/pool_router.py).
  const poolGate = permissionGate(
    usePermissions().isSuperadmin,
    NEEDS_SUPERADMIN,
  );
  const fqdn =
    pool.record_name === "@"
      ? zone.name.replace(/\.$/, "")
      : `${pool.record_name}.${zone.name.replace(/\.$/, "")}`;
  const counts = pool.members.reduce(
    (acc, m) => {
      const k = (m.last_check_state || "unknown") as keyof typeof acc;
      acc[k] = (acc[k] || 0) + 1;
      return acc;
    },
    { healthy: 0, unhealthy: 0, unknown: 0 } as Record<string, number>,
  );
  const live = pool.members.filter(isLive).length;
  return (
    <div className="rounded-md border bg-card">
      <div className="flex items-start justify-between border-b px-4 py-2.5">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="text-sm font-medium">{pool.name}</span>
            <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
              {fqdn} · {pool.record_type}
            </span>
            {!pool.enabled && (
              <span className="rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                disabled
              </span>
            )}
          </div>
          <p className="mt-0.5 text-xs text-muted-foreground">
            {pool.hc_type === "none"
              ? "No health check — all enabled members rendered"
              : `${pool.hc_type.toUpperCase()} check${pool.hc_target_port ? ` :${pool.hc_target_port}` : pool.hc_type === "https" ? " :443 (default)" : pool.hc_type === "http" ? " :80 (default)" : ""}${pool.hc_path && pool.hc_type !== "tcp" ? ` ${pool.hc_path}` : ""} · every ${pool.hc_interval_seconds}s`}
            {" · "}
            ttl {pool.ttl}s
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span className="text-muted-foreground">
            {live}/{pool.members.length} live
          </span>
          <button
            onClick={onCheckNow}
            className="rounded p-1 text-muted-foreground hover:text-foreground"
            title="Queues a health check of this pool's members at the next dispatcher tick, instead of waiting for the interval."
            aria-label="Check now"
            {...poolGate}
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={onEdit}
            className="rounded p-1 text-muted-foreground hover:text-foreground"
            title="Edit"
            aria-label="Edit"
            {...poolGate}
          >
            <Pencil className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={onDelete}
            className="rounded p-1 text-muted-foreground hover:text-destructive"
            title="Delete"
            aria-label="Delete"
            {...poolGate}
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
      {pool.ttl_warning && (
        <p className="border-b bg-amber-500/10 px-4 py-2 text-xs text-amber-800 dark:text-amber-300">
          {pool.ttl_warning}
        </p>
      )}
      <div className="px-4 py-2">
        {pool.members.length === 0 ? (
          <p className="text-xs italic text-muted-foreground">
            {!poolGate.disabled
              ? "No members — edit the pool to add some."
              : "No members."}
          </p>
        ) : (
          <table className="w-full text-xs">
            <thead>
              <tr className="text-[10px] uppercase tracking-wider text-muted-foreground">
                <th className="text-left">Address</th>
                <th className="text-left">State</th>
                <th className="text-left">Last check</th>
                <th className="text-left">Error</th>
                <th className="text-right">Enabled</th>
              </tr>
            </thead>
            <tbody>
              {pool.members.map((m) => (
                <MemberRow key={m.id} member={m} />
              ))}
            </tbody>
          </table>
        )}
        <div className="mt-2 flex gap-2 text-[10px] text-muted-foreground">
          <span>healthy {counts.healthy}</span>
          <span>·</span>
          <span>unhealthy {counts.unhealthy}</span>
          {counts.unknown > 0 && (
            <>
              <span>·</span>
              <span>unknown {counts.unknown}</span>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// In the DNS: what the pool card counts and Delete Pool says it publishes.
function isLive(m: DNSPoolMember): boolean {
  return (
    m.enabled &&
    m.last_check_state === "healthy" &&
    !m.family_mismatch &&
    !m.publish_error
  );
}

function MemberRow({ member }: { member: DNSPoolMember }) {
  // Every pool write takes a superadmin (dns/pool_router.py).
  const poolGate = permissionGate(
    usePermissions().isSuperadmin,
    NEEDS_SUPERADMIN,
  );
  const qc = useQueryClient();
  const toggle = useMutation({
    mutationFn: () =>
      dnsApi.updatePoolMember(member.id, { enabled: !member.enabled }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["dns-pools"] }),
  });
  const stateIcon =
    member.last_check_state === "healthy" ? (
      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
    ) : member.last_check_state === "unhealthy" ? (
      <AlertCircle className="h-3.5 w-3.5 text-red-500" />
    ) : (
      <Clock className="h-3.5 w-3.5 text-amber-500" />
    );
  const staleCell = memberCheckCell(member);
  const scoped =
    (member.serving_cidrs?.length ?? 0) > 0 || member.site_id != null;
  const scopeTitle = scoped
    ? `Geo-scoped — served only to ${[
        ...(member.serving_cidrs ?? []),
        member.site_id ? "site clients" : "",
      ]
        .filter(Boolean)
        .join(", ")}`
    : "Default target — served to everyone";
  return (
    <tr className="border-t">
      <td className="py-1.5 font-mono">
        <span className="inline-flex items-center gap-1.5">
          {member.address}
          {scoped && (
            <span
              title={scopeTitle}
              className="rounded bg-sky-500/15 px-1 py-0.5 text-[9px] font-medium uppercase tracking-wider text-sky-600 dark:text-sky-400"
            >
              geo
            </span>
          )}
          {member.publish_error && (
            <span
              title={member.publish_error}
              className="rounded bg-red-500/15 px-1 py-0.5 text-[9px] font-medium uppercase tracking-wider text-red-600 dark:text-red-400"
            >
              not published · not served
            </span>
          )}
          {member.family_mismatch && (
            <span
              title={familyMismatchTitle(member.address)}
              className="rounded bg-red-500/15 px-1 py-0.5 text-[9px] font-medium uppercase tracking-wider text-red-600 dark:text-red-400"
            >
              wrong family · not served
            </span>
          )}
        </span>
      </td>
      <td className="py-1.5">
        <div className="flex items-center gap-1.5">
          {stateIcon}
          <span className="capitalize">{member.last_check_state}</span>
        </div>
      </td>
      <td className="py-1.5 text-muted-foreground">
        {staleCell.stale ? (
          <span
            className="inline-flex items-center rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-600"
            title={staleCell.title}
          >
            {staleCell.text}
          </span>
        ) : member.last_check_at ? (
          humanTime(member.last_check_at)
        ) : (
          "—"
        )}
      </td>
      <td
        className={
          "max-w-md truncate py-1.5 " +
          (member.publish_error
            ? "text-red-600 dark:text-red-400"
            : "text-muted-foreground")
        }
        title={member.publish_error ?? member.last_check_error ?? ""}
      >
        {member.publish_error ?? member.last_check_error ?? "—"}
      </td>
      <td className="py-1.5 text-right">
        <button
          type="button"
          onClick={() => toggle.mutate()}
          {...poolGate}
          className={
            "rounded px-2 py-0.5 text-[10px] font-medium " +
            (member.enabled
              ? "bg-emerald-500/15 text-emerald-600"
              : "bg-muted text-muted-foreground")
          }
        >
          {member.enabled ? "enabled" : "disabled"}
        </button>
      </td>
    </tr>
  );
}

/** Why a wrong-family member is out of rotation (#5333). */
function familyMismatchTitle(address: string): string {
  const v6 = address.includes(":");
  return (
    `${address} is ${v6 ? "IPv6" : "IPv4"}, but this pool's record type is ` +
    `${v6 ? "A (IPv4 only)" : "AAAA (IPv6 only)"}, so it is never served. ` +
    "Change the address or remove the member."
  );
}

// ── Pool create / edit modal ──────────────────────────────────────────────

interface MemberDraft {
  id?: string;
  address: string;
  weight: number;
  enabled: boolean;
  // Geo / topology-aware steering scope (issue #530). ``servingCidrs`` is
  // the raw comma/space/newline-separated text the operator types; parsed
  // to a string[] on submit. Empty scope + no site ⇒ default target.
  servingCidrs: string;
  siteId: string | null;
}

/** Parse the free-text CIDR box into a clean list. */
function parseCidrs(raw: string): string[] {
  return raw
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

type PoolModalProps = {
  group: DNSServerGroup;
  zone: DNSZone;
  pool?: DNSPool;
  onClose: () => void;
};

// Edit reads the pool (members included) fresh on open, Save sends only the
// changed pool fields and member changes against that read (#3379), so a
// member added elsewhere since the list loaded is kept; the API applies them
// as one all-or-nothing edit (#5262).
export function PoolModal(props: PoolModalProps) {
  const fresh = useFreshRow(props.pool, () => dnsApi.getPool(props.pool!.id));
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit pool"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <PoolModalForm {...props} pool={fresh.row} />;
}

function PoolModalForm({ group, zone, pool, onClose }: PoolModalProps) {
  const qc = useQueryClient();
  const editing = !!pool;
  const [name, setName] = useState(pool?.name ?? "");
  const [description, setDescription] = useState(pool?.description ?? "");
  const [recordName, setRecordName] = useState(pool?.record_name ?? "");
  const [recordType, setRecordType] = useState<"A" | "AAAA">(
    pool?.record_type ?? "A",
  );
  const startTtl = defaultPoolTtl(group.server_drivers ?? []);
  const [ttlText, setTtlText] = useState(String(pool?.ttl ?? startTtl));
  const [enabled, setEnabled] = useState(pool?.enabled ?? true);
  const [hcType, setHcType] = useState<DNSPoolWrite["hc_type"]>(
    pool?.hc_type ?? "tcp",
  );
  // #4307 — empty means "the check type's default port" (what the API stores
  // as null), so it is never shown as, or saved as, a number the operator did
  // not type. TCP has no default: it needs a port.
  const [hcPort, setHcPort] = useState<number | null>(
    pool?.hc_target_port ?? null,
  );
  const [hcPath, setHcPath] = useState(pool?.hc_path ?? "/");
  const [hcMethod, setHcMethod] = useState(pool?.hc_method ?? "GET");
  const [hcVerifyTls, setHcVerifyTls] = useState(pool?.hc_verify_tls ?? false);
  const [hcCodes, setHcCodes] = useState<string>(
    formatStatusCodes(
      pool?.hc_expected_status_codes ?? DEFAULT_HC_STATUS_CODES,
    ),
  );
  const [hcInterval, setHcInterval] = useState(
    String(pool?.hc_interval_seconds ?? 30),
  );
  const [hcTimeout, setHcTimeout] = useState(
    String(pool?.hc_timeout_seconds ?? 5),
  );
  const [hcUnhealthy, setHcUnhealthy] = useState(
    pool?.hc_unhealthy_threshold ?? 2,
  );
  const [hcHealthy, setHcHealthy] = useState(pool?.hc_healthy_threshold ?? 2);
  const [members, setMembers] = useState<MemberDraft[]>(
    (pool?.members ?? []).map((m) => ({
      id: m.id,
      address: m.address,
      weight: m.weight,
      enabled: m.enabled,
      servingCidrs: (m.serving_cidrs ?? []).join(", "),
      siteId: m.site_id,
    })),
  );
  const [error, setError] = useState<string | null>(null);

  // Sites for the per-member serving-scope picker (issue #530).
  const { data: siteList } = useQuery({
    queryKey: ["sites", "pool-geo-picker"],
    queryFn: () => sitesApi.list({ limit: 500 }),
  });
  const sites: SiteRead[] = siteList?.items ?? [];

  const mut = useMutation({
    mutationFn: async () => {
      // An HTTP(S) check refused unreadable text at submit (#6752); for the
      // other types the box is hidden and the default below stands in.
      const parsedCodes = parseStatusCodes(hcCodes);
      const codes = "codes" in parsedCodes ? parsedCodes.codes : [];
      // #2086 — the ttl was checked at submit; this narrows it for the types.
      const ttl = parseTtlInput(ttlText, POOL_TTL_BOUNDS);
      if (typeof ttl !== "number") throw new Error("invalid pool TTL");
      const body: DNSPoolWrite = {
        name,
        description,
        record_name: recordName || "@",
        record_type: recordType,
        ttl,
        enabled,
        hc_type: hcType,
        hc_path: hcPath,
        hc_method: hcMethod,
        ...poolHealthCheckFields({ hcType, hcPort, hcVerifyTls }, editing),
        hc_expected_status_codes:
          codes.length > 0 ? codes : DEFAULT_HC_STATUS_CODES,
        hc_interval_seconds: Number(hcInterval.trim()),
        hc_timeout_seconds: Number(hcTimeout.trim()),
        hc_unhealthy_threshold: hcUnhealthy,
        hc_healthy_threshold: hcHealthy,
      };
      if (editing) {
        const diff = changedFields(
          {
            name: pool!.name,
            description: pool!.description ?? "",
            record_name: pool!.record_name,
            record_type: pool!.record_type,
            ttl: pool!.ttl,
            enabled: pool!.enabled,
            hc_type: pool!.hc_type,
            hc_target_port: pool!.hc_target_port,
            hc_path: pool!.hc_path,
            hc_method: pool!.hc_method,
            hc_verify_tls: pool!.hc_verify_tls,
            hc_expected_status_codes: pool!.hc_expected_status_codes,
            hc_interval_seconds: pool!.hc_interval_seconds,
            hc_timeout_seconds: pool!.hc_timeout_seconds,
            hc_unhealthy_threshold: pool!.hc_unhealthy_threshold,
            hc_healthy_threshold: pool!.hc_healthy_threshold,
          },
          { ...body },
        );
        // One request, applied all or nothing (#5262): a refused member
        // leaves the pool exactly as it was, so a second Save is safe.
        const existing = new Map(pool!.members.map((m) => [m.id, m]));
        const desired = new Map(
          members.filter((m) => m.id).map((m) => [m.id!, m]),
        );
        const removeIds: string[] = [];
        const updates: Array<{ id: string } & Partial<DNSPoolMemberWrite>> = [];
        for (const [id, m] of existing) {
          if (!desired.has(id)) {
            removeIds.push(id);
            continue;
          }
          const d = desired.get(id)!;
          // Only the member fields the operator changed (#3379), so an
          // edit to one field cannot undo another made elsewhere.
          const fields = changedFields(
            {
              address: m.address,
              enabled: m.enabled,
              weight: m.weight,
              serving_cidrs: m.serving_cidrs ?? [],
              site_id: m.site_id ?? null,
            },
            {
              address: d.address,
              enabled: d.enabled,
              weight: d.weight,
              serving_cidrs: parseCidrs(d.servingCidrs),
              site_id: d.siteId ?? null,
            },
          );
          if (Object.keys(fields).length > 0) updates.push({ id, ...fields });
        }
        const addMembers = members.filter((m) => !m.id);
        // Both lists are sets and the API stores a list as sent, so apply the
        // operator's added and removed entries onto a fresh read rather than
        // sending the list as read at open (#5387).
        if (
          diff.hc_expected_status_codes ||
          updates.some((u) => u.serving_cidrs)
        ) {
          let now: DNSPool | undefined;
          try {
            now = await dnsApi.getPool(pool!.id);
          } catch (e) {
            if (isAxiosError(e) && e.response?.status === 404)
              throw Object.assign(
                new Error(
                  "The pool was not found, and may have been deleted. Nothing was saved.",
                ),
                { cause: e },
              );
            throw Object.assign(
              new Error(
                "Could not re-read the pool to check that nobody else changed its lists, so nothing was saved. Try again.",
              ),
              { cause: e },
            );
          }
          if (!now)
            throw new Error(
              "The pool was not found, and may have been deleted.",
            );
          if (diff.hc_expected_status_codes) {
            const merged = mergeMemberList(
              pool!.hc_expected_status_codes,
              diff.hc_expected_status_codes,
              now.hc_expected_status_codes,
            );
            if (
              JSON.stringify(merged) ===
              JSON.stringify(now.hc_expected_status_codes)
            )
              delete diff.hc_expected_status_codes;
            else diff.hc_expected_status_codes = merged;
          }
          for (const u of [...updates]) {
            if (!u.serving_cidrs) continue;
            const was = existing.get(u.id)!;
            const cur = now.members.find((m) => m.id === u.id);
            if (!cur)
              throw new Error(
                `Member ${was.address} was removed by someone else since this dialog opened. Nothing was saved. Close the dialog and open it again to see the current pool.`,
              );
            const merged = mergeMemberList(
              was.serving_cidrs ?? [],
              u.serving_cidrs,
              cur.serving_cidrs ?? [],
            );
            if (
              JSON.stringify(merged) === JSON.stringify(cur.serving_cidrs ?? [])
            )
              delete u.serving_cidrs;
            else u.serving_cidrs = merged;
            if (Object.keys(u).length === 1)
              updates.splice(updates.indexOf(u), 1);
          }
        }
        // Nothing changed: no request, as before.
        if (
          Object.keys(diff).length === 0 &&
          removeIds.length === 0 &&
          updates.length === 0 &&
          addMembers.length === 0
        )
          return pool!;
        return dnsApi.editPool(pool!.id, {
          pool: diff,
          remove_member_ids: removeIds,
          update_members: updates,
          add_members: addMembers.map((m) => ({
            address: m.address,
            weight: m.weight,
            enabled: m.enabled,
            serving_cidrs: parseCidrs(m.servingCidrs),
            site_id: m.siteId,
          })),
        });
      }
      const created = await dnsApi.createPool(group.id, zone.id, {
        ...body,
        members: members.map((m) => ({
          address: m.address,
          weight: m.weight,
          enabled: m.enabled,
          serving_cidrs: parseCidrs(m.servingCidrs),
          site_id: m.siteId,
        })),
      });
      return created;
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-pools", group.id, zone.id] });
      qc.invalidateQueries({ queryKey: ["dns-records", zone.id] });
      onClose();
    },
    onError: (err: unknown) => {
      setError(formatApiError(err, "Failed to save pool"));
    },
  });

  function addMember() {
    setMembers((prev) => [
      ...prev,
      {
        address: "",
        weight: 1,
        enabled: true,
        servingCidrs: "",
        siteId: null,
      },
    ]);
  }
  function removeMember(idx: number) {
    setMembers((prev) => prev.filter((_, i) => i !== idx));
  }
  function updateMember(idx: number, patch: Partial<MemberDraft>) {
    setMembers((prev) =>
      prev.map((m, i) => (i === idx ? { ...m, ...patch } : m)),
    );
  }

  return (
    <Modal
      title={editing ? `Edit pool: ${pool!.name}` : "New DNS pool"}
      onClose={onClose}
      wide
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setError(null);
          // #2086 — empty is refused, not turned into 30: an edit that
          // cleared the field would otherwise silently save a different TTL.
          const parsed = parseTtlInput(ttlText, POOL_TTL_BOUNDS);
          if (parsed === null || typeof parsed === "string") {
            setError(`TTL ${parsed ?? "is required"}.`);
            return;
          }
          const codesRead = parseStatusCodes(hcCodes);
          const hcError =
            ((hcType === "http" || hcType === "https") && "error" in codesRead
              ? codesRead.error
              : null) ??
            (hcType === "tcp" && !hcPort
              ? "A TCP health check needs a target port."
              : null) ??
            secondsFieldError(
              "Health-check interval",
              hcInterval,
              POOL_HC_INTERVAL_BOUNDS,
            ) ??
            secondsFieldError(
              "Health-check timeout",
              hcTimeout,
              POOL_HC_TIMEOUT_BOUNDS,
            );
          if (hcError) {
            setError(hcError);
            return;
          }
          mut.mutate();
        }}
        className="space-y-4"
      >
        <div className="rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-[11px] text-amber-700 dark:text-amber-400">
          <strong>Heads up:</strong> DNS is cached client-side. A member
          dropping out doesn&apos;t take effect until the pool&apos;s TTL
          expires. Use a short TTL (default {startTtl}s). This is <em>not</em> a
          real load balancer — see the LBMapping roadmap entry for that.
        </div>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Name" hint="Operator-facing label.">
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              className={inputCls}
            />
          </Field>
          <Field
            label="Record name"
            hint="Relative to the zone (e.g. www, api, @)."
          >
            <input
              required
              value={recordName}
              onChange={(e) => setRecordName(e.target.value)}
              className={inputCls}
              placeholder="www"
            />
          </Field>
          <Field
            label="Record type"
            hint={
              editing
                ? "Fixed once the pool exists: create a new pool for the other family."
                : undefined
            }
          >
            <select
              value={recordType}
              onChange={(e) => setRecordType(e.target.value as "A" | "AAAA")}
              disabled={editing}
              className={inputCls}
            >
              <option value="A">A (IPv4)</option>
              <option value="AAAA">AAAA (IPv6)</option>
            </select>
          </Field>
          <Field
            label="TTL (seconds)"
            hint={
              startTtl > 30
                ? "This group's DNS provider takes 60 or more (Cloudflare takes 30 on Enterprise zones only)."
                : undefined
            }
          >
            <input
              type="text"
              inputMode="numeric"
              value={ttlText}
              onChange={(e) => setTtlText(e.target.value)}
              className={inputCls}
            />
          </Field>
        </div>
        <Field label="Description">
          <input
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className={inputCls}
          />
        </Field>
        <label className="flex items-center gap-2 text-xs">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          Enabled (when off, no checks run + no records rendered)
        </label>

        <fieldset className="rounded-md border p-3">
          <legend className="px-1 text-xs font-medium text-muted-foreground">
            Health check
          </legend>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Type">
              <select
                value={hcType}
                onChange={(e) =>
                  setHcType(e.target.value as DNSPoolWrite["hc_type"])
                }
                className={inputCls}
              >
                <option value="tcp">TCP connect</option>
                <option value="http">HTTP</option>
                <option value="https">HTTPS</option>
                <option value="icmp">ICMP echo (ping)</option>
                <option value="none">None (always healthy)</option>
              </select>
            </Field>
            {hcType !== "none" && hcType !== "icmp" && (
              <Field label="Target port">
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={hcPort ?? ""}
                  placeholder={
                    hcType === "https"
                      ? "443 (HTTPS default)"
                      : hcType === "http"
                        ? "80 (HTTP default)"
                        : "required"
                  }
                  onChange={(e) =>
                    setHcPort(parseInt(e.target.value, 10) || null)
                  }
                  className={inputCls}
                />
              </Field>
            )}
            {(hcType === "http" || hcType === "https") && (
              <>
                <Field label="Method">
                  <select
                    value={hcMethod}
                    onChange={(e) => setHcMethod(e.target.value)}
                    className={inputCls}
                  >
                    <option>GET</option>
                    <option>HEAD</option>
                    <option>POST</option>
                  </select>
                </Field>
                <Field label="Path">
                  <input
                    value={hcPath}
                    onChange={(e) => setHcPath(e.target.value)}
                    className={inputCls}
                    placeholder="/"
                  />
                </Field>
                <Field
                  label="Expected status codes"
                  hint="Comma-separated codes, ranges (200-299) or classes (2xx). Empty means 2xx + common 3xx."
                >
                  <input
                    value={hcCodes}
                    onChange={(e) => setHcCodes(e.target.value)}
                    className={inputCls}
                    placeholder="200,204,301,302"
                  />
                </Field>
              </>
            )}
            {hcType === "https" && (
              <div className="col-span-2 rounded-md border bg-muted/30 p-3 text-xs">
                <label className="flex cursor-pointer items-start gap-2">
                  <input
                    type="checkbox"
                    checked={hcVerifyTls}
                    onChange={(e) => setHcVerifyTls(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    <span className="font-medium">
                      Validate TLS certificate
                    </span>
                    <span className="block text-[11px] text-muted-foreground">
                      When on, the check fails fast if the cert is self-signed,
                      expired, or the hostname doesn&apos;t match — useful for
                      public-facing targets where a bad cert should itself be a
                      signal. Default <strong>off</strong> because internal pool
                      members commonly ship self-signed certs.
                    </span>
                  </span>
                </label>
              </div>
            )}
            <Field label="Interval (seconds)">
              <input
                type="number"
                min={10}
                max={3600}
                value={hcInterval}
                onChange={(e) => setHcInterval(e.target.value)}
                className={inputCls}
              />
            </Field>
            <Field label="Timeout (seconds)">
              <input
                type="number"
                min={1}
                max={60}
                value={hcTimeout}
                onChange={(e) => setHcTimeout(e.target.value)}
                className={inputCls}
              />
            </Field>
            <Field
              label="Unhealthy threshold"
              hint="Consecutive failed checks before flipping to unhealthy."
            >
              <input
                type="number"
                min={1}
                max={20}
                value={hcUnhealthy}
                onChange={(e) =>
                  setHcUnhealthy(parseInt(e.target.value, 10) || 2)
                }
                className={inputCls}
              />
            </Field>
            <Field
              label="Healthy threshold"
              hint="Consecutive successful checks before flipping back to healthy."
            >
              <input
                type="number"
                min={1}
                max={20}
                value={hcHealthy}
                onChange={(e) =>
                  setHcHealthy(parseInt(e.target.value, 10) || 2)
                }
                className={inputCls}
              />
            </Field>
          </div>
        </fieldset>

        <fieldset className="rounded-md border p-3">
          <legend className="px-1 text-xs font-medium text-muted-foreground">
            Members
          </legend>
          <p className="mb-2 text-[11px] text-muted-foreground">
            Leave <em>Serving scope</em> empty for a default target (served to
            everyone). Set client CIDRs and/or a Site to steer that member only
            to clients whose resolver source IP matches — a geo view. Clients
            matching no scope get just the default members.{" "}
            <span className="text-amber-600 dark:text-amber-400">
              Steering keys on the resolver source IP (not the end client) and
              is subject to the pool TTL cache window.
            </span>
          </p>
          {members.length === 0 && (
            <p className="text-xs italic text-muted-foreground">
              No members. Add at least one.
            </p>
          )}
          <div className="space-y-3">
            {members.map((m, idx) => (
              <div key={idx} className="rounded-md border bg-muted/20 p-2">
                <div className="flex items-center gap-2">
                  <input
                    required
                    value={m.address}
                    onChange={(e) =>
                      updateMember(idx, { address: e.target.value })
                    }
                    className={inputCls + " font-mono"}
                    placeholder={
                      recordType === "AAAA" ? "2001:db8::1" : "10.0.0.10"
                    }
                  />
                  {/* Weight is advisory today — the basic A/AAAA
                      rrset rendering doesn't honour it. Hidden from
                      the form until weighted-record-set support
                      actually lands; the value is still shipped at
                      its default ``1`` so the field is round-trip
                      safe and re-surfacing the input later doesn't
                      break existing rows. */}
                  <label className="flex items-center gap-1 text-xs">
                    <input
                      type="checkbox"
                      checked={m.enabled}
                      onChange={(e) =>
                        updateMember(idx, { enabled: e.target.checked })
                      }
                    />
                    enabled
                  </label>
                  <button
                    type="button"
                    onClick={() => removeMember(idx)}
                    className="rounded p-1 text-muted-foreground hover:text-destructive"
                    title="Remove"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
                {memberFamilyHint(m.address, recordType) && (
                  <p className="mt-1 text-[11px] text-destructive">
                    {memberFamilyHint(m.address, recordType)}
                  </p>
                )}
                <div className="mt-2 grid grid-cols-2 gap-2">
                  <div className="space-y-1">
                    <label
                      htmlFor={`pool-member-cidrs-${idx}`}
                      className="block text-[10px] font-medium uppercase tracking-wider text-muted-foreground"
                    >
                      Serving scope — client CIDRs
                    </label>
                    <input
                      id={`pool-member-cidrs-${idx}`}
                      value={m.servingCidrs}
                      onChange={(e) =>
                        updateMember(idx, { servingCidrs: e.target.value })
                      }
                      className={inputCls + " font-mono text-xs"}
                      placeholder="e.g. 203.0.113.0/24, 10.1.0.0/16"
                    />
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor={`pool-member-site-${idx}`}
                      className="block text-[10px] font-medium uppercase tracking-wider text-muted-foreground"
                    >
                      Serving scope — Site
                    </label>
                    <select
                      id={`pool-member-site-${idx}`}
                      value={m.siteId ?? ""}
                      onChange={(e) =>
                        updateMember(idx, {
                          siteId: e.target.value || null,
                        })
                      }
                      className={inputCls + " text-xs"}
                    >
                      <option value="">— none (default) —</option>
                      {sites.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name}
                          {s.code ? ` (${s.code})` : ""}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              </div>
            ))}
          </div>
          <button
            type="button"
            onClick={addMember}
            className="mt-2 flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent"
          >
            <Plus className="h-3 w-3" /> Add member
          </button>
        </fieldset>

        {error && (
          <FormError className="rounded border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs text-destructive">
            {error}
          </FormError>
        )}
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={mut.isPending}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mut.isPending ? "Saving…" : editing ? "Save" : "Create"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function ConfirmDelete({
  pool,
  zone,
  onConfirm,
  onClose,
  pending,
  error,
}: {
  pool: DNSPool;
  zone: DNSZone;
  onConfirm: () => void;
  onClose: () => void;
  pending: boolean;
  error?: string | null;
}) {
  const fqdn =
    pool.record_name === "@"
      ? zone.name.replace(/\.$/, "")
      : `${pool.record_name}.${zone.name.replace(/\.$/, "")}`;
  return (
    <Modal title={`Delete pool: ${pool.name}`} onClose={onClose}>
      <p className="text-sm text-muted-foreground">
        {poolDeleteSummary({
          name: pool.name,
          fqdn,
          recordType: pool.record_type,
          poolEnabled: pool.enabled,
          memberCount: pool.members.length,
          publishedCount: pool.enabled ? pool.members.filter(isLive).length : 0,
        })}
      </p>
      <FormError className="mt-2 text-sm">{error}</FormError>
      <div className="mt-4 flex justify-end gap-2">
        <button
          type="button"
          onClick={onClose}
          className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
        >
          Cancel
        </button>
        <button
          type="button"
          onClick={onConfirm}
          disabled={pending}
          className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
        >
          {pending ? "Deleting…" : "Delete"}
        </button>
      </div>
    </Modal>
  );
}

// ── Local UI helpers (kept inline to avoid expanding the shared bundle) ──

// The API's own default for a pool that names no codes (PoolWrite /
// DNSPool.hc_expected_status_codes). A new pool's box opens holding it, so what
// the dialog shows is what Save stores (#5951).
const DEFAULT_HC_STATUS_CODES = [200, 201, 202, 204, 301, 302, 304];

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";
