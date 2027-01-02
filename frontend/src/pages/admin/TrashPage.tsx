import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronLeft,
  ChevronRight,
  RotateCcw,
  Search,
  Trash2,
} from "lucide-react";
import {
  formatApiError,
  trashApi,
  type TrashEntry,
  type TrashEntryType,
} from "@/lib/api";
import { cn, zebraBodyCls } from "@/lib/utils";
import { Modal } from "@/components/ui/modal";
import { cascadeList } from "@/lib/delete-cascade";
import { invalidateAfterTrashChange } from "@/lib/trash-invalidate";
import { ListReadError } from "@/components/ui/list-read-error";
import {
  APPROVAL_QUEUED_MESSAGE,
  CHANGE_REQUEST_QUERY_KEY,
  handleApprovalQueued,
} from "@/lib/approvalQueue";

const TYPE_LABELS: Record<TrashEntryType, string> = {
  ip_space: "IP Space",
  ip_block: "IP Block",
  subnet: "Subnet",
  dns_zone: "DNS Zone",
  dns_record: "DNS Record",
  dhcp_scope: "DHCP Scope",
  customer: "Customer",
  overlay_network: "Overlay",
  network_service: "Service",
};

const TYPE_BADGE: Record<TrashEntryType, string> = {
  ip_space: "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300",
  ip_block: "bg-blue-500/15 text-blue-700 dark:text-blue-300",
  subnet: "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300",
  dns_zone: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
  dns_record: "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  dhcp_scope: "bg-amber-500/15 text-amber-700 dark:text-amber-300",
  customer: "bg-violet-500/15 text-violet-700 dark:text-violet-300",
  overlay_network: "bg-fuchsia-500/15 text-fuchsia-700 dark:text-fuchsia-300",
  network_service: "bg-rose-500/15 text-rose-700 dark:text-rose-300",
};

const PAGE_SIZE = 100;

function formatTs(ts: string) {
  try {
    return new Date(ts).toLocaleString();
  } catch {
    return ts;
  }
}

function ConfirmRestoreModal({
  entry,
  onClose,
}: {
  entry: TrashEntry;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  // Set after a 409: the batch holds rows that clash with live ones. The
  // operator can then restore the others and leave the clashing rows behind.
  //
  // Only offered when the SERVER says it will accept it (#1960). A bulk record
  // delete (#963) stamps N independent siblings under one id, so leaving one
  // behind is sound; every other batch is a cascade (a zone AND its records,
  // a scope AND its pools) where a partial restore can bring a child back
  // without its parent, and the server refuses it with a 422. A record row of a
  // deleted zone's batch is a dns_record too, so the clicked row's type cannot
  // tell the two apart: the 409 carries `skip_conflicts_allowed` instead.
  const [canSkipConflicts, setCanSkipConflicts] = useState(false);
  // Set after a restore that left rows behind (a "Restore the others" run, or
  // a held-back record): the dialog says which and why instead of closing on a
  // 200 that restored less than the operator asked for (#3187).
  const [leftBehind, setLeftBehind] = useState<string[] | null>(null);
  // Set after a 409 whose clash is a parent still in the Trash (#1957): the
  // server names that parent's Trash row, so the dialog can restore it and then
  // this row in one click instead of sending the operator to find it (it may
  // well be on another page of the list).
  const [blocker, setBlocker] = useState<{
    type: TrashEntryType;
    id: string;
    display: string;
  } | null>(null);

  // What a "Restore {parent} first" left in the Trash (#3505): a parent's own
  // restore can hold rows back exactly as this row's can (#3188), and its
  // answer is otherwise never read. Shown as soon as it lands and kept for the
  // life of the dialog, so a retry of this row that fails, or that is refused
  // by a further trashed ancestor, still says it, while leaving the retry
  // buttons in place. Several parents restored in turn accumulate. The ref is
  // what the retry's callbacks read, since they were bound before the state
  // update re-rendered; the dialog unmounts on close, which resets both.
  const [parentLeft, setParentLeft] = useState<string[]>([]);
  const parentLeftRef = useRef<string[]>([]);
  // What a restore did differently from the delete it undoes, without leaving
  // a row behind (a reservation published in the subnet's zone because its own
  // zone is gone, #5215): the server answers it as `warnings`. Kept the same
  // way as the parent's leftovers, and read from a parent's restore too.
  const [notes, setNotes] = useState<string[]>([]);
  const notesRef = useRef<string[]>([]);

  const invalidate = () => {
    invalidateAfterTrashChange(qc);
  };

  const showError = (err: unknown) => {
    const detail = (err as { response?: { data?: { detail?: unknown } } })
      ?.response?.data?.detail;
    setBlocker(null);
    setCanSkipConflicts(false);
    if (detail && typeof detail === "object" && "conflicts" in detail) {
      const conflicts = (
        detail as {
          conflicts: Array<{
            display: string;
            reason: string;
            parent_type?: TrashEntryType | null;
            parent_id?: string | null;
            parent_display?: string | null;
          }>;
        }
      ).conflicts;
      const allowed = (detail as { skip_conflicts_allowed?: boolean })
        .skip_conflicts_allowed;
      setError(
        `Cannot restore: ${conflicts
          .map((c) => `${c.display} — ${c.reason}`)
          .join("; ")}`,
      );
      setCanSkipConflicts(
        allowed === true && entry.batch_size > conflicts.length,
      );
      const withParent = conflicts.find((c) => c.parent_type && c.parent_id);
      if (withParent?.parent_type && withParent.parent_id) {
        setBlocker({
          type: withParent.parent_type,
          id: withParent.parent_id,
          display: withParent.parent_display ?? withParent.parent_id,
        });
      }
    } else if (typeof detail === "string") {
      setError(detail);
    } else {
      setError("Restore failed");
    }
    // A refusal can mean the row is gone (404) or part of its batch is (409):
    // show the Trash as it is now (#7488).
    invalidate();
  };

  const mut = useMutation({
    mutationFn: (skipConflicts: boolean) =>
      trashApi.restore(entry.type, entry.id, { skipConflicts }),
    onSuccess: (res) => {
      invalidate();
      const left = [...(res.skipped ?? []), ...(res.held_back ?? [])];
      if (
        left.length === 0 &&
        parentLeftRef.current.length === 0 &&
        (res.warnings ?? []).length === 0 &&
        notesRef.current.length === 0
      ) {
        // A 200 that brought nothing back is not a restore (#7488).
        if (res.restored === 0) {
          setError(
            "Nothing was restored: the row is no longer in the Trash. It may have been restored or permanently deleted meanwhile.",
          );
          return;
        }
        onClose();
        return;
      }
      notesRef.current = [...notesRef.current, ...(res.warnings ?? [])];
      setNotes(notesRef.current);
      setError(null);
      setBlocker(null);
      setCanSkipConflicts(false);
      setLeftBehind(left.map((c) => `${c.display} — ${c.reason}`));
    },
    onError: showError,
  });

  // Restore the blocking parent, then retry this row. A parent with a trashed
  // parent of its own answers 409 the same way, and the dialog offers that one.
  const parentMut = useMutation({
    mutationFn: (p: { type: TrashEntryType; id: string }) =>
      trashApi.restore(p.type, p.id),
    onSuccess: (res) => {
      invalidate();
      setError(null);
      setBlocker(null);
      const left = [...(res.skipped ?? []), ...(res.held_back ?? [])].map(
        (c) => `${c.display} — ${c.reason}`,
      );
      if (left.length > 0) {
        parentLeftRef.current = [...parentLeftRef.current, ...left];
        setParentLeft(parentLeftRef.current);
      }
      if ((res.warnings ?? []).length > 0) {
        notesRef.current = [...notesRef.current, ...(res.warnings ?? [])];
        setNotes(notesRef.current);
      }
      mut.mutate(false);
    },
    onError: showError,
  });
  const pending = mut.isPending || parentMut.isPending;
  const leftRows = [...parentLeft, ...(leftBehind ?? [])];
  const hasLeft = leftRows.length > 0 || notes.length > 0;

  return (
    <Modal title="Restore from trash?" onClose={onClose}>
      <div className="space-y-4">
        <p className="text-sm">
          Restore{" "}
          <span className="font-mono font-medium">{entry.name_or_cidr}</span> (
          {TYPE_LABELS[entry.type]})
          {entry.batch_size > 1
            ? ` and the ${entry.batch_size - 1} other row${entry.batch_size - 1 === 1 ? "" : "s"} deleted with it`
            : ""}
          ?
        </p>
        {error && (
          <p
            role="alert"
            className="rounded bg-red-500/15 p-2 text-xs text-red-700 dark:text-red-300"
          >
            {error}
          </p>
        )}
        {/* A status region is announced most reliably when its container is
            already on the page before its text changes, so the container is
            always rendered and only the box inside it comes and goes. It is
            never hidden while empty (display:none takes it out of the
            accessibility tree, and showing it with its text is then a new
            region, which screen readers do not announce): an empty one only
            gives up the space-y gap above it. */}
        <div role="status" style={hasLeft ? undefined : { marginTop: 0 }}>
          {hasLeft && (
            <div className="space-y-2 rounded bg-amber-500/15 p-2 text-xs text-amber-800 dark:text-amber-300">
              {leftRows.length > 0 && (
                <div>
                  {/* No row count: one held-back entry stands for all of a
                subnet's records ("2 IPAM records of …"), so counting entries
                would understate what stayed behind (#3188). */}
                  <p className="font-medium">
                    Restored, but these were left in the Trash:
                  </p>
                  <ul className="mt-1 list-disc pl-4">
                    {leftRows.map((l, i) => (
                      <li key={`${i}-${l}`}>{l}</li>
                    ))}
                  </ul>
                </div>
              )}
              {notes.length > 0 && (
                <div>
                  <p className="font-medium">
                    Restored, but not exactly as it was:
                  </p>
                  <ul className="mt-1 list-disc pl-4">
                    {notes.map((l, i) => (
                      <li key={`${i}-${l}`}>{l}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
        <div className="flex justify-end gap-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm"
          >
            {leftBehind ? "Close" : "Cancel"}
          </button>
          {leftBehind
            ? null
            : blocker && (
                <button
                  onClick={() => {
                    setError(null);
                    parentMut.mutate({ type: blocker.type, id: blocker.id });
                  }}
                  disabled={pending}
                  className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
                  title="Restore the parent from the Trash (with the rows deleted with it), then this row"
                >
                  Restore {blocker.display} first
                </button>
              )}
          {canSkipConflicts && (
            <button
              onClick={() => {
                setError(null);
                mut.mutate(true);
              }}
              disabled={pending}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
              title="Restore every row in the batch except the ones that clash with a live row"
            >
              Restore the others
            </button>
          )}
          {!leftBehind && (
            <button
              onClick={() => {
                setError(null);
                mut.mutate(false);
              }}
              disabled={pending}
              className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
            >
              {pending ? "Restoring…" : "Restore"}
            </button>
          )}
        </div>
      </div>
    </Modal>
  );
}

// What a permanent delete takes with the row, beyond the row itself. These are
// the rows its foreign keys cascade to, most of which the Trash does not list.
// It names no count of "other rows deleted with it": the purge takes this
// row's own subtree, never the rest of its deletion batch (its parent block,
// its siblings), so a batch count named rows that stay (#2736).
function purgeScope(entry: TrashEntry): string {
  switch (entry.type) {
    case "subnet":
      return ` Its ${cascadeList("subnet")} are removed with it. It cannot be purged while an E911 location binding names it or one of its addresses: remove the binding first.`;
    case "dns_zone":
      return ` All of its DNS records, its DNS pools, its dynamic update ACLs, its DNSSEC keys and its ACME DNS-01 accounts are removed with it. An auto-created reverse zone that still holds another trashed subnet's records cannot be purged on its own: purge those subnets first, or purge or restore the subnet the zone was deleted with.`;
    case "dhcp_scope":
      return ` Its pools and static assignments are removed with it, and so are the addresses its reservations kept through the Trash, with their DNS aliases and the DNS records published for them, their OT devices, BACnet/IP devices and multicast memberships (their DICOM AEs are unlinked). It cannot be purged while an E911 location binding names one of those addresses: remove the binding first.`;
    case "customer":
      return ` Subnets, zones, overlays and other rows that name it are left with no customer. A customer that a service still names cannot be purged until that service is gone.`;
    default:
      return "";
  }
}

function ConfirmPermanentDeleteModal({
  entry,
  onClose,
}: {
  entry: TrashEntry;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [queued, setQueued] = useState(false);
  // What the delete left at a DNS provider, and why (#7180).
  const [kept, setKept] = useState<string[]>([]);
  const done = queued || kept.length > 0;
  const mut = useMutation({
    mutationFn: () => trashApi.permanentDelete(entry.type, entry.id),
    onSuccess: (resp) => {
      // A matching delete approval policy queues the purge (202): say so and
      // keep the dialog open, or the press looks as if it did nothing.
      if (handleApprovalQueued(resp)) {
        setQueued(true);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      invalidateAfterTrashChange(qc);
      // A 204 has no body, so a zone left at the provider is named in a
      // header. Closing on it would read as "deleted there too".
      const left = resp.headers?.["x-provider-copies-kept"];
      if (left) {
        setKept(String(left).split(" | "));
        return;
      }
      onClose();
    },
    onError: (err: unknown) => {
      setError(formatApiError(err, "Permanent delete failed"));
    },
  });

  return (
    <Modal title="Permanently delete?" onClose={onClose}>
      <div className="space-y-4">
        <p className="text-sm">
          This permanently removes{" "}
          <span className="font-mono font-medium">{entry.name_or_cidr}</span> (
          {TYPE_LABELS[entry.type]}).
          {entry.type === "ip_block" || entry.type === "ip_space"
            ? ` The subnets and blocks in the Trash under it are removed with it, and so is everything on those subnets: ${cascadeList("subnet")}.${
                entry.type === "ip_space"
                  ? ` So are its ${cascadeList("ip_space")}.`
                  : ""
              }`
            : ""}
          {purgeScope(entry)} It cannot be restored.
        </p>
        {error && (
          <p
            role="alert"
            className="rounded bg-red-500/15 p-2 text-xs text-red-700 dark:text-red-300"
          >
            {error}
          </p>
        )}
        {queued && (
          <p
            role="status"
            className="rounded bg-amber-500/15 p-2 text-xs text-amber-800 dark:text-amber-200"
          >
            {APPROVAL_QUEUED_MESSAGE} It stays in the Trash until the request is
            approved in Administration, Change Requests.
          </p>
        )}
        {kept.length > 0 && (
          <div
            role="status"
            className="rounded bg-amber-500/15 p-2 text-xs text-amber-800 dark:text-amber-200"
          >
            <p className="font-medium">
              Deleted here, but not everything at the DNS provider:
            </p>
            <ul className="mt-1 list-disc break-words pl-4">
              {kept.map((note, i) => (
                <li key={`${i}-${note}`}>{note}</li>
              ))}
            </ul>
          </div>
        )}
        <div className="flex justify-end gap-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm"
          >
            {done ? "Close" : "Cancel"}
          </button>
          {!done && (
            <button
              onClick={() => {
                setError(null);
                mut.mutate();
              }}
              disabled={mut.isPending}
              className="rounded-md bg-red-600 px-3 py-1.5 text-sm text-white hover:bg-red-700 disabled:opacity-50"
            >
              {mut.isPending ? "Deleting…" : "Delete permanently"}
            </button>
          )}
        </div>
      </div>
    </Modal>
  );
}

export function TrashPage() {
  const [filterType, setFilterType] = useState<TrashEntryType | "all">("all");
  const [filterSince, setFilterSince] = useState<string>("");
  const [filterQ, setFilterQ] = useState<string>("");
  const [pendingPermanent, setPendingPermanent] = useState<TrashEntry | null>(
    null,
  );
  const [pendingRestore, setPendingRestore] = useState<TrashEntry | null>(null);

  // Paged (#1961): the API answers a window and the total. "Oldest first" is
  // the order the retention purge removes rows in, so the rows closest to being
  // lost are reachable.
  const [page, setPage] = useState(0);
  const [sort, setSort] = useState<"newest" | "oldest">("newest");

  const params = useMemo(
    () => ({
      type: filterType === "all" ? undefined : filterType,
      since: filterSince ? new Date(filterSince).toISOString() : undefined,
      q: filterQ.trim() || undefined,
      limit: PAGE_SIZE,
      offset: page * PAGE_SIZE,
      sort,
    }),
    [filterType, filterSince, filterQ, page, sort],
  );
  const filtered =
    filterType !== "all" || filterSince !== "" || filterQ.trim() !== "";

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["trash", params],
    queryFn: () => trashApi.list(params),
    // A delete on any other page adds a row here without touching this cache
    // (#4872): read every time the page opens, not only once 30 s have passed.
    refetchOnMount: "always",
  });

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  // A restore or purge that empties the last page would otherwise leave the
  // operator on a page past the end, told the Trash is empty while it is not.
  useEffect(() => {
    if (data && page > 0 && page >= totalPages) setPage(totalPages - 1);
  }, [data, page, totalPages]);

  return (
    <div className="h-full overflow-auto p-6">
      <div className="mx-auto max-w-5xl space-y-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold">
            <Trash2 className="h-5 w-5" />
            Trash
          </h1>
          <p className="text-sm text-muted-foreground">
            Soft-deleted IPAM, DNS, DHCP, customer, overlay and service rows.
            Restore by row to bring back every cascaded child in the same batch.
            The nightly purge sweep permanently removes anything older than the
            platform retention window (default 30 days). DNS aliases withdrawn
            when an IP address was marked as orphan are not listed: they come
            back when the address is restored and are deleted with it.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <label
              htmlFor="trash-type"
              className="text-xs text-muted-foreground"
            >
              Type
            </label>
            <select
              id="trash-type"
              className="rounded-md border bg-background px-2 py-1 text-sm"
              value={filterType}
              onChange={(e) => {
                setFilterType(e.target.value as TrashEntryType | "all");
                setPage(0);
              }}
            >
              <option value="all">All</option>
              {(Object.keys(TYPE_LABELS) as TrashEntryType[]).map((t) => (
                <option key={t} value={t}>
                  {TYPE_LABELS[t]}
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-2">
            <label
              htmlFor="trash-since"
              className="text-xs text-muted-foreground"
            >
              Since
            </label>
            <input
              id="trash-since"
              type="datetime-local"
              value={filterSince}
              onChange={(e) => {
                setFilterSince(e.target.value);
                setPage(0);
              }}
              className="rounded-md border bg-background px-2 py-1 text-sm"
            />
          </div>
          <div className="flex items-center gap-2">
            <Search className="h-4 w-4 text-muted-foreground" />
            <input
              type="text"
              placeholder="Search name / CIDR…"
              value={filterQ}
              onChange={(e) => {
                setFilterQ(e.target.value);
                setPage(0);
              }}
              className="rounded-md border bg-background px-2 py-1 text-sm"
            />
          </div>
        </div>

        <div className="flex items-center gap-2">
          <label className="text-xs text-muted-foreground">Order</label>
          <select
            aria-label="Order"
            className="rounded-md border bg-background px-2 py-1 text-sm"
            value={sort}
            onChange={(e) => {
              setSort(e.target.value as "newest" | "oldest");
              setPage(0);
            }}
          >
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first (purged first)</option>
          </select>
        </div>

        <div className="overflow-x-auto rounded border">
          <table className="min-w-[800px] w-full text-sm">
            <thead>
              <tr className="bg-muted/40 text-left">
                <th className="px-2 py-1 font-medium">Type</th>
                <th className="px-2 py-1 font-medium">Name / CIDR</th>
                <th className="px-2 py-1 font-medium">Deleted at</th>
                <th className="px-2 py-1 font-medium">Deleted by</th>
                <th className="px-2 py-1 font-medium">Batch size</th>
                <th className="px-2 py-1 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className={zebraBodyCls}>
              {isLoading && (
                <tr>
                  <td colSpan={6} className="px-2 py-4 text-muted-foreground">
                    Loading…
                  </td>
                </tr>
              )}
              {!isLoading && items.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-2 py-4 text-muted-foreground">
                    {/* A refused or failed read is not an empty trash (#1343). */}
                    {isError ? (
                      <ListReadError error={error} what="the trash" />
                    ) : (
                      <>
                        {filtered
                          ? "No rows match these filters."
                          : "Trash is empty."}
                      </>
                    )}
                  </td>
                </tr>
              )}
              {items.map((item) => (
                <tr key={`${item.type}:${item.id}`}>
                  <td className="px-2 py-1">
                    <span
                      className={cn(
                        "inline-flex rounded px-1.5 py-0.5 text-xs font-medium",
                        TYPE_BADGE[item.type],
                      )}
                    >
                      {TYPE_LABELS[item.type]}
                    </span>
                  </td>
                  <td className="px-2 py-1 font-mono">{item.name_or_cidr}</td>
                  <td className="px-2 py-1 text-muted-foreground">
                    {formatTs(item.deleted_at)}
                  </td>
                  <td className="px-2 py-1 text-muted-foreground">
                    {item.deleted_by_username ?? "—"}
                  </td>
                  <td className="px-2 py-1 text-center">{item.batch_size}</td>
                  <td className="px-2 py-1 text-right space-x-2">
                    <button
                      onClick={() => setPendingRestore(item)}
                      title="Restore this row + its batch siblings"
                      className="inline-flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-muted"
                    >
                      <RotateCcw className="h-3 w-3" />
                      Restore
                    </button>
                    <button
                      onClick={() => setPendingPermanent(item)}
                      title="Permanently delete (cannot be undone)"
                      className="inline-flex items-center gap-1 rounded-md border border-red-500/40 px-2 py-1 text-xs text-red-700 hover:bg-red-500/10 dark:text-red-300"
                    >
                      <Trash2 className="h-3 w-3" />
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {total > 0 && (
          <div className="flex items-center justify-between">
            <span className="text-sm text-muted-foreground">
              Showing {page * PAGE_SIZE + 1}–{page * PAGE_SIZE + items.length}{" "}
              of {total}
              {totalPages > 1 ? ` · page ${page + 1} of ${totalPages}` : ""}
            </span>
            {totalPages > 1 && (
              <div className="flex items-center gap-2">
                <button
                  aria-label="Previous page"
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  disabled={page === 0}
                  className="flex h-8 w-8 items-center justify-center rounded-md border text-muted-foreground hover:bg-accent disabled:pointer-events-none disabled:opacity-40"
                >
                  <ChevronLeft className="h-4 w-4" />
                </button>
                <button
                  aria-label="Next page"
                  onClick={() =>
                    setPage((p) => Math.min(totalPages - 1, p + 1))
                  }
                  disabled={page >= totalPages - 1}
                  className="flex h-8 w-8 items-center justify-center rounded-md border text-muted-foreground hover:bg-accent disabled:pointer-events-none disabled:opacity-40"
                >
                  <ChevronRight className="h-4 w-4" />
                </button>
              </div>
            )}
          </div>
        )}

        {pendingRestore && (
          <ConfirmRestoreModal
            // Keyed by row, so nothing one row's dialog learnt (an error, a
            // parent's leftovers) can carry into another's (#3505).
            key={`${pendingRestore.type}:${pendingRestore.id}`}
            entry={pendingRestore}
            onClose={() => setPendingRestore(null)}
          />
        )}
        {pendingPermanent && (
          <ConfirmPermanentDeleteModal
            entry={pendingPermanent}
            onClose={() => setPendingPermanent(null)}
          />
        )}
      </div>
    </div>
  );
}
