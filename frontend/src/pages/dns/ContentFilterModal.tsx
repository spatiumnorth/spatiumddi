import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, Loader2 } from "lucide-react";
import { Modal } from "@/components/ui/modal";
import { FormError } from "@/components/ui/form-error";
import {
  dnsBlocklistApi,
  dnsContentFilterApi,
  type ContentFilterService,
  type DNSBlockList,
  formatApiError,
} from "@/lib/api";

function groupLabel(g: string): string {
  return g.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase());
}

/**
 * Per-service blocking (#3298). Pick services for one manual blocklist; the
 * list's `service` entries follow the cached catalogue, and the list is scoped
 * to views / groups like any other. The catalogue is AdGuard's
 * HostlistsRegistry services.json, downloaded only once the feed switch below
 * is turned on.
 */
export function ContentFilterModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [listId, setListId] = useState("");
  const [newName, setNewName] = useState("");
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState("");
  const [error, setError] = useState<string | null>(null);

  const catalogQ = useQuery({
    queryKey: ["dns", "content-filter", "services"],
    queryFn: () => dnsContentFilterApi.services(),
  });
  const listsQ = useQuery<DNSBlockList[]>({
    queryKey: ["dns-blocklists"],
    queryFn: () => dnsBlocklistApi.list(),
  });
  const manualLists = useMemo(
    () => (listsQ.data ?? []).filter((b) => b.source_type === "manual"),
    [listsQ.data],
  );

  const selQ = useQuery({
    queryKey: ["dns", "content-filter", "selection", listId],
    queryFn: () => dnsContentFilterApi.getSelection(listId),
    enabled: !!listId,
  });
  useEffect(() => {
    if (selQ.data) setPicked(new Set(selQ.data));
  }, [selQ.data]);
  useEffect(() => {
    if (!listId) setPicked(new Set());
  }, [listId]);

  const feed = catalogQ.data?.feed;
  const feedMut = useMutation({
    mutationFn: (enabled: boolean) => dnsContentFilterApi.setFeed(enabled),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["dns", "content-filter", "services"] }),
    onError: (e) => setError(formatApiError(e, "Could not change the feed")),
  });
  const refreshMut = useMutation({
    mutationFn: () => dnsContentFilterApi.refresh(),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["dns", "content-filter", "services"] }),
    onError: (e) => setError(formatApiError(e, "Refresh failed")),
  });
  const saveMut = useMutation({
    mutationFn: async () => {
      let id = listId;
      if (!id) {
        const created = await dnsBlocklistApi.create({
          name: newName.trim(),
          category: "content_filter",
          source_type: "manual",
        });
        id = created.id;
      }
      return dnsContentFilterApi.setSelection(id, [...picked].sort());
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
      onClose();
    },
    onError: (e) => setError(formatApiError(e, "Could not save the selection")),
  });

  const grouped = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const byGroup = new Map<string, ContentFilterService[]>();
    for (const s of catalogQ.data?.services ?? []) {
      if (q && !s.name.toLowerCase().includes(q)) continue;
      byGroup.set(s.group, [...(byGroup.get(s.group) ?? []), s]);
    }
    return [...byGroup.entries()];
  }, [catalogQ.data, filter]);

  const toggle = (id: string) =>
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const canSave = (listId || newName.trim().length > 0) && !saveMut.isPending;

  return (
    <Modal title="Block services" onClose={onClose} wide>
      <div className="space-y-3 text-sm">
        <div className="rounded-md border p-2 text-xs">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={!!feed?.enabled}
              disabled={feedMut.isPending || !feed}
              onChange={(e) => feedMut.mutate(e.target.checked)}
            />
            <span>
              Download the service catalogue from AdGuard&apos;s
              HostlistsRegistry (<code>adguardteam.github.io</code>, once a
              day). Off by default; nothing else is sent.
            </span>
          </label>
          {feed?.enabled && (
            <p className="mt-1 text-muted-foreground">
              {feed.service_count} services
              {feed.fetched_at
                ? `, fetched ${new Date(feed.fetched_at).toLocaleString()}`
                : ", not fetched yet"}
              .{" "}
              <button
                type="button"
                className="underline"
                disabled={refreshMut.isPending}
                onClick={() => refreshMut.mutate()}
              >
                {refreshMut.isPending ? "Refreshing…" : "Refresh now"}
              </button>
            </p>
          )}
          {feed?.last_status === "error" && (
            <p
              role="alert"
              className="mt-1 flex items-center gap-1 text-red-700 dark:text-red-400"
            >
              <AlertCircle className="h-3 w-3" /> {feed.last_error} — the last
              good catalogue and all entries are kept.
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="cf-blocklist" className="text-xs">
            Blocklist
          </label>
          <select
            id="cf-blocklist"
            className="rounded-md border bg-background px-2 py-1 text-xs"
            value={listId}
            onChange={(e) => setListId(e.target.value)}
          >
            <option value="">New list…</option>
            {manualLists.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name}
              </option>
            ))}
          </select>
          {!listId && (
            <input
              className="rounded-md border bg-background px-2 py-1 text-xs"
              placeholder="New list name"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
            />
          )}
          <input
            className="ml-auto rounded-md border bg-background px-2 py-1 text-xs"
            placeholder="Filter services"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </div>
        <p className="text-xs text-muted-foreground">
          The list blocks nothing until you scope it to DNS views or a server
          group (the list&apos;s Edit dialog).
        </p>

        {catalogQ.isLoading && (
          <Loader2 className="h-4 w-4 animate-spin" aria-label="Loading" />
        )}
        {catalogQ.data && catalogQ.data.services.length === 0 && (
          <p className="text-xs text-muted-foreground">
            No services yet. Turn on the catalogue download above.
          </p>
        )}
        <div className="max-h-[50vh] space-y-3 overflow-y-auto">
          {grouped.map(([g, svcs]) => (
            <div key={g}>
              <h4 className="mb-1 text-xs font-semibold uppercase text-muted-foreground">
                {groupLabel(g)}
              </h4>
              <div className="grid grid-cols-2 gap-1 sm:grid-cols-3">
                {svcs.map((s) => (
                  <label
                    key={s.id}
                    className="flex items-center gap-2 rounded border px-2 py-1 text-xs"
                    title={
                      s.skipped_rules
                        ? `${s.skipped_rules} rule(s) DNS cannot express are skipped`
                        : undefined
                    }
                  >
                    <input
                      type="checkbox"
                      checked={picked.has(s.id)}
                      onChange={() => toggle(s.id)}
                    />
                    {s.name}
                  </label>
                ))}
              </div>
            </div>
          ))}
        </div>

        <FormError>{error}</FormError>
        <div className="flex justify-end gap-2">
          <button
            type="button"
            className="rounded-md border px-3 py-1 text-xs"
            onClick={onClose}
          >
            Cancel
          </button>
          <button
            type="button"
            className="rounded-md bg-primary px-3 py-1 text-xs text-primary-foreground disabled:opacity-50"
            disabled={!canSave}
            onClick={() => {
              setError(null);
              saveMut.mutate();
            }}
          >
            Save
          </button>
        </div>
      </div>
    </Modal>
  );
}
