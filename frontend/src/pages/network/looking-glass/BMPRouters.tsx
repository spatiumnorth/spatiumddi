import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";

import {
  lookingGlassApi,
  type BGPLGBMPRouter,
  type BGPLGBMPRouterCreate,
  type BGPLGBMPView,
  type BGPLGCollector,
} from "@/lib/api";
import { cn, zebraBodyCls } from "@/lib/utils";
import { pollUnlessRefused } from "@/lib/refusal";
import { Modal } from "@/components/ui/modal";
import { FreshEdit } from "@/components/FreshEdit";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { HeaderButton } from "@/components/ui/header-button";
import { FormError } from "@/components/ui/form-error";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";
import { changedFields } from "@/hooks/useFreshRow";
import { Field, errMsg, inputCls } from "../_shared";

const VIEW_OPTIONS: { value: BGPLGBMPView; label: string; hint: string }[] = [
  {
    value: "post_policy",
    label: "Post-policy",
    hint: "What each neighbour sent that passed the router's inbound policy",
  },
  {
    value: "loc_rib",
    label: "Loc-RIB",
    hint: "The routes the router itself selected",
  },
  {
    value: "pre_policy",
    label: "Pre-policy",
    hint: "Everything received, rejected routes included. About doubles the stored rows.",
  },
];

const STATE_CLS: Record<BGPLGBMPRouter["state"], string> = {
  connected: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
  disconnected: "bg-rose-500/15 text-rose-700 dark:text-rose-400",
  never: "bg-zinc-100 text-zinc-700 dark:bg-zinc-500/15 dark:text-zinc-300",
};

const STATE_LABEL: Record<BGPLGBMPRouter["state"], string> = {
  connected: "Connected",
  disconnected: "Disconnected",
  never: "Waiting",
};

/** Routers allowed to report their BGP tables to a collector over BMP. */
export function BMPRouters({ collectors }: { collectors: BGPLGCollector[] }) {
  const qc = useQueryClient();
  const perms = usePermissions();
  const writeGate = permissionGate(
    perms.can("write", "bgp_lg_peer"),
    "Requires write permission on BGP peers",
  );
  const deleteGate = permissionGate(
    perms.can("delete", "bgp_lg_peer"),
    "Requires delete permission on BGP peers",
  );
  const [editing, setEditing] = useState<BGPLGBMPRouter | "new" | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<BGPLGBMPRouter | null>(null);
  const [deleteErr, setDeleteErr] = useState<string | null>(null);

  const routersQ = useQuery({
    queryKey: ["bgp-lg-bmp-routers"],
    queryFn: () => lookingGlassApi.listBmpRouters(),
    refetchInterval: pollUnlessRefused(15_000),
  });
  const routers = routersQ.data ?? [];
  const collectorName = (id: string) =>
    collectors.find((c) => c.id === id)?.name ?? id;

  const deleteM = useMutation({
    mutationFn: (id: string) => lookingGlassApi.deleteBmpRouter(id),
    onMutate: () => setDeleteErr(null),
    onError: (e) => setDeleteErr(errMsg(e, "Failed to delete the router.")),
    onSuccess: () => {
      setDeleteTarget(null);
      void qc.invalidateQueries({
        predicate: (q) =>
          typeof q.queryKey[0] === "string" &&
          (q.queryKey[0] as string).startsWith("bgp-lg-"),
      });
    },
  });

  return (
    <section className="space-y-2" aria-labelledby="bmp-routers-heading">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <h2 id="bmp-routers-heading" className="text-sm font-semibold">
            BMP routers
          </h2>
          <p className="max-w-3xl text-xs text-muted-foreground">
            Routers that report their BGP tables to a collector over BMP (RFC
            7854). The collector accepts a connection only from an address
            listed here. BMP has no authentication, so keep that path on a
            trusted network.
          </p>
        </div>
        <HeaderButton
          icon={Plus}
          onClick={() => setEditing("new")}
          {...writeGate}
        >
          Add BMP router
        </HeaderButton>
      </div>

      {routersQ.isError && (
        <FormError className="text-sm text-destructive">
          {errMsg(routersQ.error, "Failed to load BMP routers.")}
        </FormError>
      )}

      {routersQ.isLoading && (
        <p className="text-xs text-muted-foreground">Loading BMP routers…</p>
      )}
      {routersQ.isSuccess && routers.length === 0 && (
        <p className="rounded-md border px-3 py-4 text-center text-xs text-muted-foreground">
          No BMP routers. Add one to let a router report its tables.
        </p>
      )}

      {routers.length > 0 && (
        <div className="overflow-x-auto rounded-md border">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b bg-muted/30 text-left text-[10px] uppercase tracking-wider text-muted-foreground">
                <th className="px-3 py-2">Router</th>
                <th className="px-3 py-2">Collector</th>
                <th className="px-3 py-2">State</th>
                <th className="px-3 py-2">Tables</th>
                <th className="px-3 py-2">Paths held / limit</th>
                <th className="px-3 py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className={zebraBodyCls}>
              {routers.map((r) => (
                <tr key={r.id} className="border-b last:border-0">
                  <td className="px-3 py-2 align-top">
                    <div className="font-medium">{r.name}</div>
                    <div className="break-all font-mono text-[10px] text-muted-foreground">
                      {r.source_address}
                    </div>
                    {r.sys_name && (
                      <div
                        className="text-[10px] text-muted-foreground/70"
                        title={r.sys_descr ?? undefined}
                      >
                        {r.sys_name}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 align-top">
                    {collectorName(r.collector_id)}
                  </td>
                  <td className="px-3 py-2 align-top">
                    <span
                      className={cn(
                        "inline-flex rounded-full px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide",
                        STATE_CLS[r.state],
                      )}
                    >
                      {r.enabled ? STATE_LABEL[r.state] : "Disabled"}
                    </span>
                    {r.last_error && (
                      <div className="mt-0.5 max-w-xs text-[10px] text-muted-foreground">
                        {r.last_error}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 align-top">
                    {VIEW_OPTIONS.filter((v) => r.views.includes(v.value))
                      .map((v) => v.label)
                      .join(", ")}
                  </td>
                  <td className="px-3 py-2 align-top tabular-nums">
                    {r.route_count.toLocaleString()} /{" "}
                    {r.max_routes.toLocaleString()}
                  </td>
                  <td className="px-3 py-2 align-top">
                    <div className="flex justify-end gap-1">
                      <button
                        type="button"
                        title="Edit BMP router"
                        aria-label={`Edit BMP router ${r.name}`}
                        className="rounded p-1 hover:bg-muted"
                        onClick={() => setEditing(r)}
                        {...writeGate}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        title="Delete this BMP router after you confirm"
                        aria-label={`Delete BMP router ${r.name}`}
                        className="rounded p-1 text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
                        onClick={() => setDeleteTarget(r)}
                        {...deleteGate}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <ConfirmModal
        open={!!deleteTarget}
        title="Delete BMP router"
        message={
          deleteTarget
            ? `Delete "${deleteTarget.name}" (${deleteTarget.source_address})? The collector stops accepting it, and its neighbours and stored routes are removed. The router itself is not changed.`
            : ""
        }
        confirmLabel="Delete"
        tone="destructive"
        loading={deleteM.isPending}
        error={deleteErr}
        onClose={() => {
          setDeleteTarget(null);
          setDeleteErr(null);
        }}
        onConfirm={() => deleteTarget && deleteM.mutate(deleteTarget.id)}
      />

      {editing === "new" ? (
        <BMPRouterModal
          existing={null}
          collectors={collectors}
          onClose={() => setEditing(null)}
        />
      ) : (
        editing && (
          <FreshEdit
            row={editing}
            load={async () =>
              (await lookingGlassApi.listBmpRouters()).find(
                (r) => r.id === editing.id,
              )
            }
            title="Edit BMP router"
            onClose={() => setEditing(null)}
          >
            {(fresh) => (
              <BMPRouterModal
                existing={fresh}
                collectors={collectors}
                onClose={() => setEditing(null)}
              />
            )}
          </FreshEdit>
        )
      )}
    </section>
  );
}

function BMPRouterModal({
  existing,
  collectors,
  onClose,
}: {
  existing: BGPLGBMPRouter | null;
  collectors: BGPLGCollector[];
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState(existing?.name ?? "");
  const [collectorId, setCollectorId] = useState(
    existing?.collector_id ?? collectors[0]?.id ?? "",
  );
  const [address, setAddress] = useState(existing?.source_address ?? "");
  const [views, setViews] = useState<BGPLGBMPView[]>(
    existing?.views ?? ["post_policy", "loc_rib"],
  );
  const [maxRoutes, setMaxRoutes] = useState(
    String(existing?.max_routes ?? 500000),
  );
  const [enabled, setEnabled] = useState(existing?.enabled ?? true);
  const [description, setDescription] = useState(existing?.description ?? "");
  const [err, setErr] = useState<string | null>(null);

  const saveM = useMutation({
    mutationFn: (body: Partial<BGPLGBMPRouterCreate>) =>
      existing
        ? lookingGlassApi.updateBmpRouter(existing.id, body)
        : lookingGlassApi.createBmpRouter(body as BGPLGBMPRouterCreate),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["bgp-lg-bmp-routers"] });
      onClose();
    },
    onError: (e) => setErr(errMsg(e, "Failed to save the router.")),
  });

  function submit() {
    setErr(null);
    if (!name.trim() || !collectorId || !address.trim()) {
      setErr("Name, collector, and source address are required.");
      return;
    }
    if (views.length === 0) {
      setErr("Choose at least one table.");
      return;
    }
    const body: BGPLGBMPRouterCreate = {
      name: name.trim(),
      collector_id: collectorId,
      source_address: address.trim(),
      views,
      max_routes: Number(maxRoutes),
      enabled,
      description,
    };
    if (!existing) {
      saveM.mutate(body);
      return;
    }
    // The collector of an existing router cannot be changed.
    const { collector_id: _collector, ...editable } = body;
    const diff = changedFields(existing, editable);
    if (Object.keys(diff).length === 0) {
      onClose();
      return;
    }
    saveM.mutate(diff);
  }

  return (
    <Modal
      title={existing ? `Edit BMP router — ${existing.name}` : "Add BMP router"}
      onClose={onClose}
      wide
    >
      <div className="space-y-4">
        {err && (
          <FormError className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
            {err}
          </FormError>
        )}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label="Name">
            <input
              className={inputCls}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="edge-rtr1"
            />
          </Field>
          <Field label="Collector">
            <select
              className={inputCls}
              value={collectorId}
              disabled={!!existing}
              onChange={(e) => setCollectorId(e.target.value)}
            >
              {collectors.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.status})
                </option>
              ))}
            </select>
          </Field>
          <Field
            label="Source address"
            hint="The address the router connects from"
          >
            <input
              className={inputCls}
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="192.0.2.10"
            />
          </Field>
          <Field
            label="Path limit"
            hint="The session is closed if the router reports more"
          >
            <input
              className={inputCls}
              type="number"
              min={1}
              max={2000000}
              value={maxRoutes}
              onChange={(e) => setMaxRoutes(e.target.value)}
            />
          </Field>
        </div>

        <fieldset className="space-y-1.5">
          <legend className="text-xs font-medium">Tables to keep</legend>
          {VIEW_OPTIONS.map((v) => (
            <label key={v.value} className="flex items-start gap-1.5 text-sm">
              <input
                type="checkbox"
                className="mt-1"
                checked={views.includes(v.value)}
                onChange={() =>
                  setViews((prev) =>
                    prev.includes(v.value)
                      ? prev.filter((x) => x !== v.value)
                      : [...prev, v.value],
                  )
                }
              />
              <span>
                {v.label}
                <span className="block text-xs text-muted-foreground">
                  {v.hint}
                </span>
              </span>
            </label>
          ))}
        </fieldset>

        <Field label="Description">
          <textarea
            className={cn(inputCls, "h-16")}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </Field>

        <label className="flex items-center gap-1.5 text-sm">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          Enabled
        </label>

        <div className="flex justify-end gap-2 border-t pt-3">
          <HeaderButton onClick={onClose}>Cancel</HeaderButton>
          <HeaderButton
            variant="primary"
            onClick={submit}
            disabled={saveM.isPending}
          >
            {saveM.isPending ? "Saving…" : existing ? "Save changes" : "Add"}
          </HeaderButton>
        </div>
      </div>
    </Modal>
  );
}
