import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Antenna, Pencil, Plus, RefreshCw, Trash2, Upload } from "lucide-react";

import {
  formatApiError,
  lorawanApi,
  type LoRaWANChannelPlan,
  type LoRaWANDevAddrBlock,
  type LoRaWANGateway,
  type LoRaWANGatewayCreate,
  type LoRaWANGatewayUpdate,
  type LoRaWANNetID,
} from "@/lib/api";
import { ListEmpty, ListReadError } from "@/components/ui/list-read-error";
import { Field } from "@/components/ui/field";
import { HeaderButton } from "@/components/ui/header-button";
import { FreshEdit } from "@/components/FreshEdit";
import { changedFields } from "@/hooks/useFreshRow";
import { Modal } from "@/components/ui/modal";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { Pager } from "@/components/ui/pager";
import { IPAddressPicker } from "@/components/IPAddressPicker";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";
import { FormError } from "@/components/ui/form-error";
import { LoRaWANImportModal } from "@/pages/network/LoRaWANImportModal";

// LoRaWAN registry (issue #4747, part of #543). Documentation only: no
// page here talks to a gateway or a network server, and SpatiumDDI never
// stores root or session keys.

const PAGE_SIZE = 50;
const NETID_LIMIT = 200;
const LORAWAN_DEFAULT_PORT = 1700;

// Mirrors app.models.lorawan.LORAWAN_CHANNEL_PLANS.
const CHANNEL_PLANS: LoRaWANChannelPlan[] = [
  "EU868",
  "US915",
  "CN470",
  "AU915",
  "AS923",
  "AS923-1",
  "AS923-2",
  "AS923-3",
  "AS923-4",
  "KR920",
  "IN865",
  "RU864",
  "EU433",
  "other",
];

const hex = (n: number, width: number) =>
  `0x${n.toString(16).toUpperCase().padStart(width, "0")}`;

/** Parse "0x1F", "1f" or "1F" as a hex integer; null when not hex. */
function parseHex(raw: string): number | null {
  const v = raw.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{1,8}$/.test(v)) return null;
  return parseInt(v, 16);
}

type TargetKey =
  | { kind: "netid"; row: LoRaWANNetID | null }
  | { kind: "block"; netid: LoRaWANNetID; row: LoRaWANDevAddrBlock | null }
  | { kind: "gateway"; row: LoRaWANGateway | null };

type DelTarget =
  | { kind: "netid"; row: LoRaWANNetID }
  | { kind: "block"; row: LoRaWANDevAddrBlock }
  | { kind: "gateway"; row: LoRaWANGateway };

export function LoRaWANPage() {
  const qc = useQueryClient();
  const { enabled, ready } = useFeatureModules();
  // ``enabled()`` is optimistic while the module list loads, so data
  // queries wait for ``ready`` as well.
  const canQuery = ready && enabled("network.lorawan");
  const perms = usePermissions();
  const canWrite = perms.can("write", "lorawan_gateway");
  const canDelete = perms.can("delete", "lorawan_gateway");
  const writeGate = permissionGate(
    canWrite,
    "Requires write permission on LoRaWAN",
  );

  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [modal, setModal] = useState<TargetKey | null>(null);
  const [del, setDel] = useState<DelTarget | null>(null);
  const [importOpen, setImportOpen] = useState(false);

  const netidsQ = useQuery({
    queryKey: ["lorawan-netids"],
    queryFn: () => lorawanApi.listNetIDs({ limit: NETID_LIMIT }),
    enabled: canQuery,
  });
  const netids = netidsQ.data?.items ?? [];

  const blocksQ = useQuery({
    queryKey: ["lorawan-blocks", netids.map((n) => n.id).join(",")],
    queryFn: async () => {
      const entries = await Promise.all(
        netids.map(
          async (n) => [n.id, await lorawanApi.listBlocks(n.id)] as const,
        ),
      );
      return Object.fromEntries(entries) as Record<
        string,
        LoRaWANDevAddrBlock[]
      >;
    },
    enabled: canQuery && netids.length > 0,
  });
  const blocks = blocksQ.data ?? {};

  const gatewaysQ = useQuery({
    queryKey: ["lorawan-gateways", page, search],
    queryFn: () =>
      lorawanApi.listGateways({
        limit: PAGE_SIZE,
        offset: (page - 1) * PAGE_SIZE,
        q: search.trim() || undefined,
      }),
    enabled: canQuery,
  });
  const gateways = gatewaysQ.data?.items ?? [];
  const total = gatewaysQ.data?.total ?? 0;

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["lorawan-netids"] });
    qc.invalidateQueries({ queryKey: ["lorawan-blocks"] });
    qc.invalidateQueries({ queryKey: ["lorawan-gateways"] });
  };

  const delMut = useMutation({
    mutationFn: (t: DelTarget) =>
      t.kind === "netid"
        ? lorawanApi.removeNetID(t.row.id)
        : t.kind === "block"
          ? lorawanApi.removeBlock(t.row.id)
          : lorawanApi.removeGateway(t.row.id),
    onSuccess: () => {
      invalidate();
      setDel(null);
    },
    onError: invalidate,
  });

  const delLabel =
    del === null
      ? ""
      : del.kind === "netid"
        ? `NetID ${hex(del.row.netid_value, 6)}`
        : del.kind === "block"
          ? `DevAddr block ${hex(del.row.start_devaddr, 8)}-${hex(del.row.end_devaddr, 8)}`
          : `gateway ${del.row.gateway_eui}`;

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="border-b bg-card px-6 py-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <Antenna className="h-5 w-5 text-muted-foreground" />
              <h1 className="text-lg font-semibold">LoRaWAN</h1>
              <span className="text-xs text-muted-foreground">
                {gatewaysQ.error ? (
                  <ListReadError error={gatewaysQ.error} what="gateways" />
                ) : (
                  `${total} gateway${total === 1 ? "" : "s"}`
                )}{" "}
                · {netids.length} NetID{netids.length === 1 ? "" : "s"}
              </span>
            </div>
            <p className="mt-1 max-w-3xl text-xs text-muted-foreground">
              Gateways anchored to IPAM addresses, plus the 24-bit NetIDs and
              DevAddr blocks an operator plans. A NetID&rsquo;s Type fixes the
              DevAddr prefix it owns (LoRa Alliance Backend Interfaces, TS002),
              and DevAddr blocks must sit inside it without overlapping.
              Registry only: no root or session keys are stored and nothing here
              talks to a network server.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <HeaderButton
              icon={RefreshCw}
              iconClassName={
                gatewaysQ.isFetching || netidsQ.isFetching ? "animate-spin" : ""
              }
              onClick={invalidate}
            >
              Refresh
            </HeaderButton>
            <HeaderButton
              icon={Upload}
              disabled={!canWrite}
              title={writeGate.title}
              onClick={() => setImportOpen(true)}
            >
              Import
            </HeaderButton>
            <HeaderButton
              icon={Plus}
              disabled={!canWrite}
              title={writeGate.title}
              onClick={() => setModal({ kind: "netid", row: null })}
            >
              New NetID
            </HeaderButton>
            <HeaderButton
              variant="primary"
              icon={Plus}
              disabled={!canWrite}
              title={writeGate.title}
              onClick={() => setModal({ kind: "gateway", row: null })}
            >
              New gateway
            </HeaderButton>
          </div>
        </div>
      </div>

      <div className="flex-1 space-y-6 overflow-auto p-6">
        <section className="space-y-3">
          <h2 className="text-sm font-semibold">Gateways</h2>
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search name / vendor / model / EUI…"
              className={`${filterCls} w-72`}
              aria-label="Search LoRaWAN gateways"
            />
            <div className="ml-auto">
              <Pager
                page={page}
                total={total}
                answered={gatewaysQ.data !== undefined && !gatewaysQ.isFetching}
                pageSize={PAGE_SIZE}
                onChange={setPage}
              />
            </div>
          </div>
          <div className="rounded-lg border">
            {gateways.length === 0 ? (
              <div className="p-8 text-center text-sm text-muted-foreground">
                {gatewaysQ.isLoading ? (
                  "Loading gateways…"
                ) : (
                  <ListEmpty
                    error={gatewaysQ.error}
                    what="gateways"
                    filtered={search.trim() !== ""}
                    onClearFilters={() => {
                      setSearch("");
                      setPage(1);
                    }}
                  >
                    No LoRaWAN gateways recorded.
                  </ListEmpty>
                )}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[900px] text-xs">
                  <thead>
                    <tr className="border-b bg-muted/30">
                      {[
                        "Gateway EUI",
                        "Name",
                        "Address",
                        "Plan",
                        "Vendor",
                        "",
                      ].map((h) => (
                        <th
                          key={h}
                          className="whitespace-nowrap px-3 py-2 text-left font-medium"
                        >
                          {h}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {gateways.map((g) => (
                      <tr key={g.id} className="border-b last:border-0">
                        <td className="whitespace-nowrap px-3 py-2 font-mono font-semibold">
                          {g.gateway_eui}
                        </td>
                        <td className="px-3 py-2">{g.name || "—"}</td>
                        <td className="whitespace-nowrap px-3 py-2 font-mono">
                          {g.address ?? (
                            <span className="text-amber-600 dark:text-amber-400">
                              no address
                            </span>
                          )}
                          {g.port !== LORAWAN_DEFAULT_PORT && (
                            <span className="ml-1 text-[11px] text-muted-foreground">
                              :{g.port}
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2 text-muted-foreground">
                          {g.channel_plan ?? "—"}
                        </td>
                        <td className="px-3 py-2 text-muted-foreground">
                          {[g.vendor, g.model_name].filter(Boolean).join(" ") ||
                            "—"}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 text-right">
                          <RowButtons
                            what="gateway"
                            canWrite={canWrite}
                            canDelete={canDelete}
                            onEdit={() => setModal({ kind: "gateway", row: g })}
                            onDelete={() => setDel({ kind: "gateway", row: g })}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>

        <section className="space-y-3">
          <h2 className="text-sm font-semibold">NetIDs and DevAddr blocks</h2>
          <div className="rounded-lg border">
            {netids.length === 0 ? (
              <div className="p-8 text-center text-sm text-muted-foreground">
                {netidsQ.isLoading ? (
                  "Loading NetIDs…"
                ) : (
                  <ListEmpty error={netidsQ.error} what="NetIDs">
                    No NetIDs recorded.
                  </ListEmpty>
                )}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[900px] text-xs">
                  <thead>
                    <tr className="border-b bg-muted/30">
                      {["NetID", "Type", "Name", "DevAddr range owned", ""].map(
                        (h) => (
                          <th
                            key={h}
                            className="whitespace-nowrap px-3 py-2 text-left font-medium"
                          >
                            {h}
                          </th>
                        ),
                      )}
                    </tr>
                  </thead>
                  <tbody>
                    {netids.map((n) => (
                      <NetIDRows
                        key={n.id}
                        netid={n}
                        blocks={blocks[n.id] ?? []}
                        canWrite={canWrite}
                        canDelete={canDelete}
                        onEdit={() => setModal({ kind: "netid", row: n })}
                        onDelete={() => setDel({ kind: "netid", row: n })}
                        onAddBlock={() =>
                          setModal({ kind: "block", netid: n, row: null })
                        }
                        onEditBlock={(b) =>
                          setModal({ kind: "block", netid: n, row: b })
                        }
                        onDeleteBlock={(b) => setDel({ kind: "block", row: b })}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      </div>

      {importOpen && (
        <LoRaWANImportModal
          onClose={() => setImportOpen(false)}
          onImported={invalidate}
        />
      )}
      {modal?.kind === "netid" && (
        <NetIDModal row={modal.row} onClose={() => setModal(null)} />
      )}
      {modal?.kind === "block" && (
        <BlockModal
          netid={modal.netid}
          row={modal.row}
          onClose={() => setModal(null)}
        />
      )}
      {modal?.kind === "gateway" &&
        (modal.row ? (
          <FreshEdit
            row={modal.row}
            queryKeys={[["lorawan-gateways"]]}
            title="Edit LoRaWAN gateway"
            onClose={() => setModal(null)}
          >
            {(fresh) => (
              <GatewayModal row={fresh} onClose={() => setModal(null)} />
            )}
          </FreshEdit>
        ) : (
          <GatewayModal row={null} onClose={() => setModal(null)} />
        ))}

      <ConfirmModal
        open={del !== null}
        title="Delete LoRaWAN entry"
        message={
          <>
            Delete {delLabel}?
            {del?.kind === "netid" &&
              " Its DevAddr blocks are deleted with it."}
            {del?.kind === "gateway" &&
              " The IPAM address itself is untouched."}
          </>
        }
        tone="destructive"
        confirmLabel="Delete"
        loading={delMut.isPending}
        error={
          delMut.isError
            ? formatApiError(delMut.error, "Failed to delete")
            : null
        }
        onConfirm={() => del && delMut.mutate(del)}
        onClose={() => {
          setDel(null);
          delMut.reset();
        }}
      />
    </div>
  );
}

function RowButtons({
  what,
  canWrite,
  canDelete,
  onEdit,
  onDelete,
}: {
  what: string;
  canWrite: boolean;
  canDelete: boolean;
  onEdit: () => void;
  onDelete: () => void;
}) {
  return (
    <>
      <button
        type="button"
        disabled={!canWrite}
        onClick={onEdit}
        className="rounded p-1 text-muted-foreground hover:text-foreground disabled:opacity-40"
        title={`Edit ${what}`}
      >
        <Pencil className="h-3.5 w-3.5" />
      </button>
      <button
        type="button"
        disabled={!canDelete}
        onClick={onDelete}
        className="rounded p-1 text-muted-foreground hover:text-destructive disabled:opacity-40"
        title={`Delete ${what}`}
      >
        <Trash2 className="h-3.5 w-3.5" />
      </button>
    </>
  );
}

function NetIDRows({
  netid,
  blocks,
  canWrite,
  canDelete,
  onEdit,
  onDelete,
  onAddBlock,
  onEditBlock,
  onDeleteBlock,
}: {
  netid: LoRaWANNetID;
  blocks: LoRaWANDevAddrBlock[];
  canWrite: boolean;
  canDelete: boolean;
  onEdit: () => void;
  onDelete: () => void;
  onAddBlock: () => void;
  onEditBlock: (b: LoRaWANDevAddrBlock) => void;
  onDeleteBlock: (b: LoRaWANDevAddrBlock) => void;
}) {
  return (
    <>
      <tr className="border-b bg-muted/10">
        <td className="whitespace-nowrap px-3 py-2 font-mono font-semibold">
          {hex(netid.netid_value, 6)}
          {netid.is_public && (
            <span className="ml-2 rounded bg-sky-500/10 px-1.5 py-0.5 font-sans text-[11px] font-normal text-sky-700 dark:text-sky-400">
              public
            </span>
          )}
        </td>
        <td className="px-3 py-2">Type {netid.netid_type}</td>
        <td className="px-3 py-2">{netid.name || "—"}</td>
        <td className="whitespace-nowrap px-3 py-2 font-mono">
          {hex(netid.prefix_start_devaddr, 8)} –{" "}
          {hex(netid.prefix_end_devaddr, 8)}
        </td>
        <td className="whitespace-nowrap px-3 py-2 text-right">
          <button
            type="button"
            disabled={!canWrite}
            onClick={onAddBlock}
            className="rounded border px-2 py-0.5 text-[11px] hover:bg-accent disabled:opacity-40"
          >
            Add block
          </button>
          <RowButtons
            what="NetID"
            canWrite={canWrite}
            canDelete={canDelete}
            onEdit={onEdit}
            onDelete={onDelete}
          />
        </td>
      </tr>
      {blocks.map((b) => (
        <tr key={b.id} className="border-b last:border-0">
          <td className="px-3 py-1.5 pl-8 text-muted-foreground">block</td>
          <td className="px-3 py-1.5"></td>
          <td className="px-3 py-1.5">{b.name || "—"}</td>
          <td className="whitespace-nowrap px-3 py-1.5 font-mono">
            {hex(b.start_devaddr, 8)} – {hex(b.end_devaddr, 8)}
          </td>
          <td className="whitespace-nowrap px-3 py-1.5 text-right">
            <RowButtons
              what="block"
              canWrite={canWrite}
              canDelete={canDelete}
              onEdit={() => onEditBlock(b)}
              onDelete={() => onDeleteBlock(b)}
            />
          </td>
        </tr>
      ))}
    </>
  );
}

function ModalButtons({
  onClose,
  canSubmit,
  pending,
}: {
  onClose: () => void;
  canSubmit: boolean;
  pending: boolean;
}) {
  return (
    <div className="flex justify-end gap-2 pt-2">
      <button
        type="button"
        onClick={onClose}
        className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
      >
        Cancel
      </button>
      <button
        type="submit"
        disabled={!canSubmit}
        className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
      >
        {pending ? "Saving…" : "Save"}
      </button>
    </div>
  );
}

function NetIDModal({
  row,
  onClose,
}: {
  row: LoRaWANNetID | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [value, setValue] = useState(row ? hex(row.netid_value, 6) : "");
  const [name, setName] = useState(row?.name ?? "");
  const [isPublic, setIsPublic] = useState(row?.is_public ?? false);
  const [notes, setNotes] = useState(row?.notes ?? "");
  const [error, setError] = useState("");

  const parsed = parseHex(value);
  const valueOk = parsed !== null && parsed <= 0xffffff;

  const mut = useMutation({
    mutationFn: () => {
      const shared = { name, is_public: isPublic, notes };
      if (row) return lorawanApi.updateNetID(row.id, shared);
      return lorawanApi.createNetID({
        netid_value: parsed as number,
        ...shared,
      });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["lorawan-netids"] });
      qc.invalidateQueries({ queryKey: ["lorawan-blocks"] });
      onClose();
    },
    onError: (e) => setError(formatApiError(e, "Failed to save NetID")),
  });
  const canSubmit = valueOk && !mut.isPending;

  return (
    <Modal title={row ? "Edit NetID" : "New NetID"} onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (canSubmit) mut.mutate();
        }}
        className="space-y-3"
      >
        <Field label="NetID (24-bit, hex)">
          <input
            className={`${inputCls} font-mono`}
            value={value}
            disabled={row !== null}
            onChange={(e) => setValue(e.target.value)}
            placeholder="e.g. 0x000013"
            required
          />
        </Field>
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </Field>
        <label className="flex cursor-pointer items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={isPublic}
            onChange={(e) => setIsPublic(e.target.checked)}
          />
          Public network (Alliance-allocated NetID)
        </label>
        <Field label="Notes">
          <textarea
            className={inputCls}
            rows={2}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </Field>
        {error && (
          <FormError className="text-xs text-destructive">{error}</FormError>
        )}
        <ModalButtons
          onClose={onClose}
          canSubmit={canSubmit}
          pending={mut.isPending}
        />
      </form>
    </Modal>
  );
}

function BlockModal({
  netid,
  row,
  onClose,
}: {
  netid: LoRaWANNetID;
  row: LoRaWANDevAddrBlock | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [start, setStart] = useState(row ? hex(row.start_devaddr, 8) : "");
  const [end, setEnd] = useState(row ? hex(row.end_devaddr, 8) : "");
  const [name, setName] = useState(row?.name ?? "");
  const [notes, setNotes] = useState(row?.notes ?? "");
  const [error, setError] = useState("");

  const s = parseHex(start);
  const e = parseHex(end);
  const rangeOk = s !== null && e !== null && e >= s;

  const mut = useMutation({
    mutationFn: () => {
      const body = {
        start_devaddr: s as number,
        end_devaddr: e as number,
        name,
        notes,
      };
      return row
        ? lorawanApi.updateBlock(row.id, body)
        : lorawanApi.createBlock(netid.id, body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["lorawan-blocks"] });
      onClose();
    },
    onError: (err) => setError(formatApiError(err, "Failed to save block")),
  });
  const canSubmit = rangeOk && !mut.isPending;

  return (
    <Modal
      title={row ? "Edit DevAddr block" : "New DevAddr block"}
      onClose={onClose}
    >
      <form
        onSubmit={(ev) => {
          ev.preventDefault();
          if (canSubmit) mut.mutate();
        }}
        className="space-y-3"
      >
        <p className="text-xs text-muted-foreground">
          NetID {hex(netid.netid_value, 6)} owns{" "}
          <span className="font-mono">
            {hex(netid.prefix_start_devaddr, 8)} –{" "}
            {hex(netid.prefix_end_devaddr, 8)}
          </span>
          . A block must sit inside it and must not overlap another block.
        </p>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Start DevAddr (hex)">
            <input
              className={`${inputCls} font-mono`}
              value={start}
              onChange={(ev) => setStart(ev.target.value)}
              required
            />
          </Field>
          <Field label="End DevAddr (hex)">
            <input
              className={`${inputCls} font-mono`}
              value={end}
              onChange={(ev) => setEnd(ev.target.value)}
              required
            />
          </Field>
        </div>
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(ev) => setName(ev.target.value)}
            placeholder="e.g. tenant or region"
          />
        </Field>
        <Field label="Notes">
          <textarea
            className={inputCls}
            rows={2}
            value={notes}
            onChange={(ev) => setNotes(ev.target.value)}
          />
        </Field>
        {error && (
          <FormError className="text-xs text-destructive">{error}</FormError>
        )}
        <ModalButtons
          onClose={onClose}
          canSubmit={canSubmit}
          pending={mut.isPending}
        />
      </form>
    </Modal>
  );
}

function GatewayModal({
  row,
  onClose,
}: {
  row: LoRaWANGateway | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [ipAddressId, setIpAddressId] = useState<string | null>(
    row?.ip_address_id ?? null,
  );
  const [ipLabel, setIpLabel] = useState<string | null>(row?.address ?? null);
  const [eui, setEui] = useState(row?.gateway_eui ?? "");
  const [name, setName] = useState(row?.name ?? "");
  const [vendor, setVendor] = useState(row?.vendor ?? "");
  const [modelName, setModelName] = useState(row?.model_name ?? "");
  const [location, setLocation] = useState(row?.location ?? "");
  const [plan, setPlan] = useState<string>(row?.channel_plan ?? "");
  const [port, setPort] = useState(String(row?.port ?? LORAWAN_DEFAULT_PORT));
  const [notes, setNotes] = useState(row?.notes ?? "");
  const [error, setError] = useState("");

  const euiOk = /^[0-9a-fA-F:-]{16,23}$/.test(eui.trim());

  const mut = useMutation({
    mutationFn: () => {
      const shared = {
        name,
        vendor,
        model_name: modelName,
        location,
        channel_plan: (plan || null) as LoRaWANChannelPlan | null,
        port: Number(port.trim() || LORAWAN_DEFAULT_PORT),
        notes,
      };
      if (row) {
        const body: LoRaWANGatewayUpdate = {
          ...shared,
          gateway_eui: eui.trim(),
          ip_address_id: ipAddressId,
        };
        // Only what the operator changed, against the row read when the
        // dialog opened (#4379).
        const diff = changedFields(row, body);
        if (Object.keys(diff).length === 0) return Promise.resolve(row);
        return lorawanApi.updateGateway(row.id, diff);
      }
      const body: LoRaWANGatewayCreate = {
        ...shared,
        gateway_eui: eui.trim(),
        ip_address_id: ipAddressId,
      };
      return lorawanApi.createGateway(body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["lorawan-gateways"] });
      onClose();
    },
    onError: (e) => setError(formatApiError(e, "Failed to save gateway")),
  });
  const canSubmit = euiOk && !mut.isPending;

  return (
    <Modal
      title={row ? "Edit LoRaWAN gateway" : "New LoRaWAN gateway"}
      onClose={onClose}
      wide
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (canSubmit) mut.mutate();
        }}
        className="space-y-3"
      >
        <Field label="IPAM address (optional)">
          {ipLabel && (
            <p className="text-[11px] text-muted-foreground">
              Currently: <span className="font-mono">{ipLabel}</span>
            </p>
          )}
          <IPAddressPicker
            value={ipAddressId}
            onChange={(id, label) => {
              setIpAddressId(id);
              setIpLabel(label);
            }}
          />
        </Field>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label="Gateway EUI (EUI-64)">
            <input
              className={`${inputCls} font-mono`}
              value={eui}
              onChange={(e) => setEui(e.target.value)}
              placeholder="e.g. 0016c001ff1a2b3c"
              required
            />
          </Field>
          <Field label="Name">
            <input
              className={inputCls}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </Field>
          <Field label="Vendor">
            <input
              className={inputCls}
              value={vendor}
              onChange={(e) => setVendor(e.target.value)}
            />
          </Field>
          <Field label="Model">
            <input
              className={inputCls}
              value={modelName}
              onChange={(e) => setModelName(e.target.value)}
            />
          </Field>
          <Field label="Location">
            <input
              className={inputCls}
              value={location}
              onChange={(e) => setLocation(e.target.value)}
            />
          </Field>
          <Field label="Channel plan">
            <select
              className={inputCls}
              value={plan}
              onChange={(e) => setPlan(e.target.value)}
            >
              <option value="">Not set</option>
              {CHANNEL_PLANS.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Network server UDP port">
            <input
              className={inputCls}
              inputMode="numeric"
              value={port}
              onChange={(e) => setPort(e.target.value)}
            />
          </Field>
        </div>
        <Field label="Notes">
          <textarea
            className={inputCls}
            rows={2}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </Field>
        {error && (
          <FormError className="text-xs text-destructive">{error}</FormError>
        )}
        <ModalButtons
          onClose={onClose}
          canSubmit={canSubmit}
          pending={mut.isPending}
        />
      </form>
    </Modal>
  );
}

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";

const filterCls =
  "rounded-md border bg-background px-2 py-1 text-xs focus:outline-none focus:ring-2 focus:ring-ring";
