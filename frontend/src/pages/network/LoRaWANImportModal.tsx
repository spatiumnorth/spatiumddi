import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";

import {
  formatApiError,
  ipamApi,
  lorawanApi,
  type LoRaWANImportColumnMap,
  type LoRaWANImportCommit,
  type LoRaWANImportPreview,
  type LoRaWANImportRequest,
} from "@/lib/api";
import { countNoun } from "@/lib/count-noun";
import { Field } from "@/components/ui/field";
import { FormError } from "@/components/ui/form-error";
import { Modal } from "@/components/ui/modal";

// Gateway CSV import (#4747). Mirrors IMPORTABLE_FIELDS in
// app.services.lorawan.importer; the gateway EUI is the join key.
const FIELDS: { key: keyof LoRaWANImportColumnMap; label: string }[] = [
  { key: "gateway_eui", label: "Gateway EUI *" },
  { key: "address", label: "IP address" },
  { key: "name", label: "Name" },
  { key: "vendor", label: "Vendor" },
  { key: "model_name", label: "Model" },
  { key: "location", label: "Location" },
  { key: "channel_plan", label: "Channel plan" },
  { key: "port", label: "Port" },
  { key: "notes", label: "Notes" },
];

type Delimiter = NonNullable<LoRaWANImportRequest["delimiter"]>;

const ACTION_CLS: Record<string, string> = {
  create: "text-emerald-700 dark:text-emerald-400",
  update: "text-sky-700 dark:text-sky-400",
  skip: "text-muted-foreground",
  error: "text-destructive",
};

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-1 focus:ring-ring";

export function LoRaWANImportModal({
  onClose,
  onImported,
}: {
  onClose: () => void;
  onImported: () => void;
}) {
  const [csvText, setCsvText] = useState("");
  const [columnMap, setColumnMap] = useState<Record<string, string>>({
    gateway_eui: "EUI",
  });
  const [overwrite, setOverwrite] = useState(false);
  const [spaceId, setSpaceId] = useState("");
  const [delimiter, setDelimiter] = useState<Delimiter>(",");
  const [error, setError] = useState("");
  const [preview, setPreview] = useState<LoRaWANImportPreview | null>(null);
  const [committed, setCommitted] = useState<LoRaWANImportCommit | null>(null);

  const spacesQ = useQuery({
    queryKey: ["spaces"],
    queryFn: () => ipamApi.listSpaces(),
  });

  // A preview describes one exact request, so any edit drops it.
  const edited = () => {
    setPreview(null);
    setCommitted(null);
    setError("");
  };

  const body = (): LoRaWANImportRequest => ({
    csv_text: csvText,
    column_map: Object.fromEntries(
      Object.entries(columnMap).filter(([, v]) => v.trim() !== ""),
    ) as unknown as LoRaWANImportColumnMap,
    delimiter,
    overwrite_existing: overwrite,
    space_id: spaceId || undefined,
  });

  const previewMut = useMutation({
    mutationFn: () => lorawanApi.importPreview(body()),
    onSuccess: (res) => {
      setPreview(res);
      setCommitted(null);
      setError("");
    },
    onError: (e) => {
      setPreview(null);
      setError(formatApiError(e, "Preview failed"));
    },
  });

  const commitMut = useMutation({
    mutationFn: () => lorawanApi.importCommit(body()),
    onSuccess: (res) => {
      setCommitted(res);
      setError("");
      onImported();
    },
    onError: (e) => setError(formatApiError(e, "Import failed")),
  });

  const rows = committed?.rows ?? preview?.rows ?? [];
  const busy = previewMut.isPending || commitMut.isPending;

  return (
    <Modal title="Import LoRaWAN gateways" onClose={onClose} wide>
      <div className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Paste your gateway list as CSV with a header row. Rows are matched on
          the <strong>gateway EUI</strong>. A blank address leaves the gateway
          unanchored; an address that IPAM does not hold is a row error. Nothing
          is written until you import.
        </p>

        <Field label="CSV">
          <textarea
            className={`${inputCls} min-h-[140px] font-mono text-xs`}
            value={csvText}
            disabled={busy}
            onChange={(e) => {
              setCsvText(e.target.value);
              edited();
            }}
            placeholder={"EUI,IP,Name\n00-80-00-00-A0-00-00-01,10.30.0.5,roof"}
          />
        </Field>

        <Field label="Delimiter">
          <select
            className={inputCls}
            value={delimiter}
            disabled={busy}
            onChange={(e) => {
              setDelimiter(e.target.value as Delimiter);
              edited();
            }}
          >
            <option value=",">Comma</option>
            <option value=";">Semicolon</option>
            <option value={"\t"}>Tab</option>
            <option value="|">Pipe</option>
          </select>
        </Field>

        <div>
          <p className="mb-1 text-xs font-medium text-muted-foreground">
            Column mapping: the header in your file for each field
          </p>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            {FIELDS.map((f) => (
              <label key={f.key} className="block space-y-1 text-xs">
                <span className="block text-muted-foreground">{f.label}</span>
                <input
                  className="w-full rounded-md border bg-background px-2 py-1 text-sm"
                  value={columnMap[f.key] ?? ""}
                  disabled={busy}
                  onChange={(e) => {
                    setColumnMap((m) => ({ ...m, [f.key]: e.target.value }));
                    edited();
                  }}
                  placeholder={
                    f.key === "gateway_eui" ? "required" : "leave blank to skip"
                  }
                />
              </label>
            ))}
          </div>
        </div>

        <Field label="Match addresses in">
          <select
            className={inputCls}
            value={spaceId}
            disabled={busy}
            onChange={(e) => {
              setSpaceId(e.target.value);
              edited();
            }}
          >
            <option value="">Any IP space</option>
            {(spacesQ.data ?? []).map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        </Field>

        <label className="flex cursor-pointer items-start gap-2 rounded-md border p-3 text-sm">
          <input
            type="checkbox"
            checked={overwrite}
            disabled={busy}
            onChange={(e) => {
              setOverwrite(e.target.checked);
              edited();
            }}
            className="mt-0.5"
          />
          <span>
            Overwrite existing gateways
            <span className="block text-[11px] text-muted-foreground">
              Off by default: a registered EUI is skipped. On, its filled
              columns are updated and everything else is left alone.
            </span>
          </span>
        </label>

        {(preview || committed) && (
          <div className="rounded-md border" role="status">
            <div className="flex flex-wrap gap-3 border-b px-3 py-2 text-xs">
              <span className={ACTION_CLS.create}>
                {committed
                  ? `${committed.created} created`
                  : `${preview?.create_count} to create`}
              </span>
              <span className={ACTION_CLS.update}>
                {committed
                  ? `${committed.updated} updated`
                  : `${preview?.update_count} to update`}
              </span>
              <span className={ACTION_CLS.skip}>
                {committed
                  ? `${committed.skipped} skipped`
                  : `${preview?.skip_count} to skip`}
              </span>
              <span className={ACTION_CLS.error}>
                {countNoun(
                  committed?.errors ?? preview?.error_count ?? 0,
                  "error",
                )}
              </span>
            </div>
            <div className="max-h-56 overflow-auto">
              <table className="w-full min-w-[34rem] text-xs">
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.line} className="border-b last:border-0">
                      <td className="px-3 py-1 text-muted-foreground">
                        {r.line}
                      </td>
                      <td className="px-3 py-1 font-mono">{r.gateway_eui}</td>
                      <td className="px-3 py-1 font-mono text-muted-foreground">
                        {r.address || "—"}
                      </td>
                      <td className={`px-3 py-1 ${ACTION_CLS[r.action]}`}>
                        {r.action}
                      </td>
                      <td className="px-3 py-1 text-muted-foreground">
                        {r.reason}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {error && <FormError>{error}</FormError>}

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
          >
            {committed ? "Close" : "Cancel"}
          </button>
          <button
            type="button"
            onClick={() => previewMut.mutate()}
            disabled={!csvText.trim() || busy}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent disabled:opacity-50"
          >
            {previewMut.isPending ? "Previewing…" : "Preview"}
          </button>
          <button
            type="button"
            onClick={() => commitMut.mutate()}
            disabled={!preview || !!committed || busy}
            title={preview ? undefined : "Preview first"}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {commitMut.isPending ? "Importing…" : "Import"}
          </button>
        </div>
      </div>
    </Modal>
  );
}
