import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Mail, Pencil, Plus, Send, Trash2 } from "lucide-react";

import {
  formatApiError,
  reportSchedulesApi,
  type ReportScheduleRead,
  type ReportScheduleWrite,
} from "@/lib/api";
import { usePermissions, permissionGate } from "@/hooks/usePermissions";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { FormError } from "@/components/ui/form-error";
import { FreshEdit } from "@/components/FreshEdit";
import { ListReadError } from "@/components/ui/list-read-error";
import { changedFields } from "@/hooks/useFreshRow";
import { HeaderButton } from "@/components/ui/header-button";
import { Modal } from "@/components/ui/modal";
import { Toggle } from "@/components/ui/toggle";

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";
const DAYS = [
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
  "Saturday",
  "Sunday",
];

function when(s: ReportScheduleRead): string {
  const hh = `${String(s.hour_utc).padStart(2, "0")}:00 UTC`;
  return s.cadence === "weekly"
    ? `Weekly, ${DAYS[s.day_of_week ?? 0]} ${hh}`
    : `Monthly, day ${s.day_of_month} ${hh}`;
}

/**
 * Scheduled report email (#4494). Lists the schedules and lets an operator
 * with `report_schedule` grants create, edit, delete and "Send now". Each run
 * renders with the schedule owner's permissions, mailed through an SMTP
 * target configured under Settings.
 */
export function ReportSchedulesPanel() {
  const qc = useQueryClient();
  const { can } = usePermissions();
  const canRead = can("read", "report_schedule");
  const canWrite = can("write", "report_schedule");
  const canDelete = can("delete", "report_schedule");
  const [editing, setEditing] = useState<ReportScheduleRead | "new" | null>(
    null,
  );
  const [removing, setRemoving] = useState<ReportScheduleRead | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const list = useQuery({
    queryKey: ["report-schedules"],
    queryFn: reportSchedulesApi.list,
    enabled: canRead,
  });
  const kinds = useQuery({
    queryKey: ["report-schedule-kinds"],
    queryFn: reportSchedulesApi.kinds,
    enabled: canRead,
  });
  const labelOf = (k: string) =>
    kinds.data?.find((x) => x.kind === k)?.label ?? k;

  const sendNow = useMutation({
    mutationFn: (id: string) => reportSchedulesApi.sendNow(id),
    onSuccess: (r) => {
      setNotice(
        r.status === "ok"
          ? "Report sent."
          : `Report not sent (${r.status}): ${r.error ?? ""}`,
      );
      qc.invalidateQueries({ queryKey: ["report-schedules"] });
    },
    onError: (e) => setNotice(formatApiError(e, "Send failed")),
  });
  const remove = useMutation({
    mutationFn: (id: string) => reportSchedulesApi.remove(id),
    onSuccess: () => {
      setRemoving(null);
      qc.invalidateQueries({ queryKey: ["report-schedules"] });
    },
  });

  if (!canRead) return null;
  const items = list.data?.items ?? [];

  return (
    <div className="rounded-lg border bg-card" data-testid="report-schedules">
      <div className="flex items-start justify-between gap-2 border-b p-4">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            <Mail className="h-4 w-4" /> Scheduled delivery
          </h2>
          <p className="mt-1 text-xs text-muted-foreground">
            Email a report weekly or monthly (UTC), through an SMTP target from
            Settings. Each run uses its owner&apos;s permissions.
          </p>
        </div>
        <HeaderButton
          onClick={() => setEditing("new")}
          {...permissionGate(
            canWrite,
            "You need write on report_schedule to add a schedule.",
          )}
        >
          <Plus className="h-3.5 w-3.5" /> New schedule
        </HeaderButton>
      </div>
      <div className="p-4 text-sm">
        {notice && (
          <p role="status" className="mb-3 text-xs text-muted-foreground">
            {notice}
          </p>
        )}
        {list.isError ? (
          <ListReadError error={list.error} what="scheduled reports" />
        ) : items.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            No scheduled reports yet.
          </p>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="text-muted-foreground">
              <tr>
                <th className="py-1 pr-3">Name</th>
                <th className="pr-3">Report</th>
                <th className="pr-3">When</th>
                <th className="pr-3">Recipients</th>
                <th className="pr-3">Last run</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {items.map((s) => (
                <tr key={s.id} className="border-t align-top">
                  <td className="py-2 pr-3 font-medium">
                    {s.name}
                    {!s.enabled && (
                      <span className="ml-1 text-muted-foreground">
                        (disabled)
                      </span>
                    )}
                  </td>
                  <td className="pr-3">{labelOf(s.report_kind)}</td>
                  <td className="pr-3">{when(s)}</td>
                  <td className="pr-3">{s.recipients.join(", ")}</td>
                  <td className="pr-3">
                    {s.last_status === null ? (
                      "Never"
                    ) : (
                      <span
                        role="status"
                        className={
                          s.last_status === "ok" ? "" : "text-destructive"
                        }
                        title={s.last_error ?? undefined}
                      >
                        {s.last_status}
                      </span>
                    )}
                  </td>
                  <td className="whitespace-nowrap py-1 text-right">
                    <button
                      type="button"
                      aria-label={`Send ${s.name} now`}
                      className="p-1 disabled:opacity-40"
                      onClick={() => sendNow.mutate(s.id)}
                      {...permissionGate(
                        canWrite && !sendNow.isPending,
                        "You need write on report_schedule.",
                      )}
                    >
                      <Send className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Edit ${s.name}`}
                      className="p-1 disabled:opacity-40"
                      onClick={() => setEditing(s)}
                      {...permissionGate(
                        canWrite,
                        "You need write on report_schedule.",
                      )}
                    >
                      <Pencil className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete ${s.name}`}
                      className="p-1 disabled:opacity-40"
                      onClick={() => setRemoving(s)}
                      {...permissionGate(
                        canDelete,
                        "You need delete on report_schedule.",
                      )}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {editing === "new" && (
        <ScheduleModal
          existing={null}
          kinds={kinds.data ?? []}
          onClose={() => setEditing(null)}
        />
      )}
      {editing !== null && editing !== "new" && (
        <FreshEdit
          row={editing}
          queryKeys={[["report-schedules"]]}
          title="Edit scheduled report"
          onClose={() => setEditing(null)}
        >
          {(fresh) => (
            <ScheduleModal
              existing={fresh}
              kinds={kinds.data ?? []}
              onClose={() => setEditing(null)}
            />
          )}
        </FreshEdit>
      )}
      <ConfirmModal
        open={removing !== null}
        title="Delete scheduled report"
        message={`Delete "${removing?.name ?? ""}"? It will no longer be emailed.`}
        confirmLabel="Delete"
        tone="destructive"
        loading={remove.isPending}
        error={
          remove.error ? formatApiError(remove.error, "Delete failed") : null
        }
        onConfirm={() => removing && remove.mutate(removing.id)}
        onClose={() => {
          remove.reset();
          setRemoving(null);
        }}
      />
    </div>
  );
}

function ScheduleModal({
  existing,
  kinds,
  onClose,
}: {
  existing: ReportScheduleRead | null;
  kinds: { kind: string; label: string }[];
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const targets = useQuery({
    queryKey: ["report-schedule-smtp-targets"],
    queryFn: reportSchedulesApi.smtpTargets,
  });
  const [name, setName] = useState(existing?.name ?? "");
  const [kind, setKind] = useState(
    existing?.report_kind ?? kinds[0]?.kind ?? "top_subnets_by_utilization",
  );
  const [format, setFormat] = useState<"csv" | "inline">(
    existing?.format ?? "csv",
  );
  const [cadence, setCadence] = useState<"weekly" | "monthly">(
    existing?.cadence ?? "weekly",
  );
  const [dow, setDow] = useState(existing?.day_of_week ?? 0);
  const [dom, setDom] = useState(existing?.day_of_month ?? 1);
  const [hour, setHour] = useState(existing?.hour_utc ?? 8);
  const [recipients, setRecipients] = useState(
    (existing?.recipients ?? []).join(", "),
  );
  const [target, setTarget] = useState(existing?.smtp_target_id ?? "");
  const [enabled, setEnabled] = useState(existing?.enabled ?? true);
  const [error, setError] = useState<string | null>(null);

  const save = useMutation({
    mutationFn: () => {
      const smtp = target || targets.data?.[0]?.id || "";
      if (!name.trim()) throw new Error("Name is required");
      if (!smtp) throw new Error("Choose an SMTP target");
      const body: ReportScheduleWrite = {
        name: name.trim(),
        report_kind: kind,
        format,
        cadence,
        day_of_week: cadence === "weekly" ? dow : null,
        day_of_month: cadence === "monthly" ? dom : null,
        hour_utc: hour,
        recipients: recipients
          .split(/[,;\s]+/)
          .map((r) => r.trim())
          .filter(Boolean),
        smtp_target_id: smtp,
        enabled,
      };
      if (!existing) return reportSchedulesApi.create(body);
      // Only what the operator changed, against the row read on open (#4379).
      const patch = changedFields(existing, body);
      return Object.keys(patch).length === 0
        ? Promise.resolve(existing)
        : reportSchedulesApi.update(existing.id, patch);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["report-schedules"] });
      onClose();
    },
    onError: (e) => setError(formatApiError(e, "Save failed")),
  });

  return (
    <Modal
      onClose={onClose}
      title={existing ? "Edit scheduled report" : "New scheduled report"}
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          setError(null);
          save.mutate();
        }}
      >
        <label className="block space-y-1 text-xs font-medium">
          Name
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label className="block space-y-1 text-xs font-medium">
          Report
          <select
            className={inputCls}
            value={kind}
            onChange={(e) => setKind(e.target.value)}
          >
            {kinds.map((k) => (
              <option key={k.kind} value={k.kind}>
                {k.label}
              </option>
            ))}
          </select>
        </label>
        <div className="grid grid-cols-3 gap-3">
          <label className="block space-y-1 text-xs font-medium">
            Cadence
            <select
              className={inputCls}
              value={cadence}
              onChange={(e) => setCadence(e.target.value as "weekly")}
            >
              <option value="weekly">Weekly</option>
              <option value="monthly">Monthly</option>
            </select>
          </label>
          {cadence === "weekly" ? (
            <label className="block space-y-1 text-xs font-medium">
              Day
              <select
                className={inputCls}
                value={dow}
                onChange={(e) => setDow(Number(e.target.value))}
              >
                {DAYS.map((d, i) => (
                  <option key={d} value={i}>
                    {d}
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <label className="block space-y-1 text-xs font-medium">
              Day of month (1-28)
              <input
                type="number"
                min={1}
                max={28}
                className={inputCls}
                value={dom}
                onChange={(e) => setDom(Number(e.target.value))}
              />
            </label>
          )}
          <label className="block space-y-1 text-xs font-medium">
            Hour (UTC)
            <input
              type="number"
              min={0}
              max={23}
              className={inputCls}
              value={hour}
              onChange={(e) => setHour(Number(e.target.value))}
            />
          </label>
        </div>
        <label className="block space-y-1 text-xs font-medium">
          Recipients (comma separated)
          <input
            className={inputCls}
            value={recipients}
            onChange={(e) => setRecipients(e.target.value)}
          />
        </label>
        <div className="grid grid-cols-2 gap-3">
          <label className="block space-y-1 text-xs font-medium">
            Send through
            <select
              className={inputCls}
              value={target || targets.data?.[0]?.id || ""}
              onChange={(e) => setTarget(e.target.value)}
            >
              {(targets.data ?? []).map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                  {t.enabled ? "" : " (disabled)"}
                </option>
              ))}
            </select>
          </label>
          <label className="block space-y-1 text-xs font-medium">
            Format
            <select
              className={inputCls}
              value={format}
              onChange={(e) => setFormat(e.target.value as "csv")}
            >
              <option value="csv">CSV attachment + table in the mail</option>
              <option value="inline">Table in the mail only</option>
            </select>
          </label>
        </div>
        {targets.data?.length === 0 && (
          <p className="text-xs text-muted-foreground">
            No SMTP target yet: add one under Settings, Audit forwarding.
          </p>
        )}
        <div className="flex items-center gap-2 text-xs">
          <Toggle
            id="rs-enabled"
            checked={enabled}
            onChange={setEnabled}
            label="Enabled"
          />
          <label htmlFor="rs-enabled">Enabled</label>
        </div>
        <FormError>{error}</FormError>
        <div className="flex justify-end gap-2">
          <HeaderButton type="button" onClick={onClose}>
            Cancel
          </HeaderButton>
          <HeaderButton type="submit" disabled={save.isPending}>
            Save
          </HeaderButton>
        </div>
      </form>
    </Modal>
  );
}
