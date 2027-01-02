import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { ConfirmModal } from "@/components/ui/confirm-modal";
import { Field } from "@/components/ui/field";
import { FormError } from "@/components/ui/form-error";
import { Modal } from "@/components/ui/modal";
import {
  dnsApi,
  formatApiError,
  type DNSRecord,
  type DNSScheduledChange,
} from "@/lib/api";
import { countNoun } from "@/lib/count-noun";
import {
  buildScheduleBody,
  structFields,
  validateSchedule,
  type ScheduleForm,
  type ScheduleKind,
} from "./scheduledChangesForm";
import { pollUnlessRefused } from "@/lib/refusal";

const KIND_LABEL: Record<ScheduleKind, string> = {
  create: "Activate (create the record)",
  update: "Update the record",
  delete: "Deactivate (delete the record)",
};

/** Schedule a record change. With ``record`` the choice is update or
 *  deactivate; without one it is activate (a create). */
export function ScheduleChangeModal({
  groupId,
  zoneId,
  record,
  onClose,
}: {
  groupId: string;
  zoneId: string;
  record: DNSRecord | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [f, setF] = useState<ScheduleForm>({
    kind: record ? "update" : "create",
    when: "",
    name: "",
    recordType: "A",
    value: "",
    ttl: "",
    priority: record?.priority != null ? String(record.priority) : "",
    weight: record?.weight != null ? String(record.weight) : "",
    port: record?.port != null ? String(record.port) : "",
  });
  const [error, setError] = useState<string | null>(null);
  const mut = useMutation({
    mutationFn: () =>
      dnsApi.createScheduledChange(
        groupId,
        zoneId,
        buildScheduleBody(f, record),
      ),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-scheduled-changes", zoneId] });
      onClose();
    },
    onError: (e) =>
      setError(formatApiError(e, "Could not schedule the change")),
  });
  const set = (patch: Partial<ScheduleForm>) =>
    setF((p) => ({ ...p, ...patch }));
  const { usesPriority, isSrv } = structFields(
    record ? record.record_type : f.recordType,
  );
  const kinds: ScheduleKind[] = record ? ["update", "delete"] : ["create"];

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const bad = validateSchedule(f, new Date(), record);
    setError(bad);
    if (!bad) mut.mutate();
  };

  return (
    <Modal
      title={
        record
          ? `Schedule change: ${record.name} ${record.record_type}`
          : "Schedule a new record"
      }
      onClose={onClose}
    >
      <form onSubmit={submit} className="space-y-3">
        {record && (
          <Field label="Change">
            <select
              className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
              value={f.kind}
              onChange={(e) => set({ kind: e.target.value as ScheduleKind })}
            >
              {kinds.map((k) => (
                <option key={k} value={k}>
                  {KIND_LABEL[k]}
                </option>
              ))}
            </select>
          </Field>
        )}
        <Field
          label="Apply at"
          hint={`Your local time (${Intl.DateTimeFormat().resolvedOptions().timeZone}); stored as UTC.`}
        >
          <input
            type="datetime-local"
            className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
            value={f.when}
            onChange={(e) => set({ when: e.target.value })}
          />
        </Field>
        {f.kind === "create" && (
          <>
            <Field label="Name">
              <input
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                value={f.name}
                onChange={(e) => set({ name: e.target.value })}
              />
            </Field>
            <Field label="Type">
              <input
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                value={f.recordType}
                onChange={(e) => set({ recordType: e.target.value })}
              />
            </Field>
          </>
        )}
        {f.kind !== "delete" && (
          <>
            <Field
              label="Value"
              hint={
                f.kind === "update"
                  ? "Leave empty to keep the value."
                  : undefined
              }
            >
              <input
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                value={f.value}
                onChange={(e) => set({ value: e.target.value })}
              />
            </Field>
            {usesPriority && (
              <Field label="Priority">
                <input
                  className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                  inputMode="numeric"
                  value={f.priority}
                  onChange={(e) => set({ priority: e.target.value })}
                />
              </Field>
            )}
            {isSrv && (
              <>
                <Field label="Weight">
                  <input
                    className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                    inputMode="numeric"
                    value={f.weight}
                    onChange={(e) => set({ weight: e.target.value })}
                  />
                </Field>
                <Field label="Port">
                  <input
                    className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                    inputMode="numeric"
                    value={f.port}
                    onChange={(e) => set({ port: e.target.value })}
                  />
                </Field>
              </>
            )}
            <Field label="TTL (seconds)">
              <input
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                inputMode="numeric"
                value={f.ttl}
                onChange={(e) => set({ ttl: e.target.value })}
              />
            </Field>
          </>
        )}
        <FormError className="text-sm">{error}</FormError>
        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={mut.isPending}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground disabled:opacity-50"
          >
            {mut.isPending ? "Scheduling…" : "Schedule"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

const ACTION_WORD: Record<DNSScheduledChange["action"], string> = {
  create: "Activate",
  update: "Update",
  delete: "Deactivate",
};

/** A zone's scheduled changes: pending, finished, failed and cancelled. */
export function ScheduledChangesPanel({
  groupId,
  zoneId,
  canWrite,
  blockedReason,
  onSchedule,
}: {
  groupId: string;
  zoneId: string;
  canWrite: boolean;
  /** Why this zone takes no scheduled change, if it takes none (#6558). A
   *  change already pending can still be cancelled. */
  blockedReason?: string;
  onSchedule: () => void;
}) {
  const qc = useQueryClient();
  const [toCancel, setToCancel] = useState<DNSScheduledChange | null>(null);
  const [limit, setLimit] = useState(100);
  // What is still to come comes first and from its own query, so a long
  // history of finished changes cannot push a pending one off the panel (#5699).
  const pendingQ = useQuery({
    queryKey: ["dns-scheduled-changes", zoneId, "pending"],
    // Every pending change is what the operator must act on, so page through
    // all of them rather than stop at the API's page-size cap.
    queryFn: async () => {
      const first = await dnsApi.listScheduledChanges(groupId, zoneId, {
        state: "pending",
        page_size: 1000,
      });
      const items = [...first.items];
      for (let page = 2; items.length < first.total && page <= 100; page++) {
        const next = await dnsApi.listScheduledChanges(groupId, zoneId, {
          state: "pending",
          page_size: 1000,
          page,
        });
        if (next.items.length === 0) break;
        items.push(...next.items);
      }
      return { ...first, items };
    },
    refetchInterval: pollUnlessRefused(30_000),
  });
  // The rest, latest first; the pending rows in it are dropped below.
  const recentQ = useQuery({
    queryKey: ["dns-scheduled-changes", zoneId, "recent", limit],
    queryFn: () =>
      dnsApi.listScheduledChanges(groupId, zoneId, {
        newest_first: true,
        page_size: Math.min(limit, 1000),
      }),
    refetchInterval: pollUnlessRefused(30_000),
  });
  const data = pendingQ.data && recentQ.data ? recentQ.data : undefined;
  const isError = pendingQ.isError || recentQ.isError;
  const error = pendingQ.error ?? recentQ.error;
  const cancel = useMutation({
    mutationFn: (c: DNSScheduledChange) =>
      dnsApi.cancelScheduledChange(groupId, zoneId, c.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-scheduled-changes", zoneId] });
      setToCancel(null);
    },
  });
  const pendingItems = (pendingQ.data?.items ?? []).filter(
    (c) => c.state === "pending",
  );
  const finishedItems = (recentQ.data?.items ?? []).filter(
    (c) => c.state !== "pending",
  );
  const items = [...pendingItems, ...finishedItems];
  const pending = pendingQ.data?.total ?? pendingItems.length;
  const finishedTotal = Math.max(
    0,
    (recentQ.data?.total ?? 0) - (pendingQ.data?.total ?? 0),
  );

  return (
    <section
      className="rounded-lg border max-md:overflow-x-auto"
      aria-label="Scheduled changes"
    >
      <div className="flex items-center justify-between px-5 py-3">
        <h3 className="text-sm font-semibold">
          Scheduled changes
          {data ? (
            <span className="ml-2 font-normal text-muted-foreground">
              {countNoun(pending, "pending change")}
            </span>
          ) : null}
        </h3>
        {canWrite && (
          <button
            type="button"
            onClick={onSchedule}
            disabled={!!blockedReason}
            title={blockedReason}
            className="rounded-md border px-3 py-1 text-xs disabled:cursor-not-allowed disabled:opacity-50"
          >
            Schedule change
          </button>
        )}
      </div>
      {isError && (
        <FormError className="px-5 pb-3">
          {formatApiError(error, "Could not load scheduled changes")}
        </FormError>
      )}
      {data && items.length === 0 && (
        <p className="px-5 pb-3 text-sm text-muted-foreground">
          No changes scheduled.{" "}
          {blockedReason ??
            (canWrite
              ? "Use a record's menu to schedule an update or deactivation, or Schedule change to activate a new record."
              : "Scheduling a change needs write permission on DNS records.")}
        </p>
      )}
      {items.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="border-t text-left text-xs text-muted-foreground">
              <th className="px-5 py-1.5">When</th>
              <th className="px-2 py-1.5">Change</th>
              <th className="px-2 py-1.5">Record</th>
              <th className="px-2 py-1.5">State</th>
              <th className="px-2 py-1.5" />
            </tr>
          </thead>
          <tbody>
            {items.map((c) => (
              <tr key={c.id} className="border-t">
                <td className="px-5 py-1.5 whitespace-nowrap">
                  {new Date(c.scheduled_at).toLocaleString()}
                </td>
                <td className="px-2 py-1.5">{ACTION_WORD[c.action]}</td>
                <td className="px-2 py-1.5 font-mono">{c.record_label}</td>
                <td className="px-2 py-1.5">
                  <span className="capitalize">{c.state}</span>
                  {c.result_message && c.state !== "executed" && (
                    <span className="block text-xs text-muted-foreground">
                      {c.result_message}
                    </span>
                  )}
                </td>
                <td className="px-2 py-1.5 text-right">
                  {c.state === "pending" && canWrite && (
                    <button
                      type="button"
                      onClick={() => setToCancel(c)}
                      className="text-xs text-destructive hover:underline"
                    >
                      Cancel
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {finishedItems.length < finishedTotal && (
        <div className="flex items-center gap-3 border-t px-5 py-2 text-xs text-muted-foreground">
          <span>
            Showing the latest {finishedItems.length} of {finishedTotal}{" "}
            finished changes.
          </span>
          <button
            type="button"
            onClick={() => setLimit((l) => l + 100)}
            className="text-primary hover:underline"
          >
            Show more
          </button>
        </div>
      )}
      <ConfirmModal
        open={toCancel !== null}
        title="Cancel scheduled change"
        message={
          toCancel
            ? `${ACTION_WORD[toCancel.action]} ${toCancel.record_label} at ${new Date(toCancel.scheduled_at).toLocaleString()} will not run.`
            : ""
        }
        confirmLabel="Cancel change"
        cancelLabel="Keep it"
        tone="destructive"
        loading={cancel.isPending}
        error={cancel.isError ? formatApiError(cancel.error) : null}
        onConfirm={() => toCancel && cancel.mutate(toCancel)}
        onClose={() => {
          cancel.reset();
          setToCancel(null);
        }}
      />
    </section>
  );
}
