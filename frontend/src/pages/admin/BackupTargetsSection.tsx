import { armRemovalFocus } from "@/components/ui/focus-return";
import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  Loader2,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  ServerCrash,
  Trash2,
  Wifi,
  X,
} from "lucide-react";

import {
  backupTargetsApi,
  formatApiError,
  type BackupArchiveListing,
  type BackupCleanupResult,
  type BackupTarget,
  type BackupTargetCreate,
  type BackupTargetKind,
  type BackupTargetUpdate,
} from "@/lib/api";
import { useConfirmAction } from "@/components/ui/use-confirm-action";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { useCredentialReask } from "@/hooks/useCredentialReask";
import {
  clearRestoreInFlight,
  markRestoreInFlight,
  settleRestoreNote,
} from "@/lib/restoreInFlight";
import { useModalDialog } from "@/components/ui/use-draggable-modal";
import { ListReadError } from "@/components/ui/list-read-error";
import { urlKindOf } from "./backupGitUrl";
import { BackupSectionsPicker } from "./BackupSectionsPicker";
import { SecretsExcludedNotice } from "./SecretsExcludedNotice";
import { AccessRestrictionNotice } from "./AccessRestrictionNotice";
import { isSecretsExcluded } from "./secretsExcluded";
import { FormError } from "@/components/ui/form-error";
import { Modal } from "@/components/ui/modal";
import { StepUpSection } from "@/components/StepUpSection";
import { isStepUpRequired, stepUpBody } from "@/lib/stepup";
import { FreshRowError } from "@/components/FreshRowError";
import { changedFields, refetchRow, useFreshRow } from "@/hooks/useFreshRow";
import { disabledBecause } from "@/hooks/usePermissions";

/**
 * Backup Targets section on the Backup admin page (issue #117
 * Phase 1b). Lists configured destinations with last-run state +
 * next-run schedule, plus per-row Run / Test / Edit / Delete and
 * a per-row Archives drawer that lists what's currently stored.
 *
 * The kind picker reflects on ``GET /backup/targets/kinds`` so
 * any new driver (Tier 1 local/S3/SCP/Azure, Tier 2 SMB/FTP/GCS,
 * future kinds) appears without frontend changes once
 * registered server-side.
 */

// Friendly preset list for the schedule dropdown. UTC times so
// operators don't have to think about TZ when they pick "daily
// at 02:00". Same expressions croniter parses on the backend.
const CRON_PRESETS: { label: string; value: string }[] = [
  { label: "Hourly", value: "0 * * * *" },
  { label: "Every 6 hours", value: "0 */6 * * *" },
  { label: "Every 12 hours", value: "0 */12 * * *" },
  { label: "Daily 02:00 UTC", value: "0 2 * * *" },
  { label: "Daily 04:00 UTC", value: "0 4 * * *" },
  { label: "Weekly Sunday 03:00 UTC", value: "0 3 * * 0" },
  { label: "Monthly 1st 03:00 UTC", value: "0 3 1 * *" },
];

// Config keys that decide where a stored credential is sent (#4135); the
// same list the API compares before accepting an edit.
const BACKUP_DESTINATION_KEYS = [
  "host",
  "port",
  "server",
  "url",
  "endpoint_url",
  "account_name",
];

const TRANSPORT_REASK_HINT =
  "Re-enter the credential: the connection settings changed to a less protected transport.";
const TRANSPORT_REASK_PLACEHOLDER = "re-enter for the changed transport";
const HOSTKEYS_REASK_HINT =
  "Re-enter the credential: the trusted host keys (known_hosts) changed.";
const HOSTKEYS_REASK_PLACEHOLDER = "re-enter for the changed host keys";
const CA_REASK_HINT =
  "Re-enter the credential: the trusted CA certificate changed.";
const CA_REASK_PLACEHOLDER = "re-enter for the changed CA certificate";

const cfgText = (
  c: Record<string, unknown> | undefined,
  key: string,
  dflt: string,
) => {
  const v = c?.[key];
  return (typeof v === "string" && v.trim() ? v : dflt).trim().toLowerCase();
};

// How well a destination protects a credential in transit (higher is better);
// the same ranking the API applies, defaults included.
function transportLevel(
  kind: string,
  c: Record<string, unknown> | undefined,
): number {
  if (kind === "ftp") {
    if (!["ftps_explicit", "ftps_implicit"].includes(cfgText(c, "mode", "ftp")))
      return 0;
    return cfgText(c, "verify_tls", "true") !== "false" ? 2 : 1;
  }
  if (kind === "https_put" || kind === "webdav")
    return cfgText(c, "verify_tls", "true") !== "false" ? 1 : 0;
  if (kind === "scp")
    return cfgText(c, "host_key_check", "known_hosts") === "insecure_skip"
      ? 0
      : 1;
  return 1;
}

// A weaker transport, or other trusted host keys, ask for the stored
// credential again exactly as a new host does (the API refuses otherwise).
function isWeaker(
  kind: string,
  edited: Record<string, unknown>,
  stored: Record<string, unknown> | undefined,
): boolean {
  return transportLevel(kind, edited) < transportLevel(kind, stored);
}

function hostKeysChanged(
  kind: string,
  edited: Record<string, unknown>,
  stored: Record<string, unknown> | undefined,
): boolean {
  return (
    (kind === "scp" || kind === "git") &&
    String(edited.known_hosts ?? "") !== String(stored?.known_hosts ?? "")
  );
}

// #5701 — the CA a git destination trusts counts like its host keys.
function caBundleChanged(
  kind: string,
  edited: Record<string, unknown>,
  stored: Record<string, unknown> | undefined,
): boolean {
  return (
    kind === "git" &&
    String(edited.ca_bundle ?? "") !== String(stored?.ca_bundle ?? "")
  );
}

function transportReask(
  kind: string,
  edited: Record<string, unknown>,
  stored: Record<string, unknown> | undefined,
): string {
  return isWeaker(kind, edited, stored) ||
    hostKeysChanged(kind, edited, stored) ||
    caBundleChanged(kind, edited, stored)
    ? "changed"
    : "";
}

// Settings the API reads as numbers (#3946). The form holds every value as
// text; a whole number in one of these goes out as a number, anything else
// as typed so the API refuses it by name.
const NUMERIC_CONFIG_FIELDS = new Set([
  "port",
  "object_lock_days",
  "version",
  "uid",
  "gid",
  "timeout_s",
  "max_archive_mb",
]);

function typedConfig(config: Record<string, string>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(config).map(([k, v]) => [
      k,
      NUMERIC_CONFIG_FIELDS.has(k) && /^\d+$/.test(v.trim())
        ? Number(v.trim())
        : v,
    ]),
  );
}

export function BackupTargetsSection() {
  const qc = useQueryClient();
  const targetsQ = useQuery({
    queryKey: ["backup-targets"],
    queryFn: backupTargetsApi.list,
  });
  const [editing, setEditing] = useState<
    { mode: "create" } | { mode: "edit"; target: BackupTarget } | null
  >(null);

  return (
    <section className="rounded-lg border bg-card p-5">
      <div className="mb-3 flex items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold">Scheduled targets</h2>
          <p className="text-xs text-muted-foreground">
            Build backups on a cron schedule and write them to a destination.
            Add target lists every destination kind this build supports.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setEditing({ mode: "create" })}
          className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90"
        >
          <Plus className="h-3.5 w-3.5" />
          Add target
        </button>
      </div>

      {targetsQ.isLoading ? (
        <div className="rounded-md border border-dashed px-3 py-4 text-center text-xs text-muted-foreground">
          <Loader2 className="mr-1 inline h-3.5 w-3.5 animate-spin" />
          Loading…
        </div>
      ) : targetsQ.isError ? (
        <div className="rounded-md border border-dashed px-3 py-2 text-xs">
          <ListReadError error={targetsQ.error} what="backup targets" />
        </div>
      ) : (targetsQ.data ?? []).length === 0 ? (
        <div className="rounded-md border border-dashed px-3 py-4 text-center text-xs text-muted-foreground">
          No backup targets configured. Click <strong>Add target</strong> to
          schedule a recurring backup; its <strong>Kind</strong> list shows
          every destination it can write to.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
          {(targetsQ.data ?? []).map((t) => (
            <TargetRow
              key={t.id}
              target={t}
              onEdit={() => setEditing({ mode: "edit", target: t })}
              onAfterChange={() =>
                qc.invalidateQueries({ queryKey: ["backup-targets"] })
              }
            />
          ))}
        </div>
      )}

      {editing && (
        <EditableTargetForm
          mode={editing.mode}
          row={editing.mode === "edit" ? editing.target : undefined}
          onClose={() => setEditing(null)}
          onSaved={() => {
            qc.invalidateQueries({ queryKey: ["backup-targets"] });
            setEditing(null);
          }}
        />
      )}
    </section>
  );
}

// ── Target row ─────────────────────────────────────────────────────────

function TargetRow({
  target,
  onEdit,
  onAfterChange,
}: {
  target: BackupTarget;
  onEdit: () => void;
  onAfterChange: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const runMut = useMutation({
    mutationFn: () => backupTargetsApi.runNow(target.id),
    onSettled: onAfterChange,
  });
  const testMut = useMutation({
    mutationFn: () => backupTargetsApi.test(target.id),
  });
  const confirmDelete = useConfirmAction<BackupTarget>();
  const deleteMut = useMutation({
    mutationFn: () => backupTargetsApi.remove(target.id),
    onSuccess: onAfterChange,
  });

  return (
    <div className="rounded-md border">
      <div className="flex items-center gap-2 px-3 py-2">
        <button
          type="button"
          onClick={() => setExpanded(!expanded)}
          className="rounded p-1 hover:bg-accent"
          title={expanded ? "Collapse" : "Expand archives"}
        >
          {expanded ? (
            <ChevronDown className="h-3.5 w-3.5" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5" />
          )}
        </button>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="font-medium">{target.name}</span>
            <KindBadge kind={target.kind} />
            {!target.enabled && <DisabledBadge />}
            <StatusBadge status={target.last_run_status} />
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-0.5 text-[11px] text-muted-foreground">
            {target.schedule_cron ? (
              <span>
                schedule:{" "}
                <code className="font-mono">{target.schedule_cron}</code>
              </span>
            ) : (
              <span className="opacity-70">manual only</span>
            )}
            {target.next_run_at && target.enabled && target.schedule_cron && (
              <span>next: {new Date(target.next_run_at).toLocaleString()}</span>
            )}
            {target.last_run_at && (
              <span>
                last: {new Date(target.last_run_at).toLocaleString()}{" "}
                {/* A run settled by a restore has no size (#6725). */}
                {target.last_run_filename && target.last_run_bytes != null && (
                  <code className="font-mono">
                    (
                    {target.last_run_bytes / 1024 / 1024 < 1
                      ? `${target.last_run_bytes} B`
                      : `${(target.last_run_bytes / 1024 / 1024).toFixed(2)} MB`}
                    )
                  </code>
                )}
                {target.last_run_node && (
                  <span
                    title={
                      target.kind === "local_volume"
                        ? "A local volume is per node on a multi-node appliance: this archive is on this node's disk, and only this node's api can list, download or restore it."
                        : "The node whose pod wrote this archive."
                    }
                  >
                    {" "}
                    on node{" "}
                    <code className="font-mono">{target.last_run_node}</code>
                  </span>
                )}
              </span>
            )}
            {target.retention_keep_last_n != null && (
              <span>retain: last {target.retention_keep_last_n}</span>
            )}
            {target.retention_keep_days != null && (
              <span>retain: {target.retention_keep_days} d</span>
            )}
            {target.write_only && (
              <span
                className="rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 text-emerald-700 dark:text-emerald-300"
                title="SpatiumDDI writes archives here but never deletes them. Retention is the destination's own policy, and restore drills cannot verify it from this side."
              >
                write-only
              </span>
            )}
          </div>
          {target.last_run_error && (
            <div className="mt-1 line-clamp-2 text-[11px] text-destructive">
              {target.last_run_error}
            </div>
          )}
        </div>
        <div className="flex items-center gap-1">
          <IconButton
            title="Run now"
            description="Starts a backup of this target now, outside its schedule."
            icon={
              runMut.isPending ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )
            }
            onClick={() => runMut.mutate()}
            disabled={!target.enabled || runMut.isPending}
            disabledReason={
              target.enabled
                ? undefined
                : "Target is disabled; enable it in Edit to run a backup."
            }
          />
          <IconButton
            title="Test connection"
            description="Writes and removes a tiny test file at the destination to check it is reachable. No backup is made."
            icon={
              testMut.isPending ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Wifi className="h-3.5 w-3.5" />
              )
            }
            onClick={() => testMut.mutate()}
            disabled={testMut.isPending}
          />
          <IconButton
            title="Edit"
            icon={<Pencil className="h-3.5 w-3.5" />}
            onClick={onEdit}
          />
          <IconButton
            title="Delete"
            description="Removes this target after you confirm. Archives already stored at the destination are kept."
            icon={<Trash2 className="h-3.5 w-3.5 text-destructive" />}
            onClick={() => confirmDelete.ask(target)}
          />
        </div>
      </div>
      {/* A refused request (403, 404, 409 …) never reaches the ``data``
          panels below; show the API's reason (#2203), announced (#4404). */}
      {(
        [
          [runMut, "run failed"],
          [testMut, "test failed"],
        ] as const
      ).map(([m, fallback]) =>
        m.isError ? (
          <FormError
            key={fallback}
            className="border-t bg-destructive/5 px-3 py-1.5"
          >
            <ServerCrash className="mr-1 inline h-3.5 w-3.5" />
            {formatApiError(m.error, fallback)}
          </FormError>
        ) : null,
      )}
      {testMut.data && !testMut.data.ok && (
        <FormError className="border-t bg-destructive/5 px-3 py-1.5">
          <ServerCrash className="mr-1 inline h-3.5 w-3.5" />
          {testMut.data.error || "failed"}
        </FormError>
      )}
      {testMut.data?.ok && (
        <div
          role="status"
          className={`border-t px-3 py-1.5 text-xs ${
            testMut.data.warning
              ? "bg-amber-500/5 text-amber-700 dark:text-amber-300"
              : "bg-emerald-500/5 text-emerald-700 dark:text-emerald-300"
          }`}
        >
          <CheckCircle2 className="mr-1 inline h-3.5 w-3.5" />
          {testMut.data.detail || "ok"}
          {testMut.data.warning && (
            <p className="mt-1">
              <strong>Warning:</strong> {testMut.data.warning}
            </p>
          )}
        </div>
      )}
      {runMut.data && (
        <div
          role={runMut.data.success ? "status" : "alert"}
          className={`border-t px-3 py-1.5 text-xs ${
            runMut.data.success
              ? "bg-emerald-500/5 text-emerald-700 dark:text-emerald-300"
              : "bg-destructive/5 text-destructive"
          }`}
        >
          {runMut.data.success ? (
            <>
              <CheckCircle2 className="mr-1 inline h-3.5 w-3.5" />
              wrote <code className="font-mono">{runMut.data.filename}</code>
              {runMut.data.node_name && (
                <>
                  {" "}
                  on node{" "}
                  <code className="font-mono">{runMut.data.node_name}</code>
                </>
              )}
              {runMut.data.bytes != null && (
                <>
                  {" — "}
                  {(runMut.data.bytes / 1024 / 1024).toFixed(2)} MB in{" "}
                  {runMut.data.duration_ms} ms
                </>
              )}
              {runMut.data.deleted > 0 && (
                <> — pruned {runMut.data.deleted} per retention</>
              )}
              {(runMut.data.kept_unowned ?? 0) > 0 && (
                <p className="mt-1 text-amber-700 dark:text-amber-300">
                  Retention left {runMut.data.kept_unowned}{" "}
                  {runMut.data.kept_unowned === 1 ? "archive" : "archives"} at
                  this destination alone: this destination did not make{" "}
                  {runMut.data.kept_unowned === 1 ? "it" : "them"}, or made{" "}
                  {runMut.data.kept_unowned === 1 ? "it" : "them"} before the
                  upgrade. Delete{" "}
                  {runMut.data.kept_unowned === 1 ? "it" : "them"} from the
                  archive list if nobody needs{" "}
                  {runMut.data.kept_unowned === 1 ? "it" : "them"}.
                </p>
              )}
            </>
          ) : (
            <>
              <ServerCrash className="mr-1 inline h-3.5 w-3.5" />
              {runMut.data.error || "failed"}
            </>
          )}
        </div>
      )}
      {expanded && (
        <ArchiveList
          targetId={target.id}
          lastRunFilename={target.last_run_filename}
          writeOnly={target.write_only}
          hasRetention={
            !target.write_only &&
            (target.retention_keep_last_n != null ||
              target.retention_keep_days != null)
          }
          onAfterChange={onAfterChange}
        />
      )}
      <ConfirmModal
        open={confirmDelete.open}
        title="Delete backup target"
        message={`Delete target "${confirmDelete.target?.name}"? Archives stored at the destination are NOT deleted.`}
        confirmLabel={"Delete target"}
        tone="destructive"
        autoFocusCancel
        loading={confirmDelete.loading}
        error={
          confirmDelete.error
            ? formatApiError(confirmDelete.error, "delete failed")
            : null
        }
        onConfirm={() => confirmDelete.run(() => deleteMut.mutateAsync())}
        onClose={confirmDelete.close}
      />
    </div>
  );
}

function ArchiveList({
  targetId,
  lastRunFilename,
  hasRetention,
  writeOnly,
  onAfterChange,
}: {
  targetId: string;
  lastRunFilename?: string | null;
  hasRetention: boolean;
  writeOnly: boolean;
  onAfterChange: () => void;
}) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["backup-target-archives", targetId],
    queryFn: () => backupTargetsApi.listArchives(targetId),
    // 409 = this kind cannot list (#5435); asking again changes nothing.
    retry: false,
  });
  const cannotList =
    (q.error as { response?: { status?: number } } | null)?.response?.status ===
    409;
  const confirmDelete = useConfirmAction<string>();
  const deleteMut = useMutation({
    mutationFn: (filename: string) =>
      backupTargetsApi.deleteArchive(targetId, filename),
    onSuccess: () => {
      qc.invalidateQueries({
        queryKey: ["backup-target-archives", targetId],
      });
      onAfterChange();
    },
  });
  // Download streams the archive bytes through the api (which
  // proxies the destination's ``download(filename)``) so operators
  // never need direct credentials for the underlying S3 / SCP /
  // Azure account. The api asks for the operator step-up, so the button
  // opens a small dialog for it.
  const [downloading, setDownloading] = useState<string | null>(null);
  const [restoring, setRestoring] = useState<string | null>(null);

  return (
    <div className="border-t bg-muted/30 px-3 py-2 text-xs">
      <div className="mb-1 flex items-center justify-between">
        <span className="font-medium">Archives at destination</span>
        <button
          type="button"
          onClick={() =>
            qc.invalidateQueries({
              queryKey: ["backup-target-archives", targetId],
            })
          }
          className="rounded p-1 hover:bg-accent"
          title="Refresh"
        >
          <RefreshCw
            className={`h-3 w-3 ${q.isFetching ? "animate-spin" : ""}`}
          />
        </button>
      </div>
      {q.isLoading ? (
        <div className="text-muted-foreground">
          <Loader2 className="mr-1 inline h-3 w-3 animate-spin" />
          Loading…
        </div>
      ) : cannotList ? (
        // #5435 — a destination kind with no listing verb: not an empty
        // destination, so do not draw the empty sentence.
        <div role="note" className="break-words text-muted-foreground">
          {formatApiError(q.error, "this destination cannot be listed")}
          {lastRunFilename && (
            <>
              {" "}
              Last archive written:{" "}
              <code className="font-mono">{lastRunFilename}</code>
            </>
          )}
        </div>
      ) : q.isError ? (
        <FormError className="break-words text-destructive">
          {formatApiError(q.error, "failed to list")}
        </FormError>
      ) : (
        <>
          {q.data?.note && (
            // #1838 — on a multi-node appliance a local volume is one
            // node's disk; the server says whose, and where the last
            // run's archive went if it is not in this list.
            <div
              role="note"
              className="mb-1 rounded border border-amber-500/40 bg-amber-500/5 px-2 py-1 text-amber-700 dark:text-amber-300"
            >
              {q.data.note}
            </div>
          )}
          {!writeOnly && (
            <OldBackupsCleanup
              targetId={targetId}
              archives={q.data?.archives ?? []}
              onDone={() => {
                qc.invalidateQueries({
                  queryKey: ["backup-target-archives", targetId],
                });
                onAfterChange();
              }}
            />
          )}
          {(q.data?.archives ?? []).length === 0 ? (
            <div className="text-muted-foreground">
              No archives at this destination yet.
            </div>
          ) : (
            <ul className="space-y-1">
              {(q.data?.archives ?? []).map((a: BackupArchiveListing) => (
                <li
                  key={a.filename}
                  className="flex flex-wrap items-center gap-2 rounded border bg-background px-2 py-1"
                >
                  {/* Its own line on a narrow screen, where the rest of the
                      row would leave the name no width at all. */}
                  <code className="min-w-0 flex-1 basis-full truncate font-mono sm:basis-0">
                    {a.filename}
                  </code>
                  {a.node_name && (
                    <span
                      className="shrink-0 text-muted-foreground"
                      title="The node whose disk holds this archive"
                    >
                      node <code className="font-mono">{a.node_name}</code>
                    </span>
                  )}
                  {hasRetention && a.retention_owned === false && (
                    <span
                      className="shrink-0 text-amber-700 dark:text-amber-300"
                      title="Retention never deletes this archive: this destination of this install did not make it, or it is from before the upgrade. Delete it here if nobody needs it."
                    >
                      kept by retention
                    </span>
                  )}
                  <span className="text-muted-foreground">
                    {(a.size_bytes / 1024 / 1024).toFixed(2)} MB
                  </span>
                  <span className="text-muted-foreground">
                    {new Date(a.created_at).toLocaleString()}
                  </span>
                  <button
                    type="button"
                    onClick={() => setDownloading(a.filename)}
                    title="Download to your computer"
                    className="rounded p-1 hover:bg-accent"
                  >
                    <Download className="h-3 w-3" />
                  </button>
                  <button
                    type="button"
                    onClick={() => setRestoring(a.filename)}
                    title="Restore from this archive. A full restore replaces the data on this install with its contents; you confirm first."
                    aria-label="Restore from this archive"
                    className="rounded p-1 hover:bg-primary/10"
                  >
                    <RefreshCw className="h-3 w-3 text-primary" />
                  </button>
                  <button
                    type="button"
                    onClick={() => confirmDelete.ask(a.filename)}
                    title="Delete this archive from the destination after you confirm. It cannot be undone."
                    aria-label="Delete archive"
                    className="rounded p-1 hover:bg-destructive/10"
                  >
                    <Trash2 className="h-3 w-3 text-destructive" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      <ConfirmModal
        open={confirmDelete.open}
        title="Delete archive"
        message={
          <span className="break-all">{`Delete archive ${confirmDelete.target}?`}</span>
        }
        confirmLabel={"Delete archive"}
        tone="destructive"
        autoFocusCancel
        loading={confirmDelete.loading}
        error={
          confirmDelete.error
            ? formatApiError(confirmDelete.error, "delete failed")
            : null
        }
        onConfirm={() =>
          confirmDelete.run((name) => deleteMut.mutateAsync(name))
        }
        onClose={confirmDelete.close}
      />
      {downloading && (
        <DownloadArchiveModal
          targetId={targetId}
          filename={downloading}
          onClose={() => setDownloading(null)}
        />
      )}
      {restoring && (
        <RestoreFromArchiveModal
          targetId={targetId}
          filename={restoring}
          onClose={() => setRestoring(null)}
          onSuccess={(warnings) => {
            onAfterChange();
            // A restore that carries advisories stays open so the operator
            // reads them (#4333); a clean one closes as before.
            if (warnings.length === 0) setRestoring(null);
          }}
        />
      )}
    </div>
  );
}

/** The step-up fields that were filled in; none leaves the server to ask. */
function enteredStepUp(password: string, totp: string) {
  return password || totp ? stepUpBody(password, totp) : {};
}

function DownloadArchiveModal({
  targetId,
  filename,
  onClose,
}: {
  targetId: string;
  filename: string;
  onClose: () => void;
}) {
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const downloadMut = useMutation({
    mutationFn: () =>
      backupTargetsApi.downloadArchive(
        targetId,
        filename,
        stepUpBody(password, totp),
      ),
    onSuccess: onClose,
  });
  return (
    <Modal title="Download archive" onClose={onClose}>
      <form
        className="space-y-3 text-sm"
        onSubmit={(e) => {
          e.preventDefault();
          if (!downloadMut.isPending) downloadMut.mutate();
        }}
      >
        <p className="break-all font-mono text-xs">{filename}</p>
        <StepUpSection
          reason="A stored backup holds the whole install, its keys included. Confirm it is you."
          password={password}
          onPassword={setPassword}
          totp={totp}
          onTotp={setTotp}
        />
        {downloadMut.isError && (
          <FormError className="break-words text-xs text-destructive">
            {formatApiError(downloadMut.error, "download failed")}
          </FormError>
        )}
        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-xs hover:bg-accent"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={downloadMut.isPending}
            className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {downloadMut.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            {downloadMut.isPending ? "Downloading…" : "Download"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** How many names one clean-up request carries; the API refuses more. */
const CLEANUP_BATCH = 100;

function formatSize(bytes: number): string {
  const mb = bytes / 1024 / 1024;
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb.toFixed(1)} MB`;
}

/**
 * The backups with no owner tag (#6578): retention never deletes them, because
 * it cannot tell whose they are. The admin is shown every name and only those
 * names are sent.
 */
function OldBackupsCleanup({
  targetId,
  archives,
  onDone,
}: {
  targetId: string;
  archives: BackupArchiveListing[];
  onDone: () => void;
}) {
  const old = archives.filter((a) => a.unmarked);
  // With no backup of its own here these may be the only ones there are.
  const hasOwn = archives.some(
    (a) => a.retention_owned && !a.filename.startsWith("pre-restore-"),
  );
  const others = archives.filter(
    (a) =>
      a.retention_owned === false &&
      !a.unmarked &&
      !a.filename.startsWith("pre-restore-"),
  ).length;
  // The list as it was when the dialog opened, not as it is now.
  const [shown, setShown] = useState<BackupArchiveListing[] | null>(null);
  const cleanup = useMutation({
    mutationFn: async (names: string[]) => {
      const results: BackupCleanupResult[] = [];
      for (let i = 0; i < names.length; i += CLEANUP_BATCH) {
        results.push(
          ...(await backupTargetsApi.deleteUnmarked(
            targetId,
            names.slice(i, i + CLEANUP_BATCH),
          )),
        );
      }
      return results;
    },
    onSuccess: () => setShown(null),
    // Also after a failed request: the ones before it are gone.
    onSettled: onDone,
  });

  const deleted = cleanup.data?.filter((r) => r.outcome === "deleted").length;
  const notDeleted = cleanup.data?.filter((r) => r.outcome !== "deleted") ?? [];
  const size = (list: BackupArchiveListing[]) =>
    formatSize(list.reduce((sum, a) => sum + a.size_bytes, 0));
  const count = (n: number) => `${n} ${n === 1 ? "backup" : "backups"}`;

  return (
    <>
      {old.length > 0 && (
        <div className="mb-1 flex flex-wrap items-center gap-2 rounded border border-amber-500/40 bg-amber-500/5 px-2 py-1 text-amber-700 dark:text-amber-300">
          <span className="min-w-0 flex-1">
            {count(old.length)} with no owner tag, such as those from before the
            upgrade ({size(old)}) {old.length === 1 ? "is" : "are"} not deleted
            automatically
          </span>
          <span
            title={
              hasOwn
                ? undefined
                : "This destination has no backup of its own here yet. Run a backup first."
            }
          >
            <button
              type="button"
              disabled={!hasOwn || cleanup.isPending}
              onClick={() => {
                cleanup.reset();
                setShown(old);
              }}
              className="rounded-md border bg-background px-2 py-1 text-foreground hover:bg-muted disabled:opacity-50"
            >
              Delete old backups…
            </button>
          </span>
        </div>
      )}
      {cleanup.data && (
        <div role="status" className="mb-1 break-all">
          Deleted {count(deleted ?? 0)}.
          {notDeleted.map((r) => (
            <div key={r.filename} className="text-destructive">
              <code className="font-mono">{r.filename}</code>:{" "}
              {r.outcome === "not_found" ? "not found" : r.outcome}
              {r.detail ? ` (${r.detail})` : ""}
            </div>
          ))}
        </div>
      )}
      <ConfirmModal
        open={shown !== null}
        title="Delete old backups"
        tone="destructive"
        autoFocusCancel
        loading={cleanup.isPending}
        error={
          cleanup.isError
            ? formatApiError(cleanup.error, "delete failed")
            : null
        }
        confirmLabel={`Delete ${count(shown?.length ?? 0)}`}
        onClose={() => setShown(null)}
        onConfirm={() => {
          armRemovalFocus();
          cleanup.mutate((shown ?? []).map((a) => a.filename));
        }}
        message={
          <div className="space-y-2">
            <p>
              Delete these {count(shown?.length ?? 0)} ({size(shown ?? [])})?
              This cannot be undone.
            </p>
            <p>
              <strong>
                They may belong to another destination, or to another SpatiumDDI
                install that uses the same place.
              </strong>{" "}
              They carry no mark that says whose they are.
            </p>
            {others > 0 && (
              <p>
                {count(others)} here marked as another destination&apos;s or
                install&apos;s will not be touched.
              </p>
            )}
            <ul
              aria-label="Backups to delete"
              tabIndex={0}
              className="max-h-48 overflow-y-auto rounded border bg-muted/30 px-2 py-1 text-xs"
            >
              {(shown ?? []).map((a) => (
                <li key={a.filename} className="break-all font-mono">
                  {a.filename}
                </li>
              ))}
            </ul>
          </div>
        }
      />
    </>
  );
}

function RestoreFromArchiveModal({
  targetId,
  filename,
  onClose,
  onSuccess,
}: {
  targetId: string;
  filename: string;
  onClose: () => void;
  onSuccess: (warnings: string[]) => void;
}) {
  const [passphrase, setPassphrase] = useState("");
  const [confirm, setConfirm] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [mode, setMode] = useState<"full" | "selective">("full");
  const [sections, setSections] = useState<string[]>([]);
  // The archive's dump format, read once for the archive picked (#2222):
  // a selective restore needs pg_dump's custom format and the API refuses
  // a plain-SQL archive, so the modal knows before offering it.
  const previewQ = useQuery({
    queryKey: ["backup-target-archive-preview", targetId, filename],
    queryFn: () => backupTargetsApi.previewArchiveManifest(targetId, filename),
    retry: false,
    staleTime: Infinity,
  });
  const selectiveDisabledReason = previewQ.isLoading
    ? "Checking the archive's database dump format…"
    : previewQ.isError
      ? "The archive could not be read, so a selective restore is not offered."
      : previewQ.data?.selective_restore_supported
        ? null
        : "Selective restore needs a custom-format database dump. This archive's dump is " +
          (previewQ.data?.dump_format === "plain"
            ? "plain SQL (an older build, or Exclude secrets diagnostic mode, wrote it)"
            : "not in a recognised format") +
          " — use Full restore.";
  const restoreMut = useMutation({
    mutationFn: () => {
      // A restore ends every session: leave the sign-in notice (#4676).
      markRestoreInFlight(secretsExcluded);
      return backupTargetsApi.restoreFromArchive(targetId, {
        filename,
        passphrase,
        confirmation_phrase: confirm,
        sections: mode === "selective" ? sections : null,
        ...stepUpBody(password, totp),
      });
    },
    onSuccess: (data) => {
      settleRestoreNote(data);
      onSuccess(data.warnings ?? []);
    },
    onError: (err: unknown) => {
      // As BackupPage: only a cut connection (no response) keeps the note.
      const status = (err as { response?: { status?: number } })?.response
        ?.status;
      if (status) clearRestoreInFlight();
    },
  });
  const restoreWarnings = restoreMut.data?.warnings ?? [];

  // The restore's own refusals (missing member, unsupported format_version,
  // a schema this install cannot place), read from the preview (#3287).
  const restoreRefused = previewQ.data?.restorable === false;
  // A failed preview reads the same archive the restore does, so the restore
  // may meet the same failure. Apply stays available (a preview-only error,
  // e.g. a timeout, must not strand a disaster restore) but the modal says so.
  const previewFailed = previewQ.isError;
  const [lockoutAck, setLockoutAck] = useState(false);
  const secretsExcluded = isSecretsExcluded(previewQ.data);
  const canSubmit =
    (!secretsExcluded || lockoutAck) &&
    passphrase.length >= 8 &&
    confirm === "RESTORE-FROM-BACKUP" &&
    !restoreMut.isPending &&
    !restoreMut.isSuccess &&
    !restoreRefused &&
    (mode !== "selective" || (!selectiveDisabledReason && sections.length > 0));

  const { dialogProps, titleProps } = useModalDialog(onClose);

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/30 text-sm">
      <div
        {...dialogProps}
        className="max-h-[90vh] w-full max-w-lg overflow-auto rounded-lg border bg-card p-5 shadow-lg focus:outline-none"
      >
        <div className="mb-3 flex items-center gap-2">
          <RefreshCw className="h-4 w-4 text-primary" />
          <h3 {...titleProps} className="font-semibold">
            Restore from archive
          </h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="ml-auto rounded p-1 text-muted-foreground hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="mb-3 rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
          {mode === "full" ? (
            <>
              <strong>Hard overwrite.</strong> Every table on this install will
              be replaced with the contents of{" "}
              <code className="font-mono">{filename}</code>. A pre-restore
              safety dump runs first; nothing about the destination archive is
              changed.
            </>
          ) : (
            <>
              <strong>Selective restore.</strong> The selected sections will be
              wiped + re-loaded from{" "}
              <code className="font-mono">{filename}</code>. Tables in other
              sections that reference them are replaced from the archive too
              (listed in the section picker below); nothing else is touched.
            </>
          )}
        </div>
        {restoreRefused && (
          <div
            role="alert"
            className="mb-3 rounded-md border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-700 dark:text-red-300"
          >
            This archive cannot be restored:{" "}
            {previewQ.data?.restore_refusal ?? "the restore refuses it"}
          </div>
        )}
        {secretsExcluded && (
          <div className="mb-3">
            <SecretsExcludedNotice ack={lockoutAck} onAck={setLockoutAck} />
          </div>
        )}
        <div className="mb-3 empty:hidden">
          <AccessRestrictionNotice preview={previewQ.data} />
        </div>
        {previewFailed && (
          <div
            role="alert"
            className="mb-3 break-words rounded-md border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-700 dark:text-red-300"
          >
            The archive could not be read:{" "}
            {formatApiError(previewQ.error, "preview failed")}. A restore reads
            the same archive again and may fail the same way before changing
            anything; Full restore is still offered.
          </div>
        )}
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (canSubmit) restoreMut.mutate();
          }}
        >
          <BackupSectionsPicker
            mode={mode}
            onModeChange={setMode}
            selected={sections}
            onChange={setSections}
            selectiveDisabledReason={selectiveDisabledReason}
          />
          <Field label="Passphrase" required>
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
              autoComplete="new-password"
              autoFocus
            />
          </Field>
          <Field
            label="Confirmation phrase"
            help={
              <>
                Type{" "}
                <code className="rounded bg-muted px-1 py-0.5 text-[11px]">
                  RESTORE-FROM-BACKUP
                </code>{" "}
                exactly to enable Apply.
              </>
            }
            required
          >
            <input
              type="text"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              placeholder="RESTORE-FROM-BACKUP"
              className="w-full rounded-md border bg-background px-3 py-1.5 font-mono text-sm focus:outline-none focus:ring-2 focus:ring-ring"
              autoComplete="off"
            />
          </Field>
          <StepUpSection
            reason="A restore replaces this install's data. Confirm it is you."
            password={password}
            onPassword={setPassword}
            totp={totp}
            onTotp={setTotp}
          />
          {restoreMut.isError && (
            <FormError className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive">
              {formatApiError(restoreMut.error, "restore failed")}
            </FormError>
          )}
          {restoreMut.data && (
            <div className="rounded-md border border-emerald-500/30 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
              Restored <code className="font-mono">{filename}</code> in{" "}
              {restoreMut.data.duration_ms} ms.
            </div>
          )}
          {restoreWarnings.length > 0 && (
            <div
              role="alert"
              className="rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
            >
              <div className="mb-1 font-medium">
                Post-restore action required
              </div>
              <ul className="ml-4 list-disc space-y-1.5">
                {restoreWarnings.map((w, i) => (
                  <li key={i} className="whitespace-pre-wrap">
                    {w}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border px-3 py-1.5 text-xs hover:bg-accent"
            >
              {restoreMut.isSuccess ? "Close" : "Cancel"}
            </button>
            <button
              type="submit"
              disabled={!canSubmit}
              className="rounded-md bg-destructive px-3 py-1.5 text-xs font-medium text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
            >
              {restoreMut.isPending ? (
                <>
                  <Loader2 className="mr-1 inline h-3.5 w-3.5 animate-spin" />
                  Restoring…
                </>
              ) : (
                "Apply restore"
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

// Edit reads the target when it opens (#4236): the row the list holds can be
// 30 s old and the form is seeded once. Save then sends only what changed.
function EditableTargetForm({
  mode,
  row,
  onClose,
  onSaved,
}: {
  mode: "create" | "edit";
  row?: BackupTarget;
  onClose: () => void;
  onSaved: () => void;
}) {
  const qc = useQueryClient();
  const fresh = useFreshRow<BackupTarget>(row, () =>
    refetchRow<BackupTarget>(qc, [["backup-targets"]], row!.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit backup target"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={onClose}
      />
    );
  if (!fresh.ready) return null;
  return (
    <TargetFormModal
      mode={mode}
      existing={fresh.row}
      onClose={onClose}
      onSaved={onSaved}
    />
  );
}

// ── Target form modal ─────────────────────────────────────────────────

function TargetFormModal({
  mode,
  existing,
  onClose,
  onSaved,
}: {
  mode: "create" | "edit";
  existing?: BackupTarget;
  onClose: () => void;
  onSaved: () => void;
}) {
  const kindsQ = useQuery({
    queryKey: ["backup-target-kinds"],
    queryFn: backupTargetsApi.listKinds,
    staleTime: 60_000,
  });

  const [stepUpPassword, setStepUpPassword] = useState("");
  const [stepUpTotp, setStepUpTotp] = useState("");
  // A new destination is always confirmed. Whether an edit is depends on what
  // is stored, so the form saves without, and asks when the server does.
  const [stepUpAsked, setStepUpAsked] = useState(false);
  const [name, setName] = useState(existing?.name ?? "");
  const [description, setDescription] = useState(existing?.description ?? "");
  const [kind, setKind] = useState(existing?.kind ?? "local_volume");
  const [enabled, setEnabled] = useState(existing?.enabled ?? true);
  const [config, setConfig] = useState<Record<string, string>>(() =>
    Object.fromEntries(
      Object.entries(existing?.config ?? {}).map(([k, v]) => [
        k,
        v == null ? "" : String(v),
      ]),
    ),
  );
  // ``existing.config`` redacts secret fields to ``"<set>"`` so
  // operators can see whether a value is configured. We don't
  // want that sentinel echoed back into a password input — it
  // looks like real text and would be sent on save (the backend's
  // merge does drop it, but better to never offer the confusion).
  // Once ``kindMeta`` loads, blank out any secret fields in the
  // form state so the input is empty + the placeholder explains
  // the merge semantics.
  const kindsData = kindsQ.data;
  useEffect(() => {
    if (!kindsData) return;
    const meta = kindsData.find((k) => k.kind === kind);
    if (!meta) return;
    const secretNames = meta.config_fields
      .filter((f) => f.secret)
      .map((f) => f.name);
    if (secretNames.length === 0) return;
    setConfig((prev) => {
      const next = { ...prev };
      let dirty = false;
      for (const name of secretNames) {
        if (next[name]) {
          next[name] = "";
          dirty = true;
        }
      }
      return dirty ? next : prev;
    });
  }, [kindsData, kind]);
  const [passphrase, setPassphrase] = useState("");
  const [passphraseHint, setPassphraseHint] = useState(
    existing?.passphrase_hint ?? "",
  );
  const [scheduleCron, setScheduleCron] = useState(
    existing?.schedule_cron ?? "",
  );
  const [retentionMode, setRetentionMode] = useState<
    "none" | "last_n" | "days"
  >(
    existing?.retention_keep_last_n != null
      ? "last_n"
      : existing?.retention_keep_days != null
        ? "days"
        : "none",
  );
  const [retentionLastN, setRetentionLastN] = useState(
    existing?.retention_keep_last_n?.toString() ?? "7",
  );
  const [retentionDays, setRetentionDays] = useState(
    existing?.retention_keep_days?.toString() ?? "30",
  );
  const [writeOnly, setWriteOnly] = useState(existing?.write_only ?? false);
  // Off for a new target (opt-in); an existing one shows what it has stored (#1362).
  const [encryptArchive, setEncryptArchive] = useState(
    existing?.encrypt_archive ?? false,
  );
  const [error, setError] = useState<string | null>(null);

  const kindMeta = useMemo<BackupTargetKind | undefined>(
    () => kindsQ.data?.find((k) => k.kind === kind),
    [kindsQ.data, kind],
  );
  // #4135 — a moved host / port / server / URL, or a weaker transport, needs
  // every stored secret of this destination entered again (what the API compares).
  const secretFieldNames = (kindMeta?.config_fields ?? [])
    .filter((f) => f.secret)
    .map((f) => f.name);
  const destKeys = Object.keys(config).filter((k) =>
    BACKUP_DESTINATION_KEYS.includes(k),
  );
  const reask = useCredentialReask(
    {
      ...Object.fromEntries(destKeys.map((k) => [k, config[k]])),
      transport: transportReask(kind, config, existing?.config),
    },
    mode === "edit" && existing
      ? {
          ...Object.fromEntries(
            destKeys.map((k) => [k, existing.config?.[k] ?? ""]),
          ),
          transport: "",
        }
      : null,
    () =>
      setConfig((prev) => {
        const next = { ...prev };
        for (const n of secretFieldNames) next[n] = "";
        return next;
      }),
  );
  // Say why the credential is asked for: a transport-only change is not a
  // new address. Both changed: the shared address text is still true.
  const transportOnly =
    mode === "edit" &&
    transportReask(kind, config, existing?.config) !== "" &&
    !destKeys.some(
      (k) => String(config[k] ?? "") !== String(existing?.config?.[k] ?? ""),
    );
  // Only changed host keys (not a weaker transport) get their own reason.
  const hostKeysOnly =
    transportOnly &&
    !isWeaker(kind, config, existing?.config) &&
    hostKeysChanged(kind, config, existing?.config);
  const caOnly =
    transportOnly &&
    !hostKeysOnly &&
    !isWeaker(kind, config, existing?.config) &&
    caBundleChanged(kind, config, existing?.config);
  const askHint = hostKeysOnly
    ? HOSTKEYS_REASK_HINT
    : caOnly
      ? CA_REASK_HINT
      : transportOnly
        ? TRANSPORT_REASK_HINT
        : reask.hint;
  const askPlaceholder = hostKeysOnly
    ? HOSTKEYS_REASK_PLACEHOLDER
    : caOnly
      ? CA_REASK_PLACEHOLDER
      : transportOnly
        ? TRANSPORT_REASK_PLACEHOLDER
        : reask.placeholder;
  // A stored secret of another auth mode than the one being entered is taken
  // away on save (#5151: an Azure connection string left for an account key),
  // so it is not asked for; the API drops it the same way.
  const authModes = kindMeta?.secret_alternatives ?? [];
  const enteredModes = authModes.filter((alt) =>
    alt.some((n) => (config[n] ?? "").trim()),
  );
  // Likewise a secret the kind's current field value leaves unused (HTTPS
  // PUT's credential under auth "none", #5434).
  const urlKind = urlKindOf(String(config.url ?? ""));
  const unusedByField = (name: string) =>
    (kindMeta?.unused_secrets_when ?? []).some(
      (r) =>
        r.secrets.includes(name) &&
        (String(config[r.field] ?? "")
          .trim()
          .toLowerCase() || r.default) === r.value,
    ) ||
    // ...and a git URL's kind leaves the other kind's secret unused (#5830).
    (kindMeta?.unused_secrets_by_url_kind ?? []).some(
      (r) => r.url_kind === urlKind && r.secrets.includes(name),
    );
  const droppedByMode = (name: string) =>
    unusedByField(name) ||
    (enteredModes.length === 1 &&
      !enteredModes[0].includes(name) &&
      authModes.some((alt) => alt.includes(name)));
  const mustEnter = (name: string) =>
    mode === "edit" &&
    reask.asks(Boolean(existing?.config?.[name])) &&
    !droppedByMode(name) &&
    !(config[name] ?? "").trim();
  // A git URL moved to the other kind needs that kind's secret, which was never
  // stored; the API refuses the save without it (#5830).
  const needsNewSecret = (name: string) =>
    mode === "edit" &&
    urlKind !== "" &&
    (kindMeta?.unused_secrets_by_url_kind ?? []).some(
      (r) => r.url_kind !== urlKind && r.secrets.includes(name),
    ) &&
    !existing?.config?.[name] &&
    !(config[name] ?? "").trim();
  const missingSecret = secretFieldNames.some(
    (n) => mustEnter(n) || needsNewSecret(n),
  );
  // A kind with no listing and no delete is write-only whatever the
  // operator picks — the server forces it, so the form shows the real
  // resulting state rather than a choice that gets silently overridden.
  const forcedWriteOnly = kindMeta?.inherently_write_only ?? false;
  const effectiveWriteOnly = forcedWriteOnly || writeOnly;

  const saveMut = useMutation({
    mutationFn: async () => {
      const trimmedCron = scheduleCron.trim();
      const sharedFields: BackupTargetUpdate = {
        name,
        description,
        enabled,
        config: typedConfig(config),
        passphrase_hint: passphraseHint,
        schedule_cron: trimmedCron === "" ? null : trimmedCron,
        // A write-only target never prunes, and the API refuses the
        // combination outright — so the mode is forced to "none" here
        // rather than posting a number that comes back as a 422 the
        // operator has to decode.
        retention_keep_last_n:
          !effectiveWriteOnly && retentionMode === "last_n"
            ? Number(retentionLastN)
            : null,
        retention_keep_days:
          !effectiveWriteOnly && retentionMode === "days"
            ? Number(retentionDays)
            : null,
        write_only: effectiveWriteOnly,
        encrypt_archive: encryptArchive,
      };
      if (mode === "create") {
        if (passphrase.length < 8) {
          throw new Error("passphrase must be at least 8 characters");
        }
        const body: BackupTargetCreate = {
          ...sharedFields,
          kind,
          passphrase,
          ...enteredStepUp(stepUpPassword, stepUpTotp),
        } as BackupTargetCreate;
        return backupTargetsApi.create(body);
      }
      // The nine top-level fields go only when changed against what the
      // dialog read (#4236), so one another client set since is not put back.
      const { config: _cfg, ...topLevel } = sharedFields;
      void _cfg;
      const body: BackupTargetUpdate = changedFields(
        {
          name: existing!.name,
          description: existing!.description,
          enabled: existing!.enabled,
          passphrase_hint: existing!.passphrase_hint,
          schedule_cron: existing!.schedule_cron,
          retention_keep_last_n: existing!.retention_keep_last_n,
          retention_keep_days: existing!.retention_keep_days,
          write_only: existing!.write_only,
          encrypt_archive: existing!.encrypt_archive ?? false,
        },
        topLevel,
      );
      // Send only the settings the operator changed (#3947): the form holds
      // text, so echoing an untouched one would turn a stored null or number
      // into text and record a change nobody made. The API merges the rest
      // from what is stored. A blank secret means "keep".
      const secretNames = new Set(
        (kindMeta?.config_fields ?? [])
          .filter((f) => f.secret)
          .map((f) => f.name),
      );
      const changed: Record<string, string> = {};
      for (const [k, v] of Object.entries(config)) {
        const stored = existing!.config?.[k];
        if (v === (stored == null ? "" : String(stored))) continue;
        if (secretNames.has(k) && v === "") continue;
        changed[k] = v;
      }
      if (Object.keys(changed).length > 0) body.config = typedConfig(changed);
      if (passphrase.length > 0) {
        if (passphrase.length < 8) {
          throw new Error("passphrase must be at least 8 characters");
        }
        body.passphrase = passphrase;
      }
      if (Object.keys(body).length === 0) return null;
      return backupTargetsApi.update(existing!.id, {
        ...body,
        ...enteredStepUp(stepUpPassword, stepUpTotp),
      });
    },
    onSuccess: onSaved,
    onError: (err: Error) => {
      if (mode === "edit" && !stepUpAsked && isStepUpRequired(err)) {
        setStepUpAsked(true);
        return;
      }
      setError(formatApiError(err, "save failed"));
    },
  });

  const { dialogProps, titleProps } = useModalDialog(onClose);

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/30">
      <div
        {...dialogProps}
        className="max-h-[90vh] w-full max-w-lg overflow-auto rounded-lg border bg-card p-5 shadow-lg focus:outline-none"
      >
        <div className="mb-3 flex items-center justify-between gap-2">
          <h3 {...titleProps} className="text-sm font-semibold">
            {mode === "create"
              ? "Add backup target"
              : `Edit "${existing!.name}"`}
          </h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="rounded p-1 text-muted-foreground hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            setError(null);
            saveMut.mutate();
          }}
          className="space-y-3"
        >
          <Field label="Name" required>
            <input
              type="text"
              value={name}
              required
              maxLength={120}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
              autoFocus
            />
          </Field>
          <Field label="Description">
            <input
              type="text"
              value={description}
              maxLength={500}
              onChange={(e) => setDescription(e.target.value)}
              className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
            />
          </Field>
          {mode === "create" && (
            <Field label="Destination kind" required>
              <select
                value={kind}
                disabled={kindsQ.isError}
                onChange={(e) => {
                  setKind(e.target.value);
                  setConfig({});
                }}
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50"
              >
                {(kindsQ.data ?? []).map((k) => (
                  <option key={k.kind} value={k.kind}>
                    {k.label} ({k.kind})
                  </option>
                ))}
              </select>
            </Field>
          )}
          {kindsQ.isError && (
            <p role="alert" className="text-xs text-destructive">
              Could not load the destination kinds:{" "}
              {formatApiError(kindsQ.error, "request failed")}
              {mode === "edit"
                ? " The destination settings cannot be shown."
                : ""}
            </p>
          )}

          {kindMeta?.config_fields.map((f) => {
            // A ``notice`` field is prose that belongs to the destination
            // kind rather than to any one input — NFS's "AUTH_SYS has no
            // credential at all", for instance. Rendering it through the
            // branch below would give the operator a text box whose value
            // is then posted into ``config`` and rejected by the driver's
            // validator, so it gets its own no-input shape.
            if (f.type === "notice") {
              return (
                <div
                  key={f.name}
                  className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-900 dark:text-amber-200"
                >
                  <div className="font-medium">{f.label}</div>
                  {f.description && <p className="mt-0.5">{f.description}</p>}
                </div>
              );
            }
            const isSecretInEdit = f.secret && mode === "edit";
            // Say a secret is set only when one is stored: the API reads an
            // unset secret back as "" and a set one as a sentinel (#3289).
            const isSecretStored =
              isSecretInEdit && Boolean(existing?.config?.[f.name]);
            const askAgain = f.secret && mustEnter(f.name);
            const needsNew = f.secret && needsNewSecret(f.name);
            return (
              <Field
                key={f.name}
                label={f.label}
                required={
                  (f.required && !isSecretInEdit) || askAgain || needsNew
                }
                help={askAgain ? askHint : f.description}
              >
                {f.multiline ? (
                  // A PEM key, a known_hosts file or one header per line:
                  // an <input> folds every line break into a space, so the
                  // value is a textarea and goes out byte for byte (#2199).
                  <MultilineConfigField
                    name={f.name}
                    masked={f.type === "password" || f.secret}
                    stored={isSecretStored && !askAgain}
                    value={config[f.name] ?? ""}
                    onChange={(v) => setConfig({ ...config, [f.name]: v })}
                  />
                ) : (
                  <input
                    type={
                      f.type === "password" || f.secret ? "password" : "text"
                    }
                    value={config[f.name] ?? ""}
                    onChange={(e) =>
                      setConfig({ ...config, [f.name]: e.target.value })
                    }
                    required={askAgain || needsNew}
                    placeholder={
                      askAgain
                        ? askPlaceholder
                        : isSecretStored
                          ? "(set — leave empty to keep, type to replace)"
                          : undefined
                    }
                    autoComplete="new-password"
                    className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
                  />
                )}
              </Field>
            );
          })}

          <Field
            label={mode === "create" ? "Passphrase" : "Passphrase (optional)"}
            required={mode === "create"}
            help={
              mode === "edit"
                ? "Leave empty to keep the existing passphrase. Min 8 chars to rotate."
                : "Min 8 chars. Same passphrase you'd use for a manual backup — required for restore."
            }
          >
            <input
              type="password"
              autoComplete="new-password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
            />
          </Field>
          <Field
            label="Passphrase hint"
            help="A short label to remind you which passphrase decrypts this target's archives. Stored in clear text in every archive and in the audit log — never put the passphrase itself here."
          >
            <input
              type="text"
              value={passphraseHint}
              onChange={(e) => setPassphraseHint(e.target.value)}
              maxLength={200}
              className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
              placeholder="e.g. corp-vault-2026"
            />
          </Field>

          <Field
            label="Schedule (cron, UTC)"
            help={
              <>
                5-field UTC cron expression — pick a preset or type your own.
                Leave blank for manual-only.
              </>
            }
          >
            <div className="space-y-1.5">
              <select
                value={
                  CRON_PRESETS.find((p) => p.value === scheduleCron)?.value ??
                  (scheduleCron ? "__custom__" : "")
                }
                onChange={(e) => {
                  if (e.target.value === "__custom__") return;
                  setScheduleCron(e.target.value);
                }}
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
              >
                <option value="">Manual only (no schedule)</option>
                {CRON_PRESETS.map((p) => (
                  <option key={p.value} value={p.value}>
                    {p.label} ({p.value})
                  </option>
                ))}
                {scheduleCron &&
                  !CRON_PRESETS.some((p) => p.value === scheduleCron) && (
                    <option value="__custom__">Custom: {scheduleCron}</option>
                  )}
              </select>
              <input
                type="text"
                value={scheduleCron}
                onChange={(e) => setScheduleCron(e.target.value)}
                className="w-full rounded-md border bg-background px-3 py-1.5 font-mono text-sm focus:outline-none focus:ring-2 focus:ring-ring"
                placeholder="0 2 * * *"
              />
            </div>
          </Field>

          <fieldset className="space-y-2 rounded-md border bg-muted/30 px-3 py-2">
            <legend className="px-1 text-xs font-medium">Encryption</legend>
            <label className="flex items-start gap-2 text-xs">
              <input
                type="checkbox"
                checked={encryptArchive}
                onChange={(e) => setEncryptArchive(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                <span className="font-medium">Encrypt the whole archive</span>
                <span className="block text-muted-foreground">
                  Encrypts the database dump as well as <code>secrets.enc</code>{" "}
                  (AES-256-GCM, key derived from this target&apos;s passphrase).
                  Without it the dump is stored readable, so anyone who can read
                  the destination can read the database. Restore asks for the
                  same passphrase; archives already written are not changed.
                </span>
              </span>
            </label>
          </fieldset>

          <fieldset className="space-y-2 rounded-md border bg-muted/30 px-3 py-2">
            <legend className="px-1 text-xs font-medium">Immutability</legend>
            <label className="flex items-start gap-2 text-xs">
              <input
                type="checkbox"
                checked={effectiveWriteOnly}
                disabled={forcedWriteOnly}
                onChange={(e) => setWriteOnly(e.target.checked)}
                className="mt-0.5 disabled:opacity-60"
              />
              <span>
                <span className="font-medium">Write-only destination</span>
                <span className="block text-muted-foreground">
                  SpatiumDDI writes archives here but never deletes them:
                  retention is skipped, the archive-delete action is refused,
                  and pull-mode download is unavailable. Use with an S3 bucket
                  under Object Lock and a key without <code>DeleteObject</code>,
                  so nothing this install holds can shorten retention.{" "}
                  <span className="text-amber-600 dark:text-amber-400">
                    Restore drills cannot run against a destination we cannot
                    read, so recovery readiness will report this target as
                    unverified.
                  </span>
                  {forcedWriteOnly && (
                    <span className="mt-1 block font-medium">
                      This destination kind has no listing and no delete, so
                      write-only is always on.
                    </span>
                  )}
                </span>
              </span>
            </label>
          </fieldset>

          <fieldset
            className="space-y-2 rounded-md border bg-muted/30 px-3 py-2 disabled:opacity-60"
            disabled={effectiveWriteOnly}
          >
            <legend className="px-1 text-xs font-medium">
              Retention
              {effectiveWriteOnly && (
                <span className="ml-1 font-normal text-muted-foreground">
                  — the destination&apos;s own policy on a write-only target
                </span>
              )}
            </legend>
            <label className="flex items-center gap-2 text-xs">
              <input
                type="radio"
                checked={retentionMode === "none"}
                onChange={() => setRetentionMode("none")}
              />
              Keep all archives (no auto-prune)
            </label>
            <label className="flex items-center gap-2 text-xs">
              <input
                type="radio"
                checked={retentionMode === "last_n"}
                onChange={() => setRetentionMode("last_n")}
              />
              Keep the last
              <input
                type="number"
                min={1}
                max={10000}
                value={retentionLastN}
                onChange={(e) => setRetentionLastN(e.target.value)}
                disabled={retentionMode !== "last_n"}
                className="w-20 rounded-md border bg-background px-2 py-1 text-xs focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50"
              />
              archives
            </label>
            <label className="flex items-center gap-2 text-xs">
              <input
                type="radio"
                checked={retentionMode === "days"}
                onChange={() => setRetentionMode("days")}
              />
              Keep archives newer than
              <input
                type="number"
                min={1}
                max={10000}
                value={retentionDays}
                onChange={(e) => setRetentionDays(e.target.value)}
                disabled={retentionMode !== "days"}
                className="w-20 rounded-md border bg-background px-2 py-1 text-xs focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50"
              />
              days
            </label>
            <p className="text-[11px] text-muted-foreground">
              Retention counts and deletes only the archives this destination
              made on this install. Everything else in the same folder or bucket
              is kept, including backups made before this release: delete those
              from the archive list when you no longer need them.
            </p>
          </fieldset>

          <label className="flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
            Enabled (the schedule fires)
          </label>

          {(mode === "create" || stepUpAsked) && (
            <StepUpSection
              reason={
                mode === "create"
                  ? "A destination is where backups of the whole install are sent. Confirm it is you."
                  : "This change affects where backups of the whole install are sent. Confirm it is you, then save again."
              }
              password={stepUpPassword}
              onPassword={setStepUpPassword}
              totp={stepUpTotp}
              onTotp={setStepUpTotp}
            />
          )}

          {error && (
            <FormError className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive">
              {error}
            </FormError>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border px-3 py-1.5 text-xs hover:bg-accent"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={
                saveMut.isPending ||
                missingSecret ||
                (mode === "create" && kindsQ.isError)
              }
              className="rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
            >
              {saveMut.isPending
                ? "Saving…"
                : mode === "create"
                  ? "Create"
                  : "Save"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

// ── Building blocks ────────────────────────────────────────────────────

function KindBadge({ kind }: { kind: string }) {
  return (
    <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
      {kind}
    </span>
  );
}

function DisabledBadge() {
  return (
    <span className="rounded bg-zinc-500/15 px-1.5 py-0.5 text-[10px] text-zinc-600 dark:text-zinc-400">
      disabled
    </span>
  );
}

function StatusBadge({ status }: { status: string }) {
  if (status === "never") return null;
  const cls =
    status === "success"
      ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
      : status === "failed"
        ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
        : status === "in_progress"
          ? "bg-sky-500/15 text-sky-700 dark:text-sky-300"
          : "bg-muted text-muted-foreground";
  return (
    <span className={`rounded px-1.5 py-0.5 text-[10px] ${cls}`}>{status}</span>
  );
}

function IconButton({
  title,
  description,
  icon,
  onClick,
  disabled,
  disabledReason,
}: {
  /** The control's name (also its accessible name). */
  title: string;
  /** Longer hover text (#4211); the name stays the accessible name. */
  description?: string;
  icon: React.ReactNode;
  onClick: () => void;
  disabled?: boolean;
  /** Why it is disabled when that is not obvious; replaces the title. */
  disabledReason?: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      title={description ?? title}
      aria-label={title}
      className="rounded p-1 hover:bg-accent disabled:opacity-50"
      {...disabledBecause(!!disabledReason, disabledReason ?? "")}
    >
      {icon}
    </button>
  );
}

function Field({
  label,
  help,
  required,
  children,
}: {
  label: string;
  help?: React.ReactNode;
  required?: boolean;
  children: React.ReactNode;
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium">
        {label}
        {required && <span className="ml-1 text-destructive">*</span>}
      </span>
      {children}
      {help && <p className="mt-1 text-[11px] text-muted-foreground">{help}</p>}
    </label>
  );
}

/**
 * A config value made of lines. A secret one (PEM key, service-account JSON)
 * is never placed in a text control (#3643): a CSS mask leaves the clear text
 * in the DOM and the accessibility tree, and in form history / spellcheck.
 * It is taken from a file picker or the clipboard straight into state and the
 * page shows only a status line (line count) with Replace / Clear actions. A
 * stored secret is write-only: the API returns a sentinel, shown as "Set".
 * The value is sent byte for byte, line breaks included. A non-secret
 * multi-line value (known_hosts, headers) stays an ordinary textarea.
 */
function MultilineConfigField({
  name,
  masked,
  stored,
  value,
  onChange,
}: {
  name: string;
  masked: boolean;
  stored: boolean;
  value: string;
  onChange: (v: string) => void;
}) {
  const [err, setErr] = useState<string | null>(null);
  if (!masked) {
    return (
      <textarea
        name={name}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        rows={4}
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        autoComplete="off"
        wrap="off"
        className="w-full rounded-md border bg-background px-3 py-1.5 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-ring"
      />
    );
  }
  const lines = value ? value.split("\n").length : 0;
  const btn =
    "rounded-md border px-2 py-1 text-xs hover:bg-muted focus:outline-none focus:ring-2 focus:ring-ring";
  return (
    <div className="space-y-1" data-secret-field={name}>
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="text-muted-foreground" role="status">
          {value
            ? `New value ready (${lines} line${lines === 1 ? "" : "s"}, hidden)`
            : stored
              ? "Set — stored encrypted, never shown"
              : "Not set"}
        </span>
        <label className={`${btn} cursor-pointer`}>
          {value || stored ? "Replace from file…" : "Choose file…"}
          <input
            type="file"
            data-secret-file={name}
            className="sr-only"
            onChange={async (e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (!f) return;
              try {
                onChange(await f.text());
                setErr(null);
              } catch {
                setErr("Could not read that file.");
              }
            }}
          />
        </label>
        <button
          type="button"
          className={btn}
          onClick={async () => {
            try {
              onChange(await navigator.clipboard.readText());
              setErr(null);
            } catch {
              setErr("Clipboard access was refused; use a file instead.");
            }
          }}
        >
          Paste from clipboard
        </button>
        {value && (
          <button type="button" className={btn} onClick={() => onChange("")}>
            Clear
          </button>
        )}
      </div>
      {err && (
        <FormError className="text-[11px] text-destructive">{err}</FormError>
      )}
    </div>
  );
}
