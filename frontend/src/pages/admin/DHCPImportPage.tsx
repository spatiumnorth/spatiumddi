import { pluralize } from "@/lib/count-noun";
import { tabButtonProps, tabListProps } from "@/components/ui/tabs";
import { Fragment, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  FileUp,
  Info,
  Loader2,
  RotateCcw,
  Server as ServerIcon,
  Trash2,
  Upload,
} from "lucide-react";

import {
  dhcpApi,
  dhcpImportApi,
  ipamApi,
  type DHCPImportCommitResult,
  type DHCPImportConflictDecision,
  type DHCPImportPreview,
  type DHCPImportRun,
  type DHCPImportScopeConflict,
  type DHCPImportSource,
  type WindowsDHCPServerOption,
  formatApiError,
} from "@/lib/api";
import { cn } from "@/lib/utils";
import { type PreviewRequest, usePreviewResult } from "@/lib/previewResult";
import { HeaderButton } from "@/components/ui/header-button";
import { ListReadError } from "@/components/ui/list-read-error";
import {
  NEEDS_SUPERADMIN,
  permissionGate,
  usePermissions,
} from "@/hooks/usePermissions";

/** Every import route (preview, test and commit) takes a superadmin, so the
 *  controls that start one say so rather than letting a Viewer fill in the
 *  form and be refused (#1940's DNS importer, #2523). Commit is reachable
 *  only from a successful preview. */
function useImportGate(): { disabled?: boolean; title?: string } {
  return permissionGate(usePermissions().isSuperadmin, NEEDS_SUPERADMIN);
}

type TabId = DHCPImportSource;

interface TabDef {
  id: TabId;
  label: string;
  short: string;
  description: string;
}

// Tabs sorted alphabetically by label (ISC DHCP / Kea / Windows DHCP).
const TABS: TabDef[] = [
  {
    id: "isc_dhcp",
    label: "ISC DHCP",
    short: "dhcpd.conf",
    description:
      "Upload an ISC dhcpd.conf. The importer tokenises subnet / pool / range / host / class declarations, with what a shared-network or group states, and maps the modellable subset. What it cannot store is named on the preview. ISC classifier expressions (class match rules) don't translate to SpatiumDDI's class model — they're surfaced for manual review, never auto-created. failover / key / zone / include declarations are listed in the 'didn't import' panel.",
  },
  {
    id: "kea",
    label: "Kea",
    short: "kea-dhcp4.conf / kea-dhcp6.conf",
    description:
      "Upload a Kea JSON config from a non-managed daemon. The importer strips Kea's comment extensions, walks every Dhcp4 subnet4 / Dhcp6 subnet6 (including those under shared-networks, which are flattened) and maps pools, reservations, option-data, and client-classes into the canonical shape. HA / host-cache / lease-cmds hook config is not carried across — set HA up at the SpatiumDDI server-group level post-import.",
  },
  {
    id: "windows_dhcp",
    label: "Windows DHCP",
    short: "WinRM live pull",
    description:
      "Live-pull every IPv4 scope from a Windows DHCP server using the same WinRM read driver the Logs surface uses. Pick a registered windows_dhcp server (with credentials configured) and the importer walks Get-DhcpServerv4Scope + option values + exclusions + reservations. IPv4 only.",
  },
];

type Phase =
  | "select"
  | "previewing"
  | "ready"
  | "committing"
  | "running"
  | "result";

interface ImportState {
  file: File | null;
  serverId: string;
  groupId: string;
  spaceId: string;
  blockId: string;
  decisions: Record<string, DHCPImportConflictDecision>;
  result: DHCPImportCommitResult | null;
  /** The background run being followed (#6152). */
  runId: string | null;
  /** null until the operator ticks or unticks the box: the source's default. */
  enableScopes: boolean | null;
  phase: Phase;
  error: string | null;
}

function emptyState(): ImportState {
  return {
    file: null,
    serverId: "",
    groupId: "",
    spaceId: "",
    blockId: "",
    decisions: {},
    result: null,
    runId: null,
    enableScopes: null,
    phase: "select",
    error: null,
  };
}

export function DHCPImportPage() {
  const [tab, setTab] = useState<TabId>("kea");
  const active = TABS.find((t) => t.id === tab) ?? TABS[0];

  return (
    <div className="flex h-full flex-col">
      <div className="flex flex-wrap items-center gap-3 border-b p-4">
        <div className="flex min-w-0 flex-1 items-center gap-2">
          <Upload className="h-5 w-5 flex-shrink-0 text-primary" />
          <div className="min-w-0">
            <h1 className="text-lg font-semibold">DHCP configuration import</h1>
            <p className="text-xs text-muted-foreground">
              One-shot import of scopes + pools + reservations + classes from
              Kea / Windows DHCP / ISC dhcpd.conf into native SpatiumDDI rows.
              Once imported, SpatiumDDI is the source of truth — there is no
              continuous two-way mirror.
            </p>
          </div>
        </div>
      </div>

      <div className="border-b">
        <div
          className="flex flex-wrap gap-1 px-4"
          {...tabListProps("Import source")}
        >
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              {...tabButtonProps(tab === t.id)}
              onClick={() => setTab(t.id)}
              className={cn(
                "-mb-px flex items-center gap-2 border-b-2 px-3 py-2 text-sm transition-colors",
                tab === t.id
                  ? "border-primary text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-auto p-4 pb-24">
        <div className="mb-4 rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
          <div className="mb-1 font-medium text-foreground">
            {active.label} — {active.short}
          </div>
          {active.description}
        </div>

        <RecentImports />

        {tab === "kea" && <ImportTab key="kea" source="kea" />}
        {tab === "windows_dhcp" && (
          <ImportTab key="windows_dhcp" source="windows_dhcp" />
        )}
        {tab === "isc_dhcp" && <ImportTab key="isc_dhcp" source="isc_dhcp" />}
      </div>
    </div>
  );
}

// ── one source's flow ────────────────────────────────────────────────

function ImportTab({ source }: { source: DHCPImportSource }) {
  const [state, setState] = useState<ImportState>(emptyState());
  const queryClient = useQueryClient();
  const isFileSource = source === "kea" || source === "isc_dhcp";
  // #6197 — a Windows server is read live and is still serving its scopes,
  // so they are imported disabled unless the operator says otherwise.
  const enableScopes = state.enableScopes ?? source !== "windows_dhcp";

  const groupsQ = useQuery({
    queryKey: ["dhcp-groups"],
    queryFn: () => dhcpApi.listGroups(),
  });
  const spacesQ = useQuery({
    queryKey: ["ipam-spaces"],
    queryFn: () => ipamApi.listSpaces(),
  });
  const blocksQ = useQuery({
    queryKey: ["ipam-blocks", state.spaceId],
    queryFn: () =>
      state.spaceId ? ipamApi.listBlocks(state.spaceId) : Promise.resolve([]),
    enabled: Boolean(state.spaceId),
  });
  const serversQ = useQuery({
    queryKey: ["dhcp-import-windows-servers"],
    queryFn: () => dhcpImportApi.windowsServers(),
    enabled: source === "windows_dhcp",
  });

  const settings = {
    file: isFileSource ? state.file : null,
    serverId: isFileSource ? "" : state.serverId,
    groupId: state.groupId,
    spaceId: state.spaceId,
    blockId: state.blockId,
  };
  // #6913 — the preview lasts only while these stay as they were.
  const [preview, beginPreview] = usePreviewResult<
    typeof settings,
    DHCPImportPreview
  >(settings);

  const previewMut = useMutation({
    mutationFn: ({
      settings: sent,
    }: PreviewRequest<typeof settings, DHCPImportPreview>) => {
      if (!sent.groupId)
        throw new Error("Pick a target DHCP server group first");
      if (isFileSource) {
        if (!sent.file) throw new Error("Choose a config file first");
        const fn =
          source === "kea"
            ? dhcpImportApi.keaPreview
            : dhcpImportApi.iscPreview;
        return fn(sent.file, sent.groupId, sent.spaceId || undefined);
      }
      if (!sent.serverId) throw new Error("Pick a Windows DHCP server first");
      return dhcpImportApi.windowsPreview({
        server_id: sent.serverId,
        target_group_id: sent.groupId,
        ipam_space_id: sent.spaceId || null,
      });
    },
    onSuccess: (preview, req) => {
      if (!req.accept(preview)) {
        setState((s) => ({ ...s, phase: "select" }));
        return;
      }
      const decisions: Record<string, DHCPImportConflictDecision> = {};
      for (const c of preview.conflicts) {
        if (c.existing_scope_id)
          decisions[c.subnet_cidr] = { action: c.action };
      }
      setState((s) => ({
        ...s,
        decisions,
        enableScopes: null,
        phase: "ready",
        error: null,
      }));
    },
    onError: (err: unknown, req) => {
      const error = req.current() ? extractError(err) : null;
      setState((s) => ({ ...s, phase: "select", error }));
    },
  });

  const commitMut = useMutation({
    mutationFn: () => {
      if (!preview) throw new Error("Preview first");
      return dhcpImportApi.commit(source, {
        target_group_id: preview.settings.groupId,
        ipam_space_id: preview.settings.spaceId || null,
        ipam_block_id: preview.settings.blockId || null,
        plan: preview.value,
        conflict_actions: state.decisions,
        enable_scopes: preview.value.keeps_source_state
          ? undefined
          : enableScopes,
      });
    },
    onSuccess: (answer) =>
      setState((s) =>
        "run_id" in answer
          ? { ...s, runId: answer.run_id, phase: "running", error: null }
          : { ...s, result: answer, phase: "result", error: null },
      ),
    onError: (err: unknown) =>
      setState((s) => ({ ...s, phase: "ready", error: extractError(err) })),
    onSettled: () =>
      queryClient.invalidateQueries({ queryKey: ["dhcp-import-runs"] }),
  });

  const conflictByCidr = useMemo(() => {
    const m = new Map<string, DHCPImportScopeConflict>();
    for (const c of preview?.value.conflicts ?? []) m.set(c.subnet_cidr, c);
    return m;
  }, [preview]);

  const reset = () => setState(emptyState());

  return (
    <div className="space-y-4">
      {state.error && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" />
          <div>{state.error}</div>
        </div>
      )}

      {state.phase === "result" && state.result ? (
        <CommitResultPanel result={state.result} onReset={reset} />
      ) : state.phase === "running" && state.runId ? (
        <RunPanel runId={state.runId} onReset={reset} />
      ) : (
        <>
          <fieldset disabled={commitMut.isPending} className="min-w-0">
            <ConfigureForm
              source={source}
              state={state}
              setState={setState}
              groups={groupsQ.data ?? []}
              spaces={spacesQ.data ?? []}
              blocks={blocksQ.data ?? []}
              servers={serversQ.data ?? []}
              serversLoading={serversQ.isLoading}
              serversError={serversQ.error}
              onPreview={() => {
                setState((s) => ({ ...s, phase: "previewing", error: null }));
                previewMut.mutate(beginPreview());
              }}
              previewing={previewMut.isPending}
            />
          </fieldset>

          {preview && state.phase !== "previewing" && (
            <PreviewPanel
              preview={preview.value}
              decisions={state.decisions}
              setDecisions={(updater) =>
                setState((s) => ({ ...s, decisions: updater(s.decisions) }))
              }
              conflictByCidr={conflictByCidr}
              enableScopes={enableScopes}
              setEnableScopes={(value) =>
                setState((s) => ({ ...s, enableScopes: value }))
              }
              canCreateSubnets={Boolean(state.spaceId && state.blockId)}
              onCommit={() => {
                setState((s) => ({ ...s, phase: "committing", error: null }));
                commitMut.mutate();
              }}
              committing={commitMut.isPending}
              onReset={reset}
            />
          )}
        </>
      )}
    </div>
  );
}

function extractError(err: unknown): string {
  return formatApiError(err);
}

// ── a running or ended import (#6152) ────────────────────────────────

const RUN_POLL_MS = 2000;

/** Still running, or reported failed only because its claim is gone: that one
 *  has no end time, and a later read can bring the real end (Redis back). */
function runIsOpen(run: DHCPImportRun): boolean {
  return run.status === "running" || !run.finished_at;
}

/** Follows one commit to its end. The import runs in the api, so leaving the
 *  page does not stop it. */
export function RunPanel({
  runId,
  onReset,
}: {
  runId: string;
  onReset: () => void;
}) {
  const queryClient = useQueryClient();
  const runQ = useQuery({
    queryKey: ["dhcp-import-run", runId],
    queryFn: async () => {
      const run = await dhcpImportApi.run(runId);
      if (run.status !== "running")
        queryClient.invalidateQueries({ queryKey: ["dhcp-import-runs"] });
      return run;
    },
    refetchInterval: (q) =>
      q.state.data && !runIsOpen(q.state.data) ? false : RUN_POLL_MS,
  });
  const run = runQ.data;

  if (run && run.status !== "running") {
    if (run.result)
      return <CommitResultPanel result={run.result} onReset={onReset} />;
    return (
      <div className="space-y-3">
        <div
          role="alert"
          className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" />
          <div>The import failed: {run.error}</div>
        </div>
        <div className="flex justify-end">
          <HeaderButton icon={RotateCcw} onClick={onReset}>
            Start over
          </HeaderButton>
        </div>
      </div>
    );
  }

  return (
    <div
      role="status"
      className="space-y-2 rounded-md border bg-muted/20 p-4 text-xs"
    >
      <div className="flex items-center gap-2 text-sm font-medium">
        <Loader2 className="h-4 w-4 animate-spin" /> Import running
      </div>
      {run && (
        <>
          <progress
            aria-label="Import progress"
            className="h-2 w-full"
            value={run.reservations_total ? run.reservations_done : undefined}
            max={run.reservations_total || undefined}
          />
          <div className="text-muted-foreground">{runProgress(run)}</div>
        </>
      )}
      <p className="text-muted-foreground">
        Do not commit it again. It goes on if you leave this page; how it ends
        is listed under Recent imports. Until a scope is written, changes in its
        subnet and DNS zone wait and may be refused.
      </p>
      {runQ.isError && (
        <>
          <p className="text-destructive">
            Cannot read the progress right now, retrying:{" "}
            {extractError(runQ.error)} If it stays this way, check the audit log
            or preview the file again to see what was written.
          </p>
          <HeaderButton icon={RotateCcw} onClick={onReset}>
            Stop following
          </HeaderButton>
        </>
      )}
    </div>
  );
}

function runProgress(run: DHCPImportRun): string {
  const scope = Math.min(run.scopes_done + 1, run.scopes_total);
  return [
    `Scope ${scope} of ${run.scopes_total}`,
    run.current_scope,
    `${run.reservations_done} of ${run.reservations_total} ${pluralize(run.reservations_total, "reservation")}`,
  ]
    .filter(Boolean)
    .join(" · ");
}

const RUN_STATUS_LABELS: Record<DHCPImportRun["status"], string> = {
  running: "running",
  succeeded: "done",
  completed_with_errors: "done, with failures",
  failed: "failed",
};

/** The last commits by anyone, so a page that was reloaded, closed or never
 *  started one can still see how it went. */
export function RecentImports() {
  const [shown, setShown] = useState<string | null>(null);
  const isSuperadmin = usePermissions().isSuperadmin;
  const runsQ = useQuery({
    queryKey: ["dhcp-import-runs"],
    queryFn: () => dhcpImportApi.runs(),
    enabled: isSuperadmin,
    refetchInterval: (q) =>
      q.state.data?.some(runIsOpen) ? RUN_POLL_MS : false,
  });
  const runs = (runsQ.data ?? []).slice(0, 5);
  // Only with nothing to show: a poll that fails later must not take away the
  // list and the run being followed (an api restart).
  if (runsQ.isError && !runsQ.data)
    return (
      <p className="mb-4 text-xs">
        <ListReadError error={runsQ.error} what="the recent imports" />
      </p>
    );
  if (runs.length === 0) return null;
  return (
    <div className="mb-4 space-y-2 rounded-md border bg-muted/20 p-3 text-xs">
      <div className="font-semibold uppercase tracking-wider text-muted-foreground">
        Recent imports
      </div>
      <ul className="space-y-1">
        {runs.map((r) => (
          <li key={r.run_id} className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{RUN_STATUS_LABELS[r.status]}</span>
            <span className="text-muted-foreground">
              {TABS.find((t) => t.id === r.source)?.label} ·{" "}
              {new Date(r.created_at).toLocaleString()} · {r.requested_by}
              {r.status === "running" && ` · ${runProgress(r)}`}
            </span>
            <button
              type="button"
              className="underline underline-offset-2"
              aria-expanded={shown === r.run_id}
              onClick={() => setShown(shown === r.run_id ? null : r.run_id)}
            >
              {shown === r.run_id ? "Hide" : "Show"}
            </button>
          </li>
        ))}
      </ul>
      {shown && (
        <RunPanel key={shown} runId={shown} onReset={() => setShown(null)} />
      )}
    </div>
  );
}

// ── configure source + target ────────────────────────────────────────

function ConfigureForm({
  source,
  state,
  setState,
  groups,
  spaces,
  blocks,
  servers,
  serversLoading,
  serversError,
  onPreview,
  previewing,
}: {
  source: DHCPImportSource;
  state: ImportState;
  setState: React.Dispatch<React.SetStateAction<ImportState>>;
  groups: { id: string; name: string }[];
  spaces: { id: string; name: string }[];
  blocks: { id: string; name: string; network: string }[];
  servers: WindowsDHCPServerOption[];
  serversLoading: boolean;
  serversError: unknown;
  onPreview: () => void;
  previewing: boolean;
}) {
  const isFileSource = source === "kea" || source === "isc_dhcp";
  const accept =
    source === "kea" ? ".conf,.json,application/json" : ".conf,.txt,text/plain";
  const sourceReady = isFileSource
    ? Boolean(state.file)
    : Boolean(state.serverId);
  const canPreview = sourceReady && Boolean(state.groupId) && !previewing;
  const gate = useImportGate();
  const eligibleServers = servers.filter((s) => s.has_credentials);

  return (
    <div className="rounded-md border bg-muted/20 p-4">
      <div className="mb-3 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
        1. Configure source + target
      </div>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {/* Source */}
        <div className="space-y-3">
          {isFileSource ? (
            <div>
              <label
                htmlFor="dhcpimport-file"
                className="block text-sm font-medium"
              >
                Config file
              </label>
              <p className="mb-2 text-[11px] text-muted-foreground">
                {source === "kea"
                  ? "Kea kea-dhcp4.conf / kea-dhcp6.conf (JSON, comments OK). Max 25 MB."
                  : "ISC dhcpd.conf. Inline any include files first. Max 25 MB."}
              </p>
              <label
                className={cn(
                  "flex cursor-pointer items-center justify-center gap-2 rounded-md border border-dashed px-4 py-6 text-sm hover:bg-muted",
                  state.file && "bg-muted/40 text-foreground",
                )}
              >
                <FileUp className="h-4 w-4 text-muted-foreground" />
                <span>
                  {state.file
                    ? `${state.file.name} (${(state.file.size / 1024).toFixed(1)} KB)`
                    : "Choose file…"}
                </span>
                <input
                  id="dhcpimport-file"
                  type="file"
                  accept={accept}
                  className="sr-only"
                  onChange={(e) =>
                    setState((s) => ({
                      ...s,
                      file: e.target.files?.[0] ?? null,
                      phase: "select",
                      error: null,
                    }))
                  }
                />
              </label>
            </div>
          ) : (
            <div>
              <label
                htmlFor="dhcpimport-windows-dhcp-server"
                className="block text-sm font-medium"
              >
                Windows DHCP server
              </label>
              <p className="mb-2 text-[11px] text-muted-foreground">
                Registered windows_dhcp server with WinRM credentials. Servers
                without credentials are greyed out.
              </p>
              <select
                id="dhcpimport-windows-dhcp-server"
                value={state.serverId}
                onChange={(e) =>
                  setState((s) => ({
                    ...s,
                    serverId: e.target.value,
                    error: null,
                  }))
                }
                disabled={serversLoading}
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
              >
                <option value="">
                  {serversLoading
                    ? "Loading…"
                    : serversError
                      ? "— servers unavailable —"
                      : eligibleServers.length === 0
                        ? "— no eligible servers —"
                        : "— select —"}
                </option>
                {servers.map((srv) => (
                  <option
                    key={srv.id}
                    value={srv.id}
                    disabled={!srv.has_credentials}
                  >
                    {srv.name} ({srv.host})
                    {!srv.has_credentials ? " — no creds" : ""}
                  </option>
                ))}
              </select>
              {serversError ? (
                <p className="mt-1 text-xs">
                  <ListReadError
                    error={serversError}
                    what="the servers to import from"
                  />
                </p>
              ) : null}
            </div>
          )}

          <div>
            <label
              htmlFor="dhcpimport-target-dhcp-server-group"
              className="block text-sm font-medium"
            >
              Target DHCP server group
            </label>
            <p className="mb-2 text-[11px] text-muted-foreground">
              Imported scopes land in this group. A Kea server takes them on its
              next sync. SpatiumDDI writes each enabled scope to a Windows DHCP
              server or a FortiGate itself during the import, and reports the
              ones it could not write.
              {source === "windows_dhcp" &&
                " A Windows server you import from into its own group is not written."}
            </p>
            <select
              id="dhcpimport-target-dhcp-server-group"
              value={state.groupId}
              onChange={(e) =>
                setState((s) => ({ ...s, groupId: e.target.value }))
              }
              className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
            >
              <option value="">— select —</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* IPAM linkage */}
        <div className="space-y-3">
          <div className="rounded-md border border-dashed bg-background/40 p-3">
            <div className="mb-1 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
              <Info className="h-3 w-3" /> IPAM linkage
            </div>
            <p className="mb-2 text-[11px] text-muted-foreground">
              Every DHCP scope binds to an IPAM subnet. The importer links to an
              existing subnet whose CIDR matches; to auto-create the ones that
              don't exist yet, pick an IP space + block below. Leave them blank
              to link-only (unmatched scopes will report an error you can fix
              and re-run).
            </p>
            <label
              htmlFor="dhcpimport-ip-space"
              className="block text-sm font-medium"
            >
              IP space
            </label>
            <select
              id="dhcpimport-ip-space"
              value={state.spaceId}
              onChange={(e) =>
                setState((s) => ({
                  ...s,
                  spaceId: e.target.value,
                  blockId: "",
                }))
              }
              className="mb-2 w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
            >
              <option value="">— link-only (no auto-create) —</option>
              {spaces.map((sp) => (
                <option key={sp.id} value={sp.id}>
                  {sp.name}
                </option>
              ))}
            </select>
            {state.spaceId && (
              <>
                <label
                  htmlFor="dhcpimport-parent-block"
                  className="block text-sm font-medium"
                >
                  Parent block (for new subnets)
                </label>
                <select
                  id="dhcpimport-parent-block"
                  value={state.blockId}
                  onChange={(e) =>
                    setState((s) => ({ ...s, blockId: e.target.value }))
                  }
                  className="w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
                >
                  <option value="">— select a block —</option>
                  {blocks.map((b) => (
                    <option key={b.id} value={b.id}>
                      {b.name || b.network} ({b.network})
                    </option>
                  ))}
                </select>
              </>
            )}
          </div>
        </div>
      </div>

      <div className="mt-4 flex justify-end gap-2">
        <HeaderButton
          variant="primary"
          icon={previewing ? Loader2 : isFileSource ? Upload : ServerIcon}
          iconClassName={previewing ? "animate-spin" : undefined}
          onClick={onPreview}
          disabled={!canPreview || !!gate.disabled}
          title={gate.title}
        >
          {previewing
            ? isFileSource
              ? "Parsing…"
              : "Pulling scopes…"
            : "Preview import"}
        </HeaderButton>
      </div>
    </div>
  );
}

// ── preview + commit ──────────────────────────────────────────────────

export function PreviewPanel({
  preview,
  decisions,
  setDecisions,
  conflictByCidr,
  canCreateSubnets,
  onCommit,
  committing,
  onReset,
  enableScopes = false,
  setEnableScopes,
}: {
  enableScopes?: boolean;
  setEnableScopes?: (value: boolean) => void;
  preview: DHCPImportPreview;
  decisions: Record<string, DHCPImportConflictDecision>;
  setDecisions: (
    updater: (
      prev: Record<string, DHCPImportConflictDecision>,
    ) => Record<string, DHCPImportConflictDecision>,
  ) => void;
  conflictByCidr: Map<string, DHCPImportScopeConflict>;
  canCreateSubnets: boolean;
  onCommit: () => void;
  committing: boolean;
  onReset: () => void;
}) {
  const macs = preview.mac_blocks ?? [];
  const blocked = macs.filter((b) => !b.kept_off).map((b) => b.mac_address);
  const keptOff = macs.filter((b) => b.kept_off).map((b) => b.mac_address);
  const supportedClasses = preview.client_classes.filter((c) => c.supported);
  const unsupportedClasses = preview.client_classes.filter((c) => !c.supported);

  return (
    <div className="space-y-4">
      <div className="rounded-md border bg-muted/20 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            2. Review &amp; commit
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
            <span>
              <strong>{preview.scopes.length}</strong> scope
              {preview.scopes.length === 1 ? "" : "s"}
            </span>
            <span>·</span>
            <span>
              <strong>{preview.total_pools}</strong>{" "}
              {pluralize(preview.total_pools, "pool")}
            </span>
            <span>·</span>
            <span>
              <strong>{preview.total_reservations}</strong>{" "}
              {pluralize(preview.total_reservations, "reservation")}
            </span>
            <span>·</span>
            <span>
              <strong>{supportedClasses.length}</strong>{" "}
              {pluralize(supportedClasses.length, "class", "classes")}
            </span>
          </div>
        </div>

        {preview.warnings.length > 0 && (
          <WarnBlock title="Warnings" items={preview.warnings} />
        )}
        {preview.unsupported.length > 0 && (
          <WarnBlock title="Didn't import" items={preview.unsupported} />
        )}

        <div className="overflow-x-auto [container-type:inline-size] rounded-md border bg-background">
          <table className="w-full text-sm">
            <thead className="bg-muted/30 text-[11px] uppercase tracking-wider text-muted-foreground">
              <tr>
                <th className="px-3 py-2 text-left">Subnet</th>
                <th className="px-3 py-2 text-left">Family</th>
                <th className="px-3 py-2 text-right">Pools</th>
                <th className="px-3 py-2 text-right">Reservations</th>
                <th className="px-3 py-2 text-left">IPAM</th>
                <th className="px-3 py-2 text-left">Status</th>
                <th className="px-3 py-2 text-left">On conflict</th>
              </tr>
            </thead>
            <tbody>
              {preview.scopes.map((sc) => {
                const conflict = conflictByCidr.get(sc.subnet_cidr);
                const hasScopeConflict = Boolean(conflict?.existing_scope_id);
                const linksToSubnet = Boolean(conflict?.existing_subnet_id);
                const decision = decisions[sc.subnet_cidr] ?? {
                  action: "skip",
                };
                const effect =
                  hasScopeConflict && decision.action === "overwrite"
                    ? overwriteEffect(conflict)
                    : [];
                return (
                  <Fragment key={sc.subnet_cidr}>
                    <tr className="border-t align-top">
                      <td className="px-3 py-2 font-mono text-xs">
                        {sc.subnet_cidr}
                        {sc.parse_warnings.length > 0 && (
                          <ul
                            aria-label={`Notes for ${sc.subnet_cidr}`}
                            className="mt-1 max-w-md list-disc space-y-0.5 pl-4 font-sans text-[11px] text-amber-700 [overflow-wrap:anywhere] dark:text-amber-400"
                          >
                            {sc.parse_warnings.map((w, i) => (
                              <li key={i}>{w}</li>
                            ))}
                          </ul>
                        )}
                      </td>
                      <td className="px-3 py-2 text-xs">{sc.address_family}</td>
                      <td className="px-3 py-2 text-right text-xs tabular-nums">
                        {sc.pools.length}
                      </td>
                      <td className="px-3 py-2 text-right text-xs tabular-nums">
                        {sc.reservations.length}
                      </td>
                      <td className="px-3 py-2 text-xs">
                        {linksToSubnet ? (
                          <span className="text-muted-foreground">
                            link → {conflict?.existing_subnet_name}
                          </span>
                        ) : canCreateSubnets ? (
                          <span className="text-emerald-700 dark:text-emerald-400">
                            create subnet
                          </span>
                        ) : (
                          <span className="text-destructive">
                            no match — pick space+block
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        {hasScopeConflict ? (
                          <span
                            className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-400"
                            title={
                              conflict?.soft_deleted
                                ? "Overwrite is refused for a scope in the Trash: restore it (or empty it) from the Trash first, or skip."
                                : undefined
                            }
                          >
                            <AlertTriangle className="h-3 w-3" />
                            {conflict?.soft_deleted
                              ? "scope in Trash"
                              : "scope exists"}{" "}
                            ({conflict?.existing_pool_count}p/
                            {conflict?.existing_reservation_count}r)
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-400">
                            <CheckCircle2 className="h-3 w-3" />
                            new
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        {hasScopeConflict ? (
                          <select
                            value={decision.action}
                            onChange={(e) =>
                              setDecisions((prev) => ({
                                ...prev,
                                [sc.subnet_cidr]: {
                                  action: e.target
                                    .value as DHCPImportConflictDecision["action"],
                                },
                              }))
                            }
                            className="rounded-md border bg-background px-2 py-1 text-xs focus:outline-none focus:ring-2 focus:ring-ring"
                          >
                            <option value="skip">Skip</option>
                            <option
                              value="overwrite"
                              disabled={conflict?.soft_deleted}
                            >
                              {conflict?.soft_deleted
                                ? "Overwrite (not for Trash)"
                                : "Overwrite"}
                            </option>
                          </select>
                        ) : (
                          <span className="text-xs text-muted-foreground">
                            —
                          </span>
                        )}
                      </td>
                    </tr>
                    {effect.length > 0 && (
                      <tr>
                        <td colSpan={7} className="px-3 pb-2">
                          <ul
                            aria-label={`Overwrite of ${sc.subnet_cidr}`}
                            className="sticky left-3 w-[calc(100cqw-1.5rem)] space-y-0.5 rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-[11px] text-amber-700 [overflow-wrap:anywhere] dark:text-amber-400"
                          >
                            {effect.map((line) => (
                              <li key={line}>{line}</li>
                            ))}
                          </ul>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>

        {(preview.mac_blocks?.length ?? 0) > 0 && (
          <div className="mt-3 space-y-1 rounded-md border bg-background p-3 text-xs [overflow-wrap:anywhere]">
            <div className="font-medium">
              MAC blocks ({preview.mac_blocks!.length})
            </div>
            {blocked.length > 0 && (
              <>
                <p className="text-muted-foreground">
                  The file refuses to answer these clients. Commit adds them to
                  the server group&apos;s MAC blocklist.
                </p>
                <div className="font-mono">{someAddresses(blocked)}</div>
              </>
            )}
            {keptOff.length > 0 && (
              <>
                <p className="text-muted-foreground">
                  The file refuses to answer these clients too, but the server
                  group has a switched off or expired block for them and keeps
                  it: they are answered.
                </p>
                <div className="font-mono">{someAddresses(keptOff)}</div>
              </>
            )}
          </div>
        )}

        {(supportedClasses.length > 0 || unsupportedClasses.length > 0) && (
          <div className="mt-3 space-y-2 rounded-md border bg-background p-3 text-xs [overflow-wrap:anywhere]">
            <div className="font-medium">Client classes</div>
            {supportedClasses.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {supportedClasses.map((c) => (
                  <span
                    key={c.name}
                    className={cn(
                      "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium [overflow-wrap:anywhere]",
                      c.existing
                        ? "bg-amber-500/15 text-amber-700 dark:text-amber-400"
                        : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
                    )}
                  >
                    {c.existing ? (
                      <AlertTriangle className="h-3 w-3" />
                    ) : (
                      <CheckCircle2 className="h-3 w-3" />
                    )}
                    {c.name}
                    {c.existing === "different" &&
                      " (exists with another rule, which is kept)"}
                    {c.existing === "same" && " (exists already)"}
                  </span>
                ))}
              </div>
            )}
            {unsupportedClasses.length > 0 && (
              <div className="text-amber-700 dark:text-amber-400">
                {unsupportedClasses.length} class
                {unsupportedClasses.length === 1 ? "" : "es"} left for manual
                review (classifier expression not auto-translated):{" "}
                <span className="font-mono">
                  {unsupportedClasses.map((c) => c.name).join(", ")}
                </span>
              </div>
            )}
          </div>
        )}
      </div>

      {preview.keeps_source_state && preview.scopes.length > 0 && (
        <p className="rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground">
          The target group holds the Windows server, so each scope is imported
          enabled or disabled as Windows has it.
        </p>
      )}

      {setEnableScopes &&
        !preview.keeps_source_state &&
        preview.scopes.length > 0 && (
          <div className="rounded-md border bg-muted/20 p-3 text-xs">
            <label className="flex items-center gap-2 font-medium">
              <input
                type="checkbox"
                checked={enableScopes}
                disabled={committing}
                onChange={(e) => setEnableScopes(e.target.checked)}
              />
              Enable the imported scopes on commit
            </label>
            <p className="mt-1 text-muted-foreground">
              {preview.source === "windows_dhcp"
                ? "Windows is still serving these scopes. Left unticked, they are imported disabled, so two DHCP servers do not answer one subnet. Enable each once Windows has stopped answering it, or use the guided Windows cutover."
                : "Ticked, each new scope is enabled or disabled as the file has it. Untick to import them disabled, for a server that is still serving them."}{" "}
              {preview.source === "windows_dhcp"
                ? "An overwritten scope that is not enabled this way keeps its current state."
                : "An overwritten scope keeps its current state."}
            </p>
          </div>
        )}

      <div className="flex flex-wrap items-center justify-end gap-2">
        <HeaderButton icon={RotateCcw} onClick={onReset} disabled={committing}>
          Start over
        </HeaderButton>
        <HeaderButton
          variant="primary"
          icon={committing ? Loader2 : Database}
          iconClassName={committing ? "animate-spin" : undefined}
          onClick={onCommit}
          disabled={committing}
        >
          {committing ? "Committing…" : "Commit import"}
        </HeaderButton>
      </div>
    </div>
  );
}

/** The first few of a list of addresses, and how many more there are. */
function someAddresses(addresses: string[]): string {
  const shown = addresses.slice(0, 10).join(", ");
  const more = addresses.length - 10;
  return more > 0 ? `${shown} and ${more} more` : shown;
}

/** What an Overwrite of this scope deleted. */
function overwriteDeleted(s: DHCPImportCommitResult["scopes"][number]) {
  const pools = s.pools_removed ?? 0;
  const reservations = s.reservations_removed ?? 0;
  const addresses = s.addresses_removed ?? [];
  const head = `Deleted ${pools} ${pluralize(pools, "pool")}, ${reservations} ${pluralize(reservations, "reservation")} and ${addresses.length} IP ${pluralize(addresses.length, "address", "addresses")}`;
  return addresses.length > 0 ? `${head}: ${someAddresses(addresses)}` : head;
}

/** What Overwrite does to the scope and to the addresses of its old
 *  reservations. */
function overwriteEffect(conflict?: DHCPImportScopeConflict): string[] {
  const removes = conflict?.overwrite_removes ?? [];
  const keeps = conflict?.overwrite_keeps ?? [];
  const frees = conflict?.overwrite_frees ?? [];
  const returns = conflict?.overwrite_returns ?? [];
  const lines: string[] = (conflict?.overwrite_changes ?? []).map(
    (change) => `Overwrite changes: ${change}`,
  );
  lines.push(...(conflict?.overwrite_settings_kept ?? []));
  if (removes.length > 0) {
    lines.push(
      `Overwrite deletes ${removes.length} reservation IP ${pluralize(removes.length, "address", "addresses")}, with the DNS records published for them: ${someAddresses(removes)}.`,
    );
  }
  if (returns.length > 0) {
    lines.push(
      `Overwrite gives back ${returns.length} IP ${pluralize(returns.length, "address", "addresses")} that a reservation had taken over, to what IPAM had before (the earlier host, or the subnet's gateway, network or broadcast address): ${someAddresses(returns)}.`,
    );
  }
  if (keeps.length > 0) {
    lines.push(
      `Overwrite keeps ${keeps.length} IP ${pluralize(keeps.length, "address", "addresses")} with DNS aliases, OT devices, BACnet/IP devices, multicast memberships, DICOM AEs or E911 location bindings, or that the file or another DHCP scope on the subnet reserves: ${someAddresses(keeps)}. One the file reserves takes the file's reservation and hostname; one only another scope reserves takes that reservation's; any other stays in IPAM.`,
    );
  }
  if (frees.length > 0) {
    lines.push(
      `Overwrite frees ${frees.length} IP ${pluralize(frees.length, "address", "addresses")} with an E911 location binding and deactivates the binding: ${someAddresses(frees)}.`,
    );
  }
  return lines;
}

function WarnBlock({ title, items }: { title: string; items: string[] }) {
  return (
    <div className="mb-3 space-y-1 rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-xs">
      <div className="font-medium text-amber-700 dark:text-amber-400">
        {title}
      </div>
      {items.map((w, i) => (
        <div key={i} className="text-amber-700/90 dark:text-amber-300/90">
          {w}
        </div>
      ))}
    </div>
  );
}

export function CommitResultPanel({
  result,
  onReset,
}: {
  result: DHCPImportCommitResult;
  onReset: () => void;
}) {
  return (
    <div className="space-y-4">
      <div className="rounded-md border bg-muted/20 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            Import complete
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <Stat
              label="Created"
              value={result.total_scopes_created}
              tone="success"
            />
            <Stat
              label="Overwrote"
              value={result.total_scopes_overwrote}
              tone="amber"
            />
            <Stat
              label="Skipped"
              value={result.total_scopes_skipped}
              tone="muted"
            />
            <Stat
              label="Failed"
              value={result.total_scopes_failed}
              tone="destructive"
            />
            <span className="text-muted-foreground">·</span>
            <Stat
              label="Subnets"
              value={result.total_subnets_created}
              tone="success"
            />
            <Stat
              label="Pools"
              value={result.total_pools_created}
              tone="success"
            />
            <Stat
              label="Reservations"
              value={result.total_reservations_created}
              tone="success"
            />
            <Stat
              label="Classes"
              value={result.client_classes_created}
              tone="success"
            />
            {(result.mac_blocks_created ?? 0) > 0 && (
              <Stat
                label="MAC blocks"
                value={result.mac_blocks_created!}
                tone="success"
              />
            )}
          </div>
        </div>

        <div className="overflow-x-auto rounded-md border bg-background">
          <table className="w-full text-sm">
            <thead className="bg-muted/30 text-[11px] uppercase tracking-wider text-muted-foreground">
              <tr>
                <th className="px-3 py-2 text-left">Subnet</th>
                <th className="px-3 py-2 text-left">Action</th>
                <th className="px-3 py-2 text-right">Pools</th>
                <th className="px-3 py-2 text-right">Reservations</th>
                <th className="px-3 py-2 text-left">Error</th>
              </tr>
            </thead>
            <tbody>
              {result.scopes.map((s) => (
                <tr key={s.subnet_cidr} className="border-t align-top">
                  <td className="px-3 py-2 font-mono text-xs">
                    {s.subnet_cidr}
                    {s.subnet_created && (
                      <span className="ml-1 rounded bg-emerald-500/15 px-1 text-[9px] text-emerald-700 dark:text-emerald-400">
                        +subnet
                      </span>
                    )}
                    {s.is_active === false && (
                      <span className="ml-1 rounded bg-amber-500/15 px-1 text-[9px] text-amber-700 dark:text-amber-400">
                        disabled
                      </span>
                    )}
                    {(s.addresses_kept?.length ?? 0) > 0 && (
                      <div className="mt-1 max-w-md font-sans text-[11px] text-muted-foreground [overflow-wrap:anywhere]">
                        Kept {s.addresses_kept!.length} IP{" "}
                        {pluralize(
                          s.addresses_kept!.length,
                          "address",
                          "addresses",
                        )}
                        : {someAddresses(s.addresses_kept!)}
                      </div>
                    )}
                    {(s.addresses_returned?.length ?? 0) > 0 && (
                      <div className="mt-1 max-w-md font-sans text-[11px] text-muted-foreground [overflow-wrap:anywhere]">
                        Gave back {s.addresses_returned!.length} IP{" "}
                        {pluralize(
                          s.addresses_returned!.length,
                          "address",
                          "addresses",
                        )}{" "}
                        to what IPAM had before the reservation:{" "}
                        {someAddresses(s.addresses_returned!)}
                      </div>
                    )}
                    {s.action_taken === "overwrote" && (
                      <div className="mt-1 max-w-md font-sans text-[11px] text-amber-700 [overflow-wrap:anywhere] dark:text-amber-400">
                        {overwriteDeleted(s)}
                      </div>
                    )}
                    {(s.addresses_freed?.length ?? 0) > 0 && (
                      <div className="mt-1 max-w-md font-sans text-[11px] text-amber-700 [overflow-wrap:anywhere] dark:text-amber-400">
                        Freed, E911 binding deactivated:{" "}
                        {someAddresses(s.addresses_freed!)}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2">
                    <ActionPill action={s.action_taken} />
                  </td>
                  <td className="px-3 py-2 text-right text-xs tabular-nums">
                    {s.pools_created}
                  </td>
                  <td className="px-3 py-2 text-right text-xs tabular-nums">
                    {s.reservations_created}
                  </td>
                  <td className="px-3 py-2 text-xs text-destructive">
                    {s.error ?? ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {result.warnings.length > 0 && (
          <WarnBlock title="Warnings" items={result.warnings} />
        )}
      </div>

      <div className="flex justify-end">
        <HeaderButton icon={Trash2} onClick={onReset}>
          Import another
        </HeaderButton>
      </div>
    </div>
  );
}

function Stat({
  label,
  value,
  tone,
}: {
  label: string;
  value: number;
  tone: "success" | "amber" | "muted" | "destructive";
}) {
  const tones: Record<string, string> = {
    success: "text-emerald-700 dark:text-emerald-400",
    amber: "text-amber-700 dark:text-amber-400",
    muted: "text-muted-foreground",
    destructive: "text-destructive",
  };
  return (
    <span className="inline-flex items-baseline gap-1">
      <span className={cn("font-semibold tabular-nums", tones[tone])}>
        {value}
      </span>
      <span className="text-muted-foreground">{label}</span>
    </span>
  );
}

function ActionPill({ action }: { action: string }) {
  const map: Record<string, { tone: string; label: string }> = {
    created: {
      tone: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
      label: "created",
    },
    overwrote: {
      tone: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
      label: "overwrote",
    },
    skipped: {
      tone: "bg-zinc-500/15 text-zinc-700 dark:text-zinc-400",
      label: "skipped",
    },
    failed: { tone: "bg-destructive/15 text-destructive", label: "failed" },
  };
  const m = map[action] ?? map["skipped"];
  return (
    <span
      className={cn(
        "inline-flex rounded-full px-2 py-0.5 text-[10px] font-medium",
        m.tone,
      )}
    >
      {m.label}
    </span>
  );
}
