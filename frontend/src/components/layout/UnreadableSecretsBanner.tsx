import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { TriangleAlert } from "lucide-react";

import { Modal } from "@/components/ui/modal";
import { diagnosticsApi, formatApiError, type SecretsHealth } from "@/lib/api";
import { usePermissions } from "@/hooks/usePermissions";
import { isRefused } from "@/lib/refusal";
import { cn } from "@/lib/utils";
import { CaKeyUnreadableNotice } from "@/pages/appliance/CaKeyUnreadableNotice";

const SECRETS_HEALTH_KEY = ["diagnostics", "secrets-health"];

// The server keeps the result and refreshes it itself; this only reads it.
function useSecretsHealth() {
  // Superadmin only, on the server too. Never ask otherwise: each refusal is
  // an audited ``denied`` row (#1864).
  const { isSuperadmin } = usePermissions();
  const { data } = useQuery({
    queryKey: SECRETS_HEALTH_KEY,
    queryFn: diagnosticsApi.secretsHealth,
    enabled: isSuperadmin,
    refetchInterval: (q) => (isRefused(q.state.error) ? false : 5 * 60_000),
    staleTime: 60_000,
  });
  const report = isSuperadmin ? data : undefined;
  const warn = !!report && (report.state === "failed" || report.affected > 0);
  return { report, warn };
}

function headline(report: SecretsHealth) {
  if (!report.affected) {
    return "Could not check whether stored passwords and keys can still be read.";
  }
  const what =
    report.affected === 1
      ? "1 stored password, token or key cannot be read"
      : `${report.affected} stored passwords, tokens or keys cannot be read`;
  const ca = report.appliance_ca ? ", including the appliance CA key" : "";
  return `${what} with this install's key${ca}.`;
}

/**
 * Says that stored secrets no longer open with this install's key (#7259).
 * No dismiss: it goes away when a check finds nothing unreadable.
 */
export function UnreadableSecretsBanner() {
  const { report, warn } = useSecretsHealth();
  const [open, setOpen] = useState(false);

  return (
    <>
      {warn && report && (
        <div
          role="status"
          className="border-b border-red-500/40 bg-red-500/10 px-4 py-2 text-xs text-red-800 dark:text-red-300"
        >
          <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-2">
            <TriangleAlert
              className="h-3.5 w-3.5 shrink-0"
              aria-hidden="true"
            />
            <span className="min-w-0 flex-1 basis-48 break-words">
              <strong>{headline(report)}</strong>
            </span>
            <button
              type="button"
              onClick={() => setOpen(true)}
              className="inline-flex shrink-0 items-center rounded-md border border-red-500/40 bg-background px-2 py-0.5 font-medium hover:bg-red-500/10"
            >
              See details
            </button>
          </div>
        </div>
      )}
      {/* Stays open when a repair clears the warning, so the result of
          "Check again" (or of regenerating the CA) can be read. */}
      {open && report && (
        <UnreadableSecretsModal
          report={report}
          onClose={() => setOpen(false)}
        />
      )}
    </>
  );
}

/** The same warning beside a button that starts an upgrade. Never blocks. */
export function UnreadableSecretsUpgradeNotice() {
  const { report, warn } = useSecretsHealth();
  if (!warn || !report) return null;
  return (
    <div
      role="alert"
      className={cn(
        "rounded-md border px-3 py-2 text-xs",
        report.appliance_ca
          ? "border-rose-500/50 bg-rose-500/10 text-rose-800 dark:text-rose-300"
          : "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300",
      )}
    >
      <strong>{headline(report)}</strong>{" "}
      {!report.affected
        ? "Check again before upgrading (See details at the top of the page)."
        : report.appliance_ca
          ? "Regenerate the appliance CA before upgrading (See details at the top of the page)."
          : "Repair them before upgrading (See details at the top of the page)."}
    </div>
  );
}

function UnreadableSecretsModal({
  report,
  onClose,
}: {
  report: SecretsHealth;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const check = useMutation({
    mutationFn: diagnosticsApi.checkSecretsHealth,
    onSuccess: (data) => qc.setQueryData(SECRETS_HEALTH_KEY, data),
  });
  const unlisted = report.affected - report.items.length;

  return (
    <Modal title="Stored values that cannot be read" onClose={onClose} wide>
      <div className="space-y-3 text-sm">
        {report.state === "failed" && (
          <p role="alert" className="text-red-700 dark:text-red-300">
            The last check could not run
            {!report.checked_at
              ? ", so it is not known whether anything is affected."
              : report.items.length > 0
                ? "; the list below is from the last one that did."
                : ". The last one that did found nothing unreadable."}
          </p>
        )}
        {report.state === "ok" && <p>Every value checked can be read.</p>}
        {report.items.length > 0 && (
          <>
            <p className="text-muted-foreground">
              These were stored with a key this install no longer has. Enter
              each one again and it is stored with the current key. Do not put
              an earlier key back: whatever was saved since would stop being
              readable.
            </p>
            <ul className="divide-y rounded-md border">
              {report.items.map((item, i) => (
                <li key={i} className="px-3 py-2">
                  <div className="break-words font-medium">
                    {item.name ? `${item.kind} ${item.name}` : item.kind}:{" "}
                    {item.field}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {item.remedy}
                  </div>
                </li>
              ))}
            </ul>
          </>
        )}
        {unlisted > 0 && (
          <p className="text-xs text-muted-foreground">
            And {unlisted} more, not listed.
          </p>
        )}
        {/* Only the CA has a repair button. It stays mounted so what it
            answers is still shown after the CA is readable again. */}
        <CaKeyUnreadableNotice
          error={report.appliance_ca ? CA_UNREADABLE : null}
          isSuperadmin
          onRegenerated={() => check.mutate()}
        />
        {report.truncated.length > 0 && (
          <p className="text-xs text-amber-700 dark:text-amber-300">
            Not everything was checked: only the first rows of{" "}
            {report.truncated.join(", ")}. There may be more.
          </p>
        )}
        {check.error && (
          <p role="alert" className="text-xs text-red-700 dark:text-red-300">
            {formatApiError(check.error, "The check failed")}
          </p>
        )}
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs text-muted-foreground">
            {report.checked_at
              ? `Checked ${new Date(report.checked_at).toLocaleString()}`
              : "Never checked"}
          </span>
          <button
            type="button"
            disabled={check.isPending}
            onClick={() => check.mutate()}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
          >
            {check.isPending ? "Checking…" : "Check again"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// What CaKeyUnreadableNotice reads: the coded refusal Approve / Re-key answer.
const CA_UNREADABLE = {
  response: {
    data: {
      detail: {
        code: "appliance_ca_key_unreadable",
        message:
          "The appliance CA private key cannot be read with this install's key.",
      },
    },
  },
};
