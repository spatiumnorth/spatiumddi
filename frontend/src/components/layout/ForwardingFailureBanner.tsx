import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { TriangleAlert } from "lucide-react";

import { settingsApi } from "@/lib/api";
import { usePermissions } from "@/hooks/usePermissions";
import { FAILING_FORWARDS_KEY } from "@/lib/forwarding";
import { isRefused } from "@/lib/refusal";

/**
 * Says that alerts or audit events are not getting out (#6036).
 *
 * The server names only enabled targets that have been failing for a minute
 * with no success since, so a delivery made good within that minute does not
 * flash it. No dismiss: it goes away on the next successful delivery or Test,
 * or when the target is disabled or removed.
 */
export function ForwardingFailureBanner() {
  // The forwarding targets are superadmin-only, like the list in Settings.
  // Never ask otherwise: each refusal is an audited ``denied`` row (#1864).
  const { isSuperadmin } = usePermissions();
  const { data } = useQuery({
    queryKey: FAILING_FORWARDS_KEY,
    queryFn: settingsApi.listFailingAuditTargets,
    enabled: isSuperadmin,
    refetchInterval: (q) => (isRefused(q.state.error) ? false : 60_000),
    staleTime: 30_000,
  });

  if (!isSuperadmin || !data?.length) return null;
  const [first] = data;
  const since = new Date(first.failing_since).toLocaleString();

  return (
    <div
      role="status"
      className="border-b border-red-500/40 bg-red-500/10 px-4 py-2 text-xs text-red-800 dark:text-red-300"
    >
      <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-2">
        <TriangleAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span className="min-w-0 flex-1 basis-48 break-words">
          <strong>Alert and audit forwarding is failing</strong>{" "}
          {data.length === 1
            ? `for "${first.name}" since ${since}.`
            : `for ${data.length} targets: ${data.map((t) => `"${t.name}"`).join(", ")}.`}
        </span>
        <Link
          to="/settings?section=audit-forward"
          className="inline-flex shrink-0 items-center rounded-md border border-red-500/40 bg-background px-2 py-0.5 font-medium hover:bg-red-500/10"
        >
          See why
        </Link>
      </div>
    </div>
  );
}
