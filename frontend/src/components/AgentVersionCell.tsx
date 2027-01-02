import type { VersionSkew } from "@/lib/api";

const BADGE: Partial<Record<VersionSkew, string>> = {
  behind: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
  ahead: "bg-sky-500/15 text-sky-700 dark:text-sky-400",
};

function titleFor(skew: VersionSkew | undefined): string {
  switch (skew) {
    case "same":
      return "Same release as the control plane";
    case "behind":
      return "Older release than the control plane";
    case "ahead":
      return "Newer release than the control plane";
    case "not_applicable":
      return "No agent: the control plane drives this server itself";
    default:
      return "Cannot be compared with the control plane: a dev or nightly build, or no version reported";
  }
}

/**
 * The server list's Agent version column (#5941): the version the agent
 * reports, with a badge when it is another release than the control plane's.
 */
export function AgentVersionCell({
  server,
  className = "",
}: {
  server: { agent_version?: string | null; version_skew?: VersionSkew };
  className?: string;
}) {
  const skew = server.version_skew;
  const badge = skew ? BADGE[skew] : undefined;
  return (
    <span
      data-testid="agent-version-cell"
      title={titleFor(skew)}
      className={`inline-flex items-center gap-1 whitespace-nowrap text-xs tabular-nums text-muted-foreground ${className}`}
    >
      <span className="text-[10px] uppercase tracking-wide">Agent</span>
      <span className="max-w-[14rem] truncate">
        {skew === "not_applicable" ? "—" : (server.agent_version ?? "unknown")}
      </span>
      {badge && (
        <span
          className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${badge}`}
        >
          {skew}
        </span>
      )}
    </span>
  );
}
