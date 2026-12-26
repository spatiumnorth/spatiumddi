import { AgentVersionCell } from "@/components/AgentVersionCell";
import { VersionDiffersToggle } from "@/components/VersionDiffersToggle";
import type { VersionSkew } from "@/lib/api";
import { versionDiffers } from "@/lib/agentVersionSkew";

export type SkewListServer = {
  id: string;
  name: string;
  driver: string;
  agent_version?: string | null;
  version_skew?: VersionSkew;
  removing?: boolean;
  groupId: string | null;
  groupName: string | null;
};

/**
 * Every server, of all groups, whose agent runs another release than the
 * control plane (#5941): what the dashboard and Fleet summaries link to while
 * no group is selected.
 */
export function AgentVersionSkewList({
  kind,
  servers,
  loading,
  error,
  onOpenGroup,
  onClear,
}: {
  kind: "DNS" | "DHCP";
  servers: SkewListServer[];
  loading: boolean;
  error?: unknown;
  onOpenGroup: (groupId: string) => void;
  onClear: () => void;
}) {
  const rows = servers.filter((s) => !s.removing && versionDiffers(s));
  return (
    <div className="h-full overflow-y-auto p-6">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">
          {kind} agents on another release
        </h2>
        <VersionDiffersToggle checked onChange={onClear} />
      </div>
      {rows.length === 0 ? (
        <p className="text-sm italic text-muted-foreground">
          {error != null
            ? "The servers could not be read."
            : loading
              ? "Loading…"
              : `No ${kind} agent runs another release than the control plane.`}
        </p>
      ) : (
        <>
          {error != null && (
            <p role="alert" className="mb-2 text-xs text-destructive">
              Some servers could not be read; this list may be incomplete.
            </p>
          )}
          <ul className="divide-y rounded-md border bg-card">
            {rows.map((s) => (
              <li
                key={s.id}
                className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
              >
                <div className="min-w-0">
                  <span className="text-sm font-medium">{s.name}</span>
                  <span className="ml-2 text-xs text-muted-foreground">
                    {s.driver}
                  </span>
                </div>
                <div className="flex items-center gap-4">
                  <AgentVersionCell server={s} />
                  {s.groupId ? (
                    <button
                      type="button"
                      className="text-xs text-primary hover:underline"
                      onClick={() => onOpenGroup(s.groupId as string)}
                    >
                      {s.groupName ?? "Open group"}
                    </button>
                  ) : (
                    <span className="text-xs text-muted-foreground">
                      no group
                    </span>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
