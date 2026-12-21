// Which DNS / DHCP agents run another release than the control plane (#5941).
// The verdict is the server's (backend/app/core/versions.py); this only counts
// and words it.

import type { VersionSkew } from "@/lib/api";

/** The `?version=differs` value the server lists filter on. */
export const VERSION_FILTER_PARAM = "version";
export const VERSION_FILTER_DIFFERS = "differs";

type Row = { version_skew?: VersionSkew; removing?: boolean };

export function versionDiffers(server: Row): boolean {
  return server.version_skew === "behind" || server.version_skew === "ahead";
}

export type SkewCounts = { agents: number; behind: number; ahead: number };

/** Agentless servers and servers being removed are not agents to count. */
export function countSkew(servers: Row[]): SkewCounts {
  const agents = servers.filter(
    (s) => !s.removing && s.version_skew !== "not_applicable",
  );
  return {
    agents: agents.length,
    behind: agents.filter((s) => s.version_skew === "behind").length,
    ahead: agents.filter((s) => s.version_skew === "ahead").length,
  };
}

/** "3 of 12 agents are behind 1.2.0", or null when none differs. */
export function skewSummaryText(
  { agents, behind, ahead }: SkewCounts,
  version: string,
): string | null {
  if (!behind && !ahead) return null;
  const n = behind || ahead;
  const text = `${n} of ${agents} ${agents === 1 ? "agent" : "agents"} ${
    n === 1 ? "is" : "are"
  } ${behind ? "behind" : "ahead of"} ${version}`;
  return behind && ahead ? `${text}, ${ahead} ahead` : text;
}
