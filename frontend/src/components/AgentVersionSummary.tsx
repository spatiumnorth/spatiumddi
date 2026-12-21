import { useQueries, useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import {
  dhcpApi,
  dnsApi,
  versionApi,
  type DHCPServer,
  type DNSServer,
} from "@/lib/api";
import {
  VERSION_FILTER_DIFFERS,
  VERSION_FILTER_PARAM,
  countSkew,
  skewSummaryText,
} from "@/lib/agentVersionSkew";

const QUERY = `?${VERSION_FILTER_PARAM}=${VERSION_FILTER_DIFFERS}`;

/**
 * "3 of 12 agents are behind 1.2.0", linking to the filtered server lists
 * (#5941). Draws nothing when no agent differs.
 */
export function AgentVersionSummary({
  dnsServers,
  dhcpServers,
  className = "",
}: {
  dnsServers: DNSServer[];
  dhcpServers: DHCPServer[];
  className?: string;
}) {
  const { data: info } = useQuery({
    queryKey: ["version"],
    queryFn: versionApi.get,
  });
  const dns = countSkew(dnsServers);
  const dhcp = countSkew(dhcpServers);
  const text = skewSummaryText(
    {
      agents: dns.agents + dhcp.agents,
      behind: dns.behind + dhcp.behind,
      ahead: dns.ahead + dhcp.ahead,
    },
    info?.version ?? "the control plane",
  );
  if (!text) return null;
  return (
    <div
      data-testid="agent-version-summary"
      className={`flex flex-wrap items-center gap-x-3 gap-y-1 text-xs ${className}`}
    >
      <span>{text}</span>
      {[
        { label: "DNS", path: "/dns", n: dns.behind + dns.ahead },
        { label: "DHCP", path: "/dhcp", n: dhcp.behind + dhcp.ahead },
      ]
        .filter((l) => l.n > 0)
        .map((l) => (
          <Link
            key={l.label}
            to={`${l.path}${QUERY}`}
            className="text-primary hover:underline"
          >
            {l.label} ({l.n})
          </Link>
        ))}
    </div>
  );
}

/** The same line for a page that has not read the server lists itself. */
export function FleetAgentVersionSummary({
  className = "",
}: {
  className?: string;
}) {
  const { enabled, ready } = useFeatureModules();
  const dnsOn = ready && enabled("core.dns");
  const dhcpOn = ready && enabled("core.dhcp");
  const { data: groups = [] } = useQuery({
    queryKey: ["dns-groups"],
    queryFn: dnsApi.listGroups,
    enabled: dnsOn,
  });
  const dnsQueries = useQueries({
    queries: groups.map((g) => ({
      queryKey: ["dns-servers", g.id],
      queryFn: () => dnsApi.listServers(g.id),
    })),
  });
  const { data: dhcpServers = [] } = useQuery({
    queryKey: ["dhcp-servers"],
    queryFn: () => dhcpApi.listServers(),
    enabled: dhcpOn,
  });
  return (
    <AgentVersionSummary
      dnsServers={dnsQueries.flatMap((q) => q.data ?? [])}
      dhcpServers={dhcpServers}
      className={className}
    />
  );
}
