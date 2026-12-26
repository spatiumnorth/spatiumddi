import { useQuery } from "@tanstack/react-query";

import { usePermissions } from "@/hooks/usePermissions";
import { useTenantUser } from "@/hooks/useTenantUser";
import { dhcpApi, dnsApi } from "@/lib/api";

/** The DNS and DHCP server group lists for a page whose own permission does
 *  not come with them, such as the IPAM templates and subnet plans (#6389).
 *  A list the role may not read is not asked, since each refusal writes a
 *  `denied` audit row; nor is either for a tenant user, whom the API refuses
 *  whatever their roles grant. A failed permissions read says nothing about
 *  the role, so then the server is asked. */
export function useServerGroupLists(dnsOn: boolean, dhcpOn: boolean) {
  const { can, isError } = usePermissions();
  const tenantUser = useTenantUser();
  const dnsGroupsQ = useQuery({
    queryKey: ["dns-groups"],
    queryFn: dnsApi.listGroups,
    enabled: dnsOn && !tenantUser && (isError || can("read", "dns_group")),
  });
  const dhcpGroupsQ = useQuery({
    queryKey: ["dhcp-groups"],
    queryFn: dhcpApi.listGroups,
    // The server group routes are gated on `dhcp_server`.
    enabled: dhcpOn && !tenantUser && (isError || can("read", "dhcp_server")),
  });
  return { dnsGroupsQ, dhcpGroupsQ };
}
