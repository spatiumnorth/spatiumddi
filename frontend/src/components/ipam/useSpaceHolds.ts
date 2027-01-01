import { useQuery } from "@tanstack/react-query";

import { useTenantUser } from "@/hooks/useTenantUser";
import { subnetHoldsApi, type SubnetHold } from "@/lib/api";
import { cidrContains } from "@/lib/cidr";

/** Every active hold of a space. The Holds panel and the block's free-space
 *  band and treemap share the one read. The hold routes refuse every tenant
 *  user, so theirs is never sent (#6316). */
export function useSpaceHolds(spaceId: string) {
  const tenantUser = useTenantUser();
  return useQuery({
    enabled: !tenantUser,
    queryKey: ["subnet-holds", spaceId],
    // The API answers one page; the overlap filters need every active hold
    // of the space, so page through (#5695).
    queryFn: async () => {
      const PAGE = 1000;
      const all: SubnetHold[] = [];
      for (let offset = 0; ; offset += PAGE) {
        const page = await subnetHoldsApi.list({
          space_id: spaceId,
          status: "active",
          limit: PAGE,
          offset,
        });
        all.push(...page);
        if (page.length < PAGE) return all;
      }
    },
  });
}

/** The parts of ``block`` to draw as held: each hold clipped to the block (one
 *  made wider than it holds all of it), less those lying inside a child block,
 *  which draws its own space. */
export function heldWithin(
  holds: SubnetHold[],
  block: string,
  childBlocks: string[],
): { network: string; reason: string }[] {
  const out: { network: string; reason: string }[] = [];
  for (const h of holds) {
    const network = cidrContains(h.network, block)
      ? block
      : cidrContains(block, h.network)
        ? h.network
        : null;
    if (!network || childBlocks.some((c) => cidrContains(c, network))) continue;
    out.push({ network, reason: h.reason });
  }
  return out;
}
