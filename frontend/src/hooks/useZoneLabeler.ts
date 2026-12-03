import { useQueries, useQuery } from "@tanstack/react-query";
import { dnsApi, type DNSZone } from "@/lib/api";
import { makeZoneLabeler, ambiguousZoneNames } from "@/lib/zoneLabels";
import { useModuleOn } from "@/hooks/useModuleOn";

/** Label function for a zone picker (#5148). Group and view names are only
 *  fetched when two zones in `zones` share a name; a refused read just leaves
 *  the plain name. */
export function useZoneLabeler(zones: DNSZone[]): (z: DNSZone) => string {
  const dnsOn = useModuleOn("core.dns");
  const ambiguous = ambiguousZoneNames(zones);
  const need = dnsOn && ambiguous.size > 0;
  const groupIds = Array.from(
    new Set(zones.filter((z) => ambiguous.has(z.id)).map((z) => z.group_id)),
  ).sort();
  const { data: groups = [] } = useQuery({
    queryKey: ["dns-groups"],
    queryFn: () => dnsApi.listGroups(),
    enabled: need,
  });
  const viewQueries = useQueries({
    queries: groupIds.map((gId) => ({
      queryKey: ["dns-views", gId],
      queryFn: () => dnsApi.listViews(gId),
      enabled: need,
    })),
  });
  const g = new Map(groups.map((x) => [x.id, x.name]));
  const v = new Map<string, string>();
  for (const q of viewQueries)
    for (const x of q.data ?? []) v.set(x.id, x.name);
  return makeZoneLabeler(zones, g, v);
}
