import { useQuery } from "@tanstack/react-query";
import { dnsApi } from "@/lib/api";

/**
 * Shown before a save that puts a server running `driver` into `groupId`
 * (#6052): the server would not apply the group's blocklists. The API decides,
 * from the driver's capability and the lists of the group and its views, and
 * answers nothing to a caller who may not read blocklists. A refused or failed
 * read shows nothing: it is a note, not a gate.
 */
export function BlocklistCoverageWarning({
  groupId,
  driver,
}: {
  groupId: string;
  driver: string;
}) {
  const { data } = useQuery({
    // Under "dns-blocklists", so every blocklist save clears it. Never fresh:
    // someone else may have changed a list since the dialog last asked.
    queryKey: ["dns-blocklists", "coverage", groupId, driver],
    staleTime: 0,
    queryFn: () => dnsApi.blocklistCoverage(groupId, driver),
  });
  if (!data?.warning) return null;
  return (
    <p role="alert" className="mt-1 text-xs text-amber-600 dark:text-amber-400">
      {data.warning}
    </p>
  );
}
