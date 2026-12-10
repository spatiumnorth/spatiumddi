import { useQuery } from "@tanstack/react-query";
import { AlertTriangle } from "lucide-react";
import { dhcpApi } from "@/lib/api";

/**
 * #4724 — warns on a subnet that two independent DHCP systems answer for
 * (Kea with Windows DHCP, or either with a firewall mirroring DHCP leases).
 * Renders nothing when one system serves the subnet, and nothing when the
 * read fails: the finding is advisory, so it never adds an error of its own.
 */
export function DualServedBanner({
  subnetId,
  enabled,
}: {
  subnetId: string;
  enabled: boolean;
}) {
  const { data } = useQuery({
    queryKey: ["dhcp-dual-served", subnetId],
    queryFn: () => dhcpApi.getSubnetDualServed(subnetId),
    enabled,
    retry: false,
  });
  if (!data) return null;
  const overlap = data.severity === "range_overlap";
  return (
    <div
      role="status"
      data-testid="dual-served-banner"
      className={`flex items-start gap-2 border-b px-6 py-2 text-xs ${
        overlap
          ? "border-destructive/40 bg-destructive/5 text-destructive"
          : "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400"
      }`}
    >
      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
      <span>
        <strong>Served by {data.sides.length} DHCP systems:</strong>{" "}
        {data.sides.map((s) => s.name).join(", ")}.{" "}
        {overlap
          ? "Their address ranges overlap, so both can hand out the same address."
          : "Clients on this subnet receive an offer from each."}
        {data.sides.some((s) => s.ranges_inferred) &&
          " A firewall's range is inferred from the leases it has handed out recently, not read from its pool."}
      </span>
    </div>
  );
}
