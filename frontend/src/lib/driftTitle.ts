import type { PANOSDrift } from "@/lib/api";

/** Hover text of a firewall's drift badge: the uncovered ranges, and a note
 *  when some are left out for a caller who may not read their subnet. */
export function uncoveredTitle(
  drift: Pick<PANOSDrift, "subnets_uncovered_cidrs" | "subnet_ranges_withheld">,
): string | undefined {
  const parts: string[] = [];
  if (drift.subnets_uncovered_cidrs.length > 0)
    parts.push(`Uncovered: ${drift.subnets_uncovered_cidrs.join(", ")}`);
  if (drift.subnet_ranges_withheld)
    parts.push("Ranges of subnets you cannot read are not listed.");
  return parts.length > 0 ? parts.join(". ") : undefined;
}
