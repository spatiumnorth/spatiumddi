import type { HandbookTotals } from "@/lib/api";

/** "3 sites, 16 subnets and 9 devices." — totals the caller may not read are
 *  not mentioned. */
export function totalsSentence(totals: HandbookTotals): string {
  const parts = (
    [
      [totals.sites, "site"],
      [totals.subnets, "subnet"],
      [totals.zones, "DNS zone"],
      [totals.scopes, "DHCP scope"],
      [totals.devices, "device"],
    ] as const
  )
    .filter((p): p is [number, (typeof p)[1]] => p[0] !== null)
    .map(([n, noun]) => `${n.toLocaleString()} ${noun}${n === 1 ? "" : "s"}`);
  if (parts.length === 0) return "";
  const last = parts.pop();
  return `${parts.length ? `${parts.join(", ")} and ` : ""}${last}.`;
}
