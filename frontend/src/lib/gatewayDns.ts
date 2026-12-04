/**
 * Why a hostname named exactly "gateway" gets no forward DNS record (#2101),
 * and plain-words text for each Sync DNS stale reason code.
 *
 * Subnet create seeds a placeholder row on the first usable address with
 * hostname "gateway". Publishing every one of those would put one
 * gateway.<zone> per subnet in the zone, each at a different IP, so the
 * backend (`_sync_dns_record`) skips the forward A/AAAA record for that exact
 * hostname. The PTR is still published.
 */

export const GATEWAY_HOSTNAME = "gateway";

export const GATEWAY_FORWARD_SKIPPED_LABEL = "forward DNS skipped";

const GATEWAY_FORWARD_SKIPPED_REASON =
  "Hostnames named exactly 'gateway' get a PTR but no A/AAAA record, so every subnet's gateway doesn't collide on gateway.<zone>.";

const GATEWAY_FORWARD_SKIPPED_ADVICE =
  " Rename it (e.g. 'gw', 'core-rtr1') or add the A record by hand in the zone.";

/** The note with its advice, for a surface only a user who can edit the
 * address reaches (the create / edit forms). */
export const GATEWAY_FORWARD_SKIPPED_NOTE =
  GATEWAY_FORWARD_SKIPPED_REASON + GATEWAY_FORWARD_SKIPPED_ADVICE;

/** The note for a surface every reader sees: the rename / add-record advice
 * is kept for a user who may act on it (#4588). */
export function gatewayForwardSkippedNote(canEdit: boolean): string {
  return canEdit
    ? GATEWAY_FORWARD_SKIPPED_NOTE
    : GATEWAY_FORWARD_SKIPPED_REASON;
}

/** True for a stored hostname the forward-record rule skips. Exact match,
 * like the backend's ``ip.hostname == "gateway"``: a row an integration wrote
 * as "Gateway" bypassed the API's normalisation and does get its A record. */
export function isDefaultGatewayHostname(
  hostname: string | null | undefined,
): boolean {
  return hostname === GATEWAY_HOSTNAME;
}

/** True for a hostname being TYPED that the API will store as "gateway".
 * ``validate_hostname`` trims and drops one trailing root dot, and keeps the
 * case as typed (#5335), so " gateway." is saved as "gateway" and skipped,
 * while "Gateway" is a name of its own and gets its A record. */
export function isDefaultGatewayHostnameInput(
  hostname: string | null | undefined,
): boolean {
  return (hostname ?? "").trim().replace(/\.$/, "") === GATEWAY_HOSTNAME;
}

const STALE_REASON_TEXT: Record<string, string> = {
  "ip-deleted": "The IPAM address this record belonged to no longer exists.",
  "ip-orphan":
    "The IPAM address is an orphan (no longer inside any managed subnet), so IPAM no longer publishes DNS for it.",
  "no-hostname":
    "The IPAM address has no hostname, so IPAM no longer publishes DNS for it.",
  "dynamic-lease-untracked":
    "This address is a dynamic DHCP lease on a scope that doesn't track leases in DNS.",
  "default-gateway-name":
    "The address is still in IPAM, but a hostname named exactly 'gateway' gets a PTR and no A/AAAA record, so every subnet's gateway doesn't collide on gateway.<zone>. Rename the host (e.g. 'gw', 'core-rtr1') or keep this record by adding it by hand instead.",
  "no-forward-zone":
    "The subnet has no forward zone now, so there is no domain to build the name from and the record can't be kept in sync.",
  "cname-at-label":
    "The reverse zone holds a CNAME at this name (for example a classless RFC 2317 delegation), and a name with a CNAME can hold no other record, so the PTR stops the zone from loading. Deleting it lets the zone load; the CNAME stays.",
};

/** Plain-words sentence for a stale reason; unknown codes fall back to the code. */
export function staleReasonText(reason: string): string {
  return STALE_REASON_TEXT[reason] ?? `Reason: ${reason}`;
}

/** Stale reasons where the IPAM address still exists (so "no longer have a
 * live IPAM address" would be false for them). */
export function staleReasonKeepsAddress(reason: string): boolean {
  return reason !== "ip-deleted";
}

export type IpDnsState = "in-sync" | "out-of-sync" | "forward-skipped" | "n/a";

/** DNS column state for one IP row in the subnet table. */
export function classifyIpDnsState(opts: {
  status: string;
  hostname: string | null | undefined;
  subnetHasDnsZone: boolean;
  hasForwardZone: boolean;
  outOfSync: boolean;
}): IpDnsState {
  if (!opts.subnetHasDnsZone) return "n/a";
  if (
    opts.status === "network" ||
    opts.status === "broadcast" ||
    opts.status === "orphan"
  )
    return "n/a";
  if (!opts.hostname) return "n/a";
  // A "gateway" host gets a PTR but no forward record (#2101). A leftover
  // forward record is still drift and reads "out of sync".
  if (isDefaultGatewayHostname(opts.hostname)) {
    if (opts.outOfSync) return "out-of-sync";
    return opts.hasForwardZone ? "forward-skipped" : "n/a";
  }
  return opts.outOfSync ? "out-of-sync" : "in-sync";
}
