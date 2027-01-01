import type { Domain } from "@/lib/api";

/**
 * What the "n/a" WHOIS state means for this domain (#986, #6189). Nothing is
 * broken in any of these cases, and each has its own cause, so say which.
 * Null for every other state.
 */
export function whoisNaText(domain: Domain): string | null {
  if (domain.whois_state !== "n/a") return null;
  const tld = domain.name.slice(domain.name.lastIndexOf(".") + 1);
  switch (domain.whois_na_reason) {
    case "reserved":
      return "Reserved special-use name — those are not registered with anyone, so RDAP is skipped.";
    case "reverse":
      return "Reverse-lookup name — delegated with an address block rather than registered as a domain, so RDAP is skipped.";
    case "undelegated":
      // Our TLD list is a snapshot: a newer TLD reads the same way.
      return `.${tld} is not in SpatiumDDI's list of top-level domains and IANA names no RDAP server for it, so there is nothing to query.`;
    case "no_rdap_service":
      // Data from before the registry left RDAP is kept, so say it is old.
      return domain.expires_at || domain.registrar
        ? `The registry for .${tld} offers no RDAP service. The registration details shown are from an earlier lookup and are no longer updated.`
        : `The registry for .${tld} offers no RDAP service, so expiry and registrar are not available.`;
    default:
      return null;
  }
}

/**
 * False until a registry has answered for this domain (#6255). Until then no
 * registration value on the row says anything, so show "Not checked". A later
 * failed lookup keeps the earlier answer.
 */
export function registryAnswered(domain: Domain): boolean {
  return domain.whois_data != null || domain.dnssec_status !== "unknown";
}
