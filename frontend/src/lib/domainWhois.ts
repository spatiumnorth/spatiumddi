import type { Domain } from "@/lib/api";

/** #6190 — the text shown where a registry never publishes a field. */
export const NOT_PUBLISHED = "Not published by the registry";

export function notPublished(domain: Domain, field: string): boolean {
  return (domain.unpublished_fields ?? []).includes(field);
}

function tldOf(domain: Domain): string {
  return domain.name.slice(domain.name.lastIndexOf(".") + 1);
}

/**
 * What the "n/a" WHOIS state means for this domain (#986, #6190). Nothing is
 * broken in any of these cases, and each has its own cause, so say which.
 * Null for every other state.
 */
export function whoisNaText(domain: Domain): string | null {
  if (domain.whois_state !== "n/a") return null;
  // Data recorded before this became unavailable is kept, so say it is old.
  const kept =
    domain.expires_at || domain.registrar
      ? " The registration details shown are from an earlier lookup and are no longer updated."
      : "";
  switch (domain.whois_na_reason) {
    case "reserved":
      return "Reserved special-use name — those are not registered with anyone, so no lookup is made.";
    case "reverse":
      return "Reverse-lookup name — delegated with an address block rather than registered as a domain, so no lookup is made.";
    case "whois_unsupported_format":
      return `The registry for .${tldOf(domain)} answers WHOIS in a format SpatiumDDI does not read.${kept}`;
    case "no_rdap_service":
      return `The registry for .${tldOf(domain)} offers neither an RDAP nor a WHOIS service.${kept}`;
    default:
      return "Not under a delegated top-level domain — there is no registry to query.";
  }
}

/** Why the last WHOIS attempt produced nothing (#6190), or null. */
export function lookupErrorText(domain: Domain): string | null {
  // An "n/a" row has its own sentence above.
  if (!domain.lookup_error || domain.whois_state === "n/a") return null;
  const server = domain.lookup_server ?? "the WHOIS server";
  const firewall =
    "An outbound firewall that blocks TCP 43 causes this; it is not a fault at the registry.";
  switch (domain.lookup_error) {
    case "connect_timeout":
      return `Could not connect to ${server} on TCP 43: timed out. ${firewall}`;
    case "connect_refused":
      return `Could not connect to ${server} on TCP 43: connection refused. ${firewall}`;
    case "connect_failed":
      return `Could not connect to ${server} on TCP 43. Check DNS resolution and outbound access from SpatiumDDI.`;
    case "timeout":
      return `${server} did not finish its answer in time.`;
    case "empty":
      return `${server} closed the connection without answering.`;
    case "too_large":
      return `The answer from ${server} was larger than SpatiumDDI accepts.`;
    case "blocked_address":
      return `${server} does not resolve to a public address, so it was not contacted.`;
    case "rate_limited":
      return `${server} refused the query for rate reasons. SpatiumDDI waits before asking it again.`;
    case "not_found":
      return `${server} has no registration for this name.`;
    case "unreadable":
      return `The answer from ${server} could not be read.`;
    case "invalid_name":
      return "This name is not a valid domain name, so it was not sent.";
    case "deferred":
      return `Other lookups are waiting for ${server}. This one runs at the next scheduled refresh.`;
    default:
      return `The WHOIS lookup failed (${domain.lookup_error}).`;
  }
}

/** "RDAP" / "WHOIS", or null before any lookup has answered. */
export function dataSourceLabel(domain: Domain): string | null {
  return domain.data_source ? domain.data_source.toUpperCase() : null;
}
