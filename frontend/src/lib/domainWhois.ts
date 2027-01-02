import type { Domain } from "@/lib/api";
import { countNoun } from "@/lib/count-noun";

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
    case "undelegated":
      // Our TLD list is a snapshot: a newer TLD reads the same way.
      return `.${tldOf(domain)} is not in SpatiumDDI's list of top-level domains and IANA names no RDAP server for it, so there is nothing to query.`;
    case "whois_terms_forbid":
      return `Not available for .${tldOf(domain)}: the registry's terms do not allow SpatiumDDI to store its registration data, so no lookup is made.${kept}`;
    case "whois_unsupported_format":
      return `The registry for .${tldOf(domain)} answers WHOIS in a format SpatiumDDI does not read.${kept}`;
    case "no_rdap_service":
      return `The registry for .${tldOf(domain)} offers neither an RDAP nor a WHOIS service.${kept}`;
    default:
      return null;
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
      return `Other lookups are waiting for ${server}. ${
        domain.manual_refresh_only
          ? "Press Refresh WHOIS again in a moment."
          : "This one runs at the next scheduled refresh."
      }`;
    default:
      return `The WHOIS lookup failed (${domain.lookup_error}).`;
  }
}

/**
 * Whether a name being typed falls under a registry that forbids automated
 * lookups. For the form only; a saved row carries ``manual_refresh_only``.
 * Mirrors the ``manual_only`` entries of the backend's WHOIS registry table.
 */
export function isManualOnlyName(name: string): boolean {
  return /\.edu\.?$/i.test(name.trim());
}

/** Whole days since ``iso``, as "today" / "1 day ago" / "40 days ago". */
export function ageText(iso: string): string {
  const days = Math.floor(
    (Date.now() - new Date(iso).getTime()) / (24 * 3600 * 1000),
  );
  return days < 1 ? "today" : `${countNoun(days, "day")} ago`;
}

/** What a manual-only domain's page says about how current it is, or null. */
export function manualRefreshText(domain: Domain): string | null {
  if (!domain.manual_refresh_only) return null;
  const rule = `The .${tldOf(domain)} registry does not allow automated lookups, so this domain is updated only when you press Refresh WHOIS.`;
  return domain.data_fetched_at
    ? `${rule} The registration data shown was read ${ageText(domain.data_fetched_at)}.`
    : `${rule} No registration data has been read yet.`;
}

/**
 * A registration or expiry date as the registry means it. Some WHOIS answers
 * (.edu) give a day with no time, stored as midnight UTC: converted to the
 * browser's zone that reads as the day before west of UTC, so such a value is
 * printed as that day. Anything with a time is an instant, shown in local time.
 */
export function formatRegistryDate(
  iso: string,
  source: unknown,
  withTime = true,
): string {
  const date = new Date(iso);
  if (source === "whois" && /T00:00:00(\.0+)?(Z|\+00:00)$/.test(iso))
    return date.toLocaleDateString(undefined, { timeZone: "UTC" });
  return withTime ? date.toLocaleString() : date.toLocaleDateString();
}

/** "RDAP" / "WHOIS", or null before any lookup has answered. */
export function dataSourceLabel(domain: Domain): string | null {
  return domain.data_source ? domain.data_source.toUpperCase() : null;
}

/**
 * False until a registry has answered for this domain (#6255). Until then no
 * registration value on the row says anything, so show "Not checked". A later
 * failed lookup keeps the earlier answer.
 */
export function registryAnswered(domain: Domain): boolean {
  return (
    domain.whois_data != null ||
    domain.data_source != null ||
    domain.dnssec_status !== "unknown"
  );
}
