import { pluralize } from "./count-noun";
import type { DNSBlockList, DNSBlockListFeedSkipped } from "@/lib/api";

/** Rules the last refresh could not enforce (#2123, #3531); 0 when the
 *  counts were never recorded. */
export function feedSkippedTotal(l: DNSBlockList): number {
  const s = l.feed_parse_skipped;
  return s
    ? s.regex + s.modifier + s.badfilter + s.malformed + (s.invalid_name ?? 0)
    : 0;
}

const MALFORMED_REASONS: [keyof DNSBlockListFeedSkipped, string][] = [
  ["star_in_name", "with a wildcard (*) inside a name"],
  ["no_anchor", "that match part of a URL rather than a domain"],
  ["trailing_dot", "that match any top-level domain or name prefix"],
  ["start_anchor", "anchored to the start of a URL, not a whole domain"],
  ["bare_star", "with a wildcard (*) and no || anchor"],
  ["dotless", "naming a single label, not a hostname"],
  ["other", "of some other shape (a path, or a character a name cannot carry)"],
];

export function appliedNowhere(l: {
  applied_group_ids?: string[] | null;
  applied_view_ids?: string[] | null;
}): boolean {
  return (
    (l.applied_group_ids?.length ?? 0) + (l.applied_view_ids?.length ?? 0) === 0
  );
}

/** "enforced" only for a list a server can render: enabled, applied to a
 *  group or a view, and with no group that cannot render it (#5108). The
 *  row says nothing else about the list, so anything less must not claim it.
 *  ``unapplied_warning`` is set when ANY of the list's groups renders no
 *  blocklist, which may be some of them or all, so its wording holds for
 *  both. */
function enforcedWord(l: DNSBlockList): string {
  if (!l.enabled) return "in the list, which is disabled and blocks nothing";
  if (appliedNowhere(l))
    return "in the list, which is applied to no group or view and blocks nothing yet";
  if (l.unapplied_warning)
    return "in the list, which not every one of its groups can apply";
  return "enforced";
}

/** Caption of a list's Blocked Domains table (#5108): a promise to block
 *  only for a list that is enabled and applied somewhere. */
export function blockedDomainsCaption(l: DNSBlockList): string {
  if (!l.enabled)
    return "This list is disabled: domains added here are kept but not blocked until it is enabled.";
  if (appliedNowhere(l))
    return "This list is applied to no group or view: domains added here are blocked once it is.";
  if (l.unapplied_warning)
    return "Domains added here are blocked by the servers of this list's groups that render a blocklist.";
  return "Domains added here are blocked by the DNS server.";
}

/** Caption of a list's Allow-list table (#5394): exceptions are applied only
 *  while the list is enabled, and only on the servers of the groups and views
 *  it is applied to, so only then do they promise "never blocked". */
export function allowListCaption(l: DNSBlockList): string {
  if (!l.enabled)
    return "This list is disabled: domains added here are kept but are not allowed through until it is enabled, so an enabled list can still block them.";
  if (appliedNowhere(l))
    return "This list is applied to no group or view: domains added here are never blocked once it is, even if they match a blocked entry.";
  if (l.unapplied_warning)
    return "Domains added here are never blocked by the servers of this list's groups that render a blocklist, even if they match a blocked entry.";
  return "Domains added here are never blocked on the servers of the groups and views this list is applied to, even if they match a blocked entry.";
}

/** What the refresh enforced and what it set aside, in plain words (#4037).
 *  Leads with the list's entry count (all that the row carries; it includes
 *  any entries added by hand), then the skipped total and why. Information,
 *  not a fault: a skipped rule is one only a browser ad blocker can apply. */
export function feedSkippedTitle(l: DNSBlockList): string {
  const s = l.feed_parse_skipped;
  if (!s) return "";
  const enforced =
    typeof l.entry_count === "number"
      ? `${l.entry_count.toLocaleString("en-US")} ${pluralize(l.entry_count, "entry", "entries")} ${enforcedWord(l)}. `
      : "";
  if (!s.regex && !s.modifier && !s.badfilter && !s.malformed && s.invalid_name)
    return (
      `${enforced}${s.invalid_name} feed line(s) were set aside because they ` +
      "are not valid DNS names (adblock rules, paths or other characters a name cannot carry)."
    );
  const reasons: string[] = [];
  if (s.regex) reasons.push(`${s.regex} regular expression(s)`);
  if (s.badfilter) reasons.push(`${s.badfilter} $badfilter`);
  if (s.modifier)
    reasons.push(
      `${s.modifier} with browser-only modifiers ($domain=, $third-party, …)`,
    );
  let named = 0;
  for (const [key, label] of MALFORMED_REASONS) {
    const n = s[key] ?? 0;
    named += n;
    if (n > 0) reasons.push(`${n} ${label}`);
  }
  // Rows written before the split carry only the total.
  if (named === 0 && s.malformed > 0)
    reasons.push(`${s.malformed} that are not a plain ||name^ rule`);
  else if (s.malformed > named)
    reasons.push(`${s.malformed - named} of an unrecorded shape`);
  return (
    `${enforced}${feedSkippedTotal(l)} rule(s) in the feed were set aside ` +
    "because only a browser ad blocker can apply them, not DNS" +
    (reasons.length > 0 ? `: ${reasons.join("; ")}` : "") +
    "."
  );
}
