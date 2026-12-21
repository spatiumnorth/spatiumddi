/**
 * The name an IPAM address is shown by: its DNS name (`fqdn`) with the
 * hostname part in the case the operator typed (#5675).
 *
 * #5335 keeps the stored hostname's case (`WEB01`), while `fqdn` stays
 * lower-cased on purpose: DNS names are case-insensitive, and the served
 * zone, the drift check and PTR targets all use the lower-cased form. Lists
 * that showed `fqdn` alone therefore read `web01.example.com` for a host whose
 * Edit dialog says `WEB01`. Only the display changes here; DNS does not.
 */
export function displayHost(
  hostname: string | null | undefined,
  fqdn: string | null | undefined,
): string {
  const host = (hostname ?? "").trim().replace(/\.$/, "");
  if (!fqdn) return host;
  if (!host) return fqdn;
  if (fqdn.toLowerCase().startsWith(host.toLowerCase() + ".")) {
    return host + fqdn.slice(host.length);
  }
  return fqdn;
}
