/** A dotted-quad IPv4 address, as the server's `ipaddress` reads one (no
 * leading zeros). Kea takes nothing else as a PXE next-server (#6554). */
export function isIpv4(value: string): boolean {
  const parts = value.trim().split(".");
  return (
    parts.length === 4 &&
    parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)
  );
}
