/** A typed address of the wrong family for ``recordType``, or null. Shape
 *  only: the API owns the full check and answers 422 (#5333). */
export function memberFamilyHint(
  address: string,
  recordType: "A" | "AAAA",
): string | null {
  const a = address.trim();
  if (!a) return null;
  if (recordType === "A" && a.includes(":"))
    return "An A pool takes IPv4 addresses; this one is IPv6.";
  if (recordType === "AAAA" && /^\d+\.\d+\.\d+\.\d+$/.test(a))
    return "An AAAA pool takes IPv6 addresses; this one is IPv4.";
  return null;
}
