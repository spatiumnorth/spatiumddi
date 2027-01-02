/** What a header name can be made of (RFC 9110); others fail every delivery. */
const HEADER_NAME = /^[\w!#$%&'*+.^`|~-]+$/;
/** The platform's own: a delivery leaves out what is stored under such a name. */
const RESERVED = /^x-spatiumddi-/i;

/**
 * The "Custom headers" box: one `Key: value` a line, null when it is empty.
 *
 * Throws on a line that is no header or would never be sent, so that none is
 * left out without a word (#6756). The error names the line and not what is in
 * it: that can be a token.
 */
export function parseHeaderLines(text: string): Record<string, string> | null {
  const headers: Record<string, string> = {};
  const lineOf = new Map<string, number>();
  text.split("\n").forEach((raw, i) => {
    const line = raw.trim();
    if (!line) return;
    const refuse = (why: string) => {
      throw new Error(`Custom headers, line ${i + 1}: ${why}`);
    };
    const colon = line.indexOf(":");
    if (colon < 0)
      refuse("there is no colon. Write one header per line, as ‘Key: value’.");
    const name = line.slice(0, colon).trim();
    if (!name) refuse("there is no name before the colon.");
    if (!HEADER_NAME.test(name))
      refuse(
        "what stands before the colon is no header name. Use letters, digits, - and _.",
      );
    if (RESERVED.test(name))
      refuse("headers that begin with X-SpatiumDDI- are SpatiumDDI's own.");
    const earlier = lineOf.get(name.toLowerCase());
    if (earlier) refuse(`line ${earlier} has this name already.`);
    lineOf.set(name.toLowerCase(), i + 1);
    headers[name] = line.slice(colon + 1).trim();
  });
  return lineOf.size > 0 ? headers : null;
}
