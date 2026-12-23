/**
 * An auth provider's destination setting as the API compares it (#6136), so
 * the dialog asks for the stored secret exactly when Save would be refused.
 * Mirrors ``_destination_value`` in the auth-provider router.
 */

// Python's ``str.strip()`` whitespace, which differs from ``trim()``.
const PY_SPACE =
  "[\\t-\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]+";
const PY_STRIP = new RegExp(`^${PY_SPACE}|${PY_SPACE}$`, "g");

const strip = (s: string) => s.replace(PY_STRIP, "");

export function destinationText(key: string, value: unknown): string {
  if (key === "backup_hosts" || key === "backup_servers") {
    const entries =
      value === undefined || value === null
        ? []
        : typeof value === "string"
          ? value.split(/[\n,]/)
          : Array.isArray(value) && value.every((h) => typeof h === "string")
            ? (value as string[])
            : null;
    // Any other shape only matches itself.
    if (entries === null) return `raw:${JSON.stringify(value)}`;
    return JSON.stringify(entries.map(strip).filter(Boolean));
  }
  if (value === undefined || value === null) return "";
  if (typeof value === "string") return strip(value);
  return typeof value === "number" ? String(value) : JSON.stringify(value);
}
