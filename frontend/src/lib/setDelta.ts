/**
 * Apply an operator's own edit of a set-like list (CIDRs, status codes) onto
 * what is stored now (#5387). The API replaces the whole list it is sent, so
 * a Save that added one entry would put back every entry another client
 * added since the dialog read the row. The Save re-reads the row and applies
 * only the entries the operator added or removed, in the stored order, with
 * new entries appended.
 */
export function applySetDelta<T>(was: T[], wanted: T[], current: T[]): T[] {
  const removed = new Set(was.filter((x) => !wanted.includes(x)));
  const out = current.filter((x) => !removed.has(x));
  for (const x of wanted) {
    if (!was.includes(x) && !out.includes(x)) out.push(x);
  }
  return out;
}
