/**
 * Three-way merge of a keyed map (custom fields, tags) for an edit dialog's
 * Save (#5084). The API replaces the whole map it is sent, so a Save that
 * changed one key would put back every other key as the dialog read it. The
 * Save re-reads the row and applies only the keys the operator changed onto
 * what is stored now.
 */

const same = (a: unknown, b: unknown) =>
  JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

const has = (m: Record<string, unknown>, k: string) =>
  Object.prototype.hasOwnProperty.call(m, k);

// A custom field stored as "" or null holds no value of its own, and the
// edit forms leave such a key out of what they send (withoutEmptyValues), so
// for custom fields an empty value and an absent key are the same thing.
const isEmpty = (v: unknown) => v === "" || v == null;

/** A key the operator changed was also changed by another client. */
export class StaleKeysError extends Error {
  constructor(
    readonly keys: string[],
    what: string,
  ) {
    super(
      `${what} ${keys.join(", ")} ${keys.length === 1 ? "was" : "were"} ` +
        "changed by someone else since this dialog opened, and you changed " +
        (keys.length === 1 ? "it" : "them") +
        " too. Nothing was saved. Close the dialog and open it again to see " +
        "the stored values, then make your change.",
    );
    this.name = "StaleKeysError";
  }
}

/** A list the operator edited was switched to "inherited" by another client. */
export class StaleInheritError extends Error {
  constructor(readonly field: string) {
    super(
      "The DNS settings were switched to inherit from the parent by someone " +
        "else since this dialog opened, and you changed the list too. " +
        "Nothing was saved. Close the dialog and open it again to see the " +
        "stored values, then make your change.",
    );
    this.name = "StaleInheritError";
  }
}

/**
 * `was` is what the dialog read when it opened, `mine` what the operator left
 * in the form, `fresh` what is stored now. Only keys the operator added,
 * edited or removed are applied onto `fresh`. A key both sides changed, to
 * different results, throws `StaleKeysError` naming it.
 */
export function mergeKeyedMap(
  was: Record<string, unknown>,
  mine: Record<string, unknown>,
  fresh: Record<string, unknown>,
  what: string,
  emptyIsAbsent = false,
): Record<string, unknown> {
  const holds = (m: Record<string, unknown>, k: string) =>
    has(m, k) && !(emptyIsAbsent && isEmpty(m[k]));
  const out: Record<string, unknown> = { ...fresh };
  const conflicts: string[] = [];
  for (const k of new Set([...Object.keys(was), ...Object.keys(mine)])) {
    const inW = holds(was, k);
    const inM = holds(mine, k);
    const inF = holds(fresh, k);
    const mineChanged = inW !== inM || (inW && !same(was[k], mine[k]));
    if (!mineChanged) continue;
    const freshChanged = inW !== inF || (inW && !same(was[k], fresh[k]));
    if (freshChanged) {
      if (inM !== inF || (inM && !same(mine[k], fresh[k]))) conflicts.push(k);
      continue;
    }
    // A cleared value goes out as the form spelled it ("" / null) when the
    // form sends the key, and as a removed key when it leaves the key out.
    if (has(mine, k)) out[k] = mine[k];
    else delete out[k];
  }
  if (conflicts.length) throw new StaleKeysError(conflicts, what);
  return out;
}

/**
 * Rewrite `diff.custom_fields` / `diff.tags` (when the Save sends them) as a
 * merge onto the stored row, re-read now with `load`. A map the merge leaves
 * as stored is dropped from the diff. `was` / `mine` carry the maps the dialog
 * read and the form holds.
 */
export async function mergeMapsIntoDiff(
  diff: Record<string, unknown>,
  was: object,
  mine: object,
  load: () => Promise<object>,
  // List fields that are sets (zone ids): the Save applies only the entries
  // the operator added and removed onto the stored list (#5389).
  setFields: readonly string[] = [],
): Promise<void> {
  const fields = (
    [
      ["custom_fields", "custom field"],
      ["tags", "tag"],
    ] as const
  ).filter(([f]) => diff[f] !== undefined);
  // A list that is null on either side is the inherit toggle at work, which
  // is the operator's own explicit state, so it is sent as the form holds it.
  const wasRow = was as Record<string, unknown>;
  const mineRow = mine as Record<string, unknown>;
  const sets = setFields.filter(
    (f) => Array.isArray(diff[f]) && Array.isArray(wasRow[f]),
  );
  if (fields.length === 0 && sets.length === 0) return;
  const stored = (await load()) as Record<string, unknown>;
  for (const [f, what] of fields) {
    const fresh = (stored[f] ?? {}) as Record<string, unknown>;
    const merged = mergeKeyedMap(
      (wasRow[f] ?? {}) as Record<string, unknown>,
      (mineRow[f] ?? {}) as Record<string, unknown>,
      fresh,
      what === "tag" ? "The tag" : "The custom field",
      f === "custom_fields",
    );
    if (same(merged, fresh)) delete diff[f];
    else diff[f] = merged;
  }
  for (const f of sets) {
    // A row with DNS settings of its own can still store a null list (a
    // subnet plan's apply, a PUT binding only a primary zone), which is an
    // empty list. Only the inherit flag says another client switched the row
    // back to inherited while this dialog was open (#5693).
    if (stored.dns_inherit_settings === true) {
      // The zones picked here would land on a row that now takes them from
      // its parent, so say so rather than write them.
      throw new StaleInheritError(f);
    }
    const fresh = Array.isArray(stored[f]) ? (stored[f] as string[]) : [];
    const merged = mergeMemberList(
      wasRow[f] as string[],
      mineRow[f] as string[],
      fresh,
    );
    if (same(merged, fresh)) delete diff[f];
    else diff[f] = merged;
  }
}

/**
 * Three-way merge of a member list (an address set's explicit addresses):
 * the members the operator added are added to what is stored now, and the
 * ones the operator removed are removed from it, so a member another client
 * added or removed since the dialog opened stays as that client left it.
 * Works for any list of strings or numbers (address sets, CIDRs, status
 * codes; #5387).
 */
export function mergeMemberList<T extends string | number>(
  was: readonly T[],
  mine: readonly T[],
  fresh: readonly T[],
): T[] {
  const w = new Set(was);
  const m = new Set(mine);
  const removed = new Set(was.filter((x) => !m.has(x)));
  const out = fresh.filter((x) => !removed.has(x));
  const kept = new Set(out);
  for (const x of mine) {
    if (!w.has(x) && !kept.has(x)) {
      out.push(x);
      kept.add(x);
    }
  }
  return out;
}
