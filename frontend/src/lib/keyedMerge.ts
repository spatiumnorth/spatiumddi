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
  was: {
    custom_fields?: Record<string, unknown> | null;
    tags?: Record<string, unknown> | null;
  },
  mine: {
    custom_fields?: Record<string, unknown> | null;
    tags?: Record<string, unknown> | null;
  },
  load: () => Promise<{
    custom_fields?: Record<string, unknown> | null;
    tags?: Record<string, unknown> | null;
  }>,
): Promise<void> {
  const fields = (
    [
      ["custom_fields", "custom field"],
      ["tags", "tag"],
    ] as const
  ).filter(([f]) => diff[f] !== undefined);
  if (fields.length === 0) return;
  const stored = await load();
  for (const [f, what] of fields) {
    const fresh = stored[f] ?? {};
    const merged = mergeKeyedMap(
      was[f] ?? {},
      mine[f] ?? {},
      fresh,
      what === "tag" ? "The tag" : "The custom field",
      f === "custom_fields",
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
 */
export function mergeMemberList(
  was: readonly string[],
  mine: readonly string[],
  fresh: readonly string[],
): string[] {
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

/**
 * Apply an operator's edit of an ordered choice list (a select field's
 * options) onto what is stored now (#5390). The choices the operator added
 * are appended to the stored list and the ones the operator removed are
 * dropped from it, so a choice another client added or removed since the
 * dialog opened stays as that client left it, and the stored order is kept.
 *
 * An edit that only reordered the same choices has no delta to apply: it is
 * sent as the operator arranged it when the stored list is still the one the
 * dialog read, and throws when it is not (the order would put back the other
 * client's change). `was` is the list the dialog read, `mine` the form's.
 */
export function mergeChoiceList(
  was: readonly string[],
  mine: readonly string[],
  fresh: readonly string[],
): string[] {
  const w = new Set(was);
  const m = new Set(mine);
  const added = mine.filter((x, i) => !w.has(x) && mine.indexOf(x) === i);
  const removed = new Set(was.filter((x) => !m.has(x)));
  if (added.length === 0 && removed.size === 0) {
    if (JSON.stringify(fresh) !== JSON.stringify(was))
      throw new Error(
        "The choices were changed by someone else since this dialog opened, " +
          "and you reordered them. Nothing was saved. Close the dialog and " +
          "open it again to see the stored choices, then make your change.",
      );
    return [...mine];
  }
  const out = fresh.filter((x) => !removed.has(x));
  const kept = new Set(out);
  for (const x of added) if (!kept.has(x)) out.push(x);
  return out;
}
