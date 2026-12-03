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
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...fresh };
  const conflicts: string[] = [];
  for (const k of new Set([...Object.keys(was), ...Object.keys(mine)])) {
    const inW = has(was, k);
    const inM = has(mine, k);
    const inF = has(fresh, k);
    const mineChanged = inW !== inM || (inW && !same(was[k], mine[k]));
    if (!mineChanged) continue;
    const freshChanged = inW !== inF || (inW && !same(was[k], fresh[k]));
    if (freshChanged) {
      if (inM !== inF || (inM && !same(mine[k], fresh[k]))) conflicts.push(k);
      continue;
    }
    if (inM) out[k] = mine[k];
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
    );
    if (same(merged, fresh)) delete diff[f];
    else diff[f] = merged;
  }
}
