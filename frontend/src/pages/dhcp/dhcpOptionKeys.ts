import type { DHCPOption } from "@/lib/api";

/**
 * Map-shaped option stores (option templates, client classes) keyed the way
 * the backend's option check (#1228) accepts them. Mirrors
 * `normalize_options` in `backend/app/services/dhcp/option_validation.py`:
 * a canonical SpatiumDDI name is kept, and anything else picked from the
 * option-code catalogue is keyed by the raw code it can be delivered as.
 * Keying a catalogue pick by its IANA name (`vendor-encapsulated-options`)
 * or by `option-NN` is refused with a 422, because the renderer drops both.
 */
const CANONICAL_CODES: Record<string, number> = {
  "time-offset": 2,
  routers: 3,
  "dns-servers": 6,
  "domain-name": 15,
  mtu: 26,
  "broadcast-address": 28,
  "ntp-servers": 42,
  "tftp-server-name": 66,
  "bootfile-name": 67,
  "domain-search": 119,
  "tftp-server-address": 150,
};

const RAW_KEY = /^(?:code:|opt-)(\d+)$/;

/** How a group's servers spell a raw option code (#1347): Windows reads
 *  `opt-NN` and drops `code:NN`; Kea and FortiGate the reverse. Mirrors
 *  `spelling_for_drivers` in `backend/app/services/dhcp/option_spelling.py`
 *  for the one case the editor can act on: an all-Windows group. */
export type RawPrefix = "code:" | "opt-";

export function rawPrefixFor(drivers: string[]): RawPrefix {
  return drivers.length > 0 && drivers.every((d) => d === "windows_dhcp")
    ? "opt-"
    : "code:";
}

/** The option code a stored key stands for, or 0 when it names none. */
export function optionKeyCode(key: string): number {
  if (key in CANONICAL_CODES) return CANONICAL_CODES[key];
  const m = RAW_KEY.exec(key);
  return m ? parseInt(m[1], 10) : 0;
}

/** The key one editor row is stored under. */
export function optionKey(
  opt: DHCPOption,
  rawPrefix: RawPrefix = "code:",
): string {
  const name = opt.name ?? "";
  if (name in CANONICAL_CODES) return name;
  // A raw-code row keeps its own spelling (an imported `opt-NN` re-keyed
  // as `code:NN` would be a new option to the backend, and re-checked);
  // only a retyped code box changes the number.
  const raw = RAW_KEY.exec(name);
  if (raw) {
    const prefix = name.startsWith("opt-") ? "opt-" : "code:";
    return opt.code > 0 ? `${prefix}${opt.code}` : name;
  }
  if (opt.code > 0) {
    const canonical = Object.entries(CANONICAL_CODES).find(
      ([, c]) => c === opt.code,
    );
    return canonical ? canonical[0] : `${rawPrefix}${opt.code}`;
  }
  return name;
}

export function optionsToMap(
  options: DHCPOption[],
  rawPrefix: RawPrefix = "code:",
): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const opt of options) {
    const key = optionKey(opt, rawPrefix);
    if (key) out[key] = opt.value;
  }
  return out;
}

export function optionsFromMap(
  map: Record<string, unknown> | null | undefined,
): DHCPOption[] {
  return Object.entries(map ?? {}).map(([name, value]) => ({
    code: optionKeyCode(name),
    name,
    value: value as string | string[],
  }));
}

const same = (a: unknown, b: unknown) =>
  JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

/**
 * An entry the operator changed in the dialog was also changed by another
 * client while the dialog was open (#5178). The Save is refused rather than
 * putting one of the two values over the other with no word.
 */
export class StaleEntriesError extends Error {
  constructor(readonly entries: string[]) {
    super(
      `${entries.join(", ")} ${entries.length === 1 ? "was" : "were"} ` +
        "changed by someone else since this dialog opened, and you changed " +
        (entries.length === 1 ? "it" : "them") +
        " too. Nothing was saved. Close the dialog and open it again to see " +
        "the stored values, then make your change.",
    );
    this.name = "StaleEntriesError";
  }
}

/** A Save refused before it was sent, with a reason to show as it is. */
export class SaveRefusedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SaveRefusedError";
  }
}

/**
 * Three-way merge of a keyed collection (#5178). `was` is what the dialog read
 * when it opened, `mine` what the operator left in the form, `fresh` what is
 * stored now. Only the entries the operator changed (added, edited, removed)
 * are applied onto `fresh`; every other entry stays as stored, so a change
 * another client made while the dialog was open is not put back. An entry
 * both sides changed, to different results, throws `StaleEntriesError`
 * naming it (`label` turns a key into the name the operator sees).
 */
export function mergeKeyed<T>(
  was: Record<string, T>,
  mine: Record<string, T>,
  fresh: Record<string, T>,
  label: (key: string) => string = (k) => k,
): Record<string, T> {
  const has = (m: Record<string, T>, k: string) =>
    Object.prototype.hasOwnProperty.call(m, k);
  const out: Record<string, T> = { ...fresh };
  const conflicts: string[] = [];
  for (const k of new Set([...Object.keys(was), ...Object.keys(mine)])) {
    const inW = has(was, k);
    const inM = has(mine, k);
    const inF = has(fresh, k);
    const mineChanged = inW !== inM || (inW && !same(was[k], mine[k]));
    if (!mineChanged) continue;
    const freshChanged = inW !== inF || (inW && !same(was[k], fresh[k]));
    if (freshChanged) {
      // Both changed it: fine only when they agree.
      if (inM !== inF || (inM && !same(mine[k], fresh[k])))
        conflicts.push(label(k));
      continue;
    }
    if (inM) out[k] = mine[k];
    else delete out[k];
  }
  if (conflicts.length) throw new StaleEntriesError(conflicts);
  return out;
}

/**
 * `mergeKeyed` over a list whose entries each carry a key. Stored order is
 * kept and entries new to the list go last; an entry whose key is null (a
 * row not stored yet) is always new. A list with two entries under one key
 * has no per-entry merge, so it is applied whole only when nothing else
 * changed it since the dialog opened, and refused otherwise.
 */
export function mergeList<T>(
  was: T[],
  mine: T[],
  fresh: T[],
  key: (e: T) => string | null,
  label: (e: T) => string,
  whole: string,
): T[] {
  const index = (l: T[]): Record<string, T> | null => {
    const m: Record<string, T> = {};
    for (const e of l) {
      const k = key(e);
      if (k === null) continue;
      if (Object.prototype.hasOwnProperty.call(m, k)) return null;
      m[k] = e;
    }
    return m;
  };
  const w = index(was);
  const m = index(mine);
  const f = index(fresh);
  if (!w || !m || !f) {
    if (!same(was, fresh)) throw new StaleEntriesError([whole]);
    return mine;
  }
  // An entry is named as it is stored now, the name the operator finds
  // when the dialog is opened again.
  const labels: Record<string, string> = {};
  for (const e of [...fresh, ...was, ...mine]) {
    const k = key(e);
    if (k !== null && !Object.prototype.hasOwnProperty.call(labels, k))
      labels[k] = label(e);
  }
  const merged = mergeKeyed(w, m, f, (k) => labels[k] ?? k);
  const out: T[] = [];
  const seen = new Set<string>();
  for (const e of fresh) {
    const k = key(e);
    if (k !== null && Object.prototype.hasOwnProperty.call(merged, k)) {
      out.push(merged[k]);
      seen.add(k);
    }
  }
  for (const e of mine) {
    const k = key(e);
    if (k === null) out.push(e);
    else if (!seen.has(k) && Object.prototype.hasOwnProperty.call(merged, k)) {
      out.push(merged[k]);
      seen.add(k);
    }
  }
  return out;
}

/** The name an option key is shown under in a refusal. */
export function optionLabel(key: string): string {
  const code = optionKeyCode(key);
  return code > 0 && !key.endsWith(String(code))
    ? `${key} (option ${code})`
    : key;
}

/** An option as the merge compares and returns it (a stored `name: null`
 *  and a missing name are the same option). */
export const canonOption = (o: DHCPOption): DHCPOption => ({
  code: o.code,
  name: o.name ?? undefined,
  value: o.value,
});

/** `mergeList` over a scope's option list (keyed by code, else name). */
export function mergeOptionList(
  was: DHCPOption[],
  mine: DHCPOption[],
  fresh: DHCPOption[],
): DHCPOption[] {
  return mergeList(
    was.map(canonOption),
    mine.map(canonOption),
    fresh.map(canonOption),
    (o) => (o.code > 0 ? `#${o.code}` : (o.name ?? "")),
    (o) =>
      o.code > 0
        ? `${o.name ? `${o.name} ` : ""}(option ${o.code})`
        : o.name || "a custom option",
    "the DHCP options",
  );
}

/** Set-style merge of a plain string list (relay addresses): an address is
 *  either in the list or not, so the two sides cannot disagree on one. */
export function mergeStringList(
  was: string[],
  mine: string[],
  fresh: string[],
): string[] {
  const w = new Set(was);
  const m = new Set(mine);
  const out = fresh.filter((s) => !(w.has(s) && !m.has(s)));
  for (const s of mine) if (!w.has(s) && !out.includes(s)) out.push(s);
  return out;
}
