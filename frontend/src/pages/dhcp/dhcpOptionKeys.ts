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
 * Three-way merge of a keyed collection (#5178). `was` is what the dialog read
 * when it opened, `mine` what the operator left in the form, `fresh` what is
 * stored now. Only the entries the operator changed (added, edited, removed)
 * are applied onto `fresh`; every other entry stays as stored, so a change
 * another client made while the dialog was open is not put back.
 */
export function mergeKeyed<T>(
  was: Record<string, T>,
  mine: Record<string, T>,
  fresh: Record<string, T>,
): Record<string, T> {
  const out: Record<string, T> = { ...fresh };
  for (const k of Object.keys(mine)) {
    if (!(k in was) || !same(was[k], mine[k])) out[k] = mine[k];
  }
  for (const k of Object.keys(was)) {
    if (!(k in mine)) delete out[k];
  }
  return out;
}

const optionListKey = (o: DHCPOption): string =>
  o.code > 0 ? `#${o.code}` : (o.name ?? "");

/** `mergeKeyed` over a scope's option list (keyed by code, else name). */
export function mergeOptionList(
  was: DHCPOption[],
  mine: DHCPOption[],
  fresh: DHCPOption[],
): DHCPOption[] {
  const index = (l: DHCPOption[]): Record<string, DHCPOption> =>
    Object.fromEntries(
      l.map((o): [string, DHCPOption] => [optionListKey(o), o]),
    );
  const merged = mergeKeyed(index(was), index(mine), index(fresh));
  // Keep the stored order; entries new to the list go last.
  const out: DHCPOption[] = [];
  const seen = new Set<string>();
  for (const o of fresh) {
    const k = optionListKey(o);
    const kept = merged[k];
    if (kept !== undefined) {
      out.push(kept);
      seen.add(k);
    }
  }
  for (const [k, o] of Object.entries(merged)) if (!seen.has(k)) out.push(o);
  return out;
}

/** Set-style merge of a plain string list (relay addresses). */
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
