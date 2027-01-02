// The "Expected status codes" box of a DNS pool (#6752). An entry that cannot
// be read is refused in words: dropping it took healthy members out of DNS.

const FIRST = 100;
const LAST = 599;

function entryRange(entry: string): [number, number] | null {
  const cls = /^([1-5])xx$/i.exec(entry);
  if (cls) return [Number(cls[1]) * 100, Number(cls[1]) * 100 + 99];
  const m = /^(\d{3})(?:-(\d{3}))?$/.exec(entry);
  if (!m) return null;
  const from = Number(m[1]);
  const to = Number(m[2] ?? m[1]);
  return from >= FIRST && to <= LAST && from <= to ? [from, to] : null;
}

/** Codes, ranges (`200-299`) and classes (`2xx`) → the list the API stores. */
export function parseStatusCodes(
  text: string,
): { codes: number[] } | { error: string } {
  const entries = text
    .replace(/\s*-\s*/g, "-")
    .split(/[,;\s]+/)
    .filter(Boolean);
  const codes = new Set<number>();
  for (const entry of entries) {
    const range = entryRange(entry);
    if (!range)
      return {
        error: `Expected status codes: “${entry}” is not a code from 100 to 599, a range like 200-299 or a class like 2xx.`,
      };
    for (let c = range[0]; c <= range[1]; c++) codes.add(c);
  }
  return { codes: [...codes] };
}

/** The stored list as the box shows it; a long run is shown as a range. */
export function formatStatusCodes(codes: readonly number[]): string {
  const out: string[] = [];
  for (let i = 0; i < codes.length; ) {
    let j = i;
    while (j + 1 < codes.length && codes[j + 1] === codes[j] + 1) j++;
    if (j - i >= 9) out.push(`${codes[i]}-${codes[j]}`);
    else out.push(...codes.slice(i, j + 1).map(String));
    i = j + 1;
  }
  return out.join(",");
}
