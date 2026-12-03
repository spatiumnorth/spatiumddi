// Guard for #5122: a Delete that asks with the browser's own confirm() and
// then starts the mutation itself must arm the focus hand-off first
// (armRemovalFocus(), or the Copilot drawer's rescueFocusRef), or focus falls
// to the page body once the row goes. A source scan, a heuristic: it reads
// the `if (confirm(...)) { ... }` block up to the first `.mutate(`.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = join(__dirname, "..");

// A confirm() whose block starts a mutation within this many characters.
const CONFIRM_THEN_MUTATE =
  /(?<![\w.])(?:window\.)?confirm\((?<body>(?:(?!(?<![\w.])(?:window\.)?confirm\()[\s\S]){0,400}?)\.mutate\(/g;

const ARMED =
  /armRemovalFocus\(\)|rescueFocusRef\.current\s*=\s*true|returnFocus\(/;

// Known sites tracked elsewhere: a bulk delete removes the bar holding its
// own button, not a row (#5121).
const TRACKED_ELSEWHERE = [/selected domain\(s\)/];

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory()
      ? files(join(dir, e.name))
      : e.name.endsWith(".tsx") && !e.name.includes(".test.")
        ? [join(dir, e.name)]
        : [],
  );
}

export function unarmedConfirmDeletes(source: string): string[] {
  const out: string[] = [];
  for (const m of source.matchAll(CONFIRM_THEN_MUTATE)) {
    const body = (m.groups as { body: string }).body;
    if (ARMED.test(body)) continue;
    if (TRACKED_ELSEWHERE.some((re) => re.test(body))) continue;
    out.push(body.trim().split("\n")[0]);
  }
  return out;
}

describe("confirm()-guarded deletes hand focus on (#5122)", () => {
  it("flags a confirm() that starts a mutation without arming focus", () => {
    const bad = `onClick={() => {
      if (confirm(\`Delete rule "\${r.name}"?\`)) {
        del.mutate(r.id);
      }
    }}`;
    const good = `onClick={() => {
      if (confirm(\`Delete rule "\${r.name}"?\`)) {
        armRemovalFocus();
        del.mutate(r.id);
      }
    }}`;
    expect(unarmedConfirmDeletes(bad)).toHaveLength(1);
    expect(unarmedConfirmDeletes(good)).toEqual([]);
  });

  it("every such site in src arms focus before the mutation", () => {
    const offenders = files(SRC).flatMap((f) =>
      unarmedConfirmDeletes(readFileSync(f, "utf8")).map(
        (s) => `${relative(SRC, f)}: ${s}`,
      ),
    );
    expect(offenders).toEqual([]);
  });
});
