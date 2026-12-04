// Guard for #5043: `navigator.clipboard` exists only on secure origins, so a
// Copy button calling `navigator.clipboard.writeText` directly does nothing on
// a plain-HTTP install. Every write goes through lib/clipboard.ts
// (`copyToClipboard` / `copyOrAlert`), which falls back to execCommand.
// Reads (`readText`) have no fallback and are not covered.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = join(__dirname, "..");
const DIRECT_WRITE = /navigator\.clipboard\s*\??\.\s*writeText/;

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory()
      ? files(join(dir, e.name))
      : /\.tsx?$/.test(e.name) && !e.name.includes(".test.")
        ? [join(dir, e.name)]
        : [],
  );
}

describe("clipboard writes go through lib/clipboard (#5043)", () => {
  it("no file calls navigator.clipboard.writeText directly", () => {
    const offenders: string[] = [];
    for (const f of files(SRC)) {
      const rel = relative(SRC, f);
      if (rel === join("lib", "clipboard.ts")) continue;
      readFileSync(f, "utf8")
        .split("\n")
        .forEach((line, i) => {
          if (DIRECT_WRITE.test(line)) offenders.push(`${rel}:${i + 1}`);
        });
    }
    expect(offenders).toEqual([]);
  });
});
