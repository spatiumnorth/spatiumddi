/**
 * The dark theme tells the browser to draw its own parts (the calendar icon of
 * a date box) for a dark page (#6932). jsdom draws none of them, so this reads
 * the CSS.
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const css = readFileSync(resolve(__dirname, "..", "index.css"), "utf8");

describe("dark theme (#6932)", () => {
  it("sets color-scheme in the .dark block, and nowhere else", () => {
    const dark = /^ {2}\.dark \{([^}]*)\}/m.exec(css)?.[1] ?? "";
    expect(dark).toMatch(/^\s*color-scheme: dark;$/m);
    expect(css.match(/color-scheme:/g)).toHaveLength(1);
  });
});
