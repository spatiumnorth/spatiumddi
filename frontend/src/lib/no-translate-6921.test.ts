/**
 * The console asks the browser not to translate it: a translator replaces the
 * text nodes React updates, so counts stand still and pages fail (#6921).
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const html = readFileSync(new URL("../../index.html", import.meta.url), "utf8");

describe("index.html (#6921)", () => {
  it("opts the whole page out of browser translation", () => {
    const root = /^<html[^>]*>/m.exec(html)?.[0] ?? "";
    expect(root).toContain('translate="no"');
    expect(root).toContain('class="notranslate"');
    expect(html).toContain('<meta name="google" content="notranslate" />');
  });
});
