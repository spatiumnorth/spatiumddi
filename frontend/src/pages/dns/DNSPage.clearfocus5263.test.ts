/**
 * Every self-removing "Clear filters" button on the DNS page hands keyboard
 * focus on before it goes (#5263, a gap in #5121). Source scan: DNSPage is
 * too large to render for this.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const src = readFileSync(new URL("./DNSPage.tsx", import.meta.url), "utf8");

describe("DNSPage Clear filters buttons keep focus in the page (#5263)", () => {
  it("each Clear filters button calls handOffFocusOnRemove in its click handler", () => {
    const lines = src.split("\n");
    const sites = lines
      .map((l, i) => (l.trim() === "Clear filters" ? i : -1))
      .filter((i) => i >= 0);
    expect(sites.length).toBeGreaterThanOrEqual(2);
    for (const i of sites) {
      const open = lines.slice(Math.max(0, i - 14), i).join("\n");
      const tag = open.slice(open.lastIndexOf("<button"));
      expect(tag, `Clear filters near line ${i + 1}`).toContain(
        "handOffFocusOnRemove(e.currentTarget)",
      );
    }
  });
});
