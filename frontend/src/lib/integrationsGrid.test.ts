import { describe, expect, it } from "vitest";
import { integrationsGridClasses } from "./integrationsGrid";

describe("integrationsGridClasses (#5467)", () => {
  it("never emits a column count above 3, however many integrations", () => {
    for (const n of [1, 2, 3, 6, 13, 20]) {
      const nums = [...integrationsGridClasses(n).matchAll(/grid-cols-(\d+)/g)];
      for (const m of nums) expect(Number(m[1])).toBeLessThanOrEqual(3);
    }
    expect(integrationsGridClasses(13)).not.toMatch(/repeat\(13/);
  });
  it("uses fewer columns for fewer integrations", () => {
    expect(integrationsGridClasses(1)).not.toMatch(/grid-cols/);
    expect(integrationsGridClasses(2)).not.toMatch(/xl:grid-cols-3/);
    expect(integrationsGridClasses(5)).toMatch(/xl:grid-cols-3/);
  });
});
