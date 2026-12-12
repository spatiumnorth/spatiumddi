/**
 * @vitest-environment node
 *
 * A local `TabButton` draws a tab strip, so it has to say which tab is shown
 * to a screen reader (#5409): its file must spread `tabButtonProps` /
 * `tabProps` (components/ui/tabs.tsx) or set role="tab" itself.
 */
import { describe, expect, it } from "vitest";

const files = import.meta.glob("/src/**/*.tsx", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

describe("TabButton components carry tab semantics (#5409)", () => {
  it("every file defining a TabButton gives its tabs a role and selected state", () => {
    const bad = Object.entries(files)
      .filter(([, src]) => /function (Sub)?TabButton\b/.test(src))
      .filter(
        ([, src]) =>
          !/tabButtonProps|tabProps\(|role="tab"/.test(src) ||
          !/aria-selected|tabButtonProps|tabProps\(/.test(src),
      )
      .map(([f]) => f);
    expect(bad).toEqual([]);
  });
});
