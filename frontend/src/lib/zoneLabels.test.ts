import { describe, expect, it } from "vitest";
import { makeZoneLabeler } from "@/lib/zoneLabels";
import type { DNSZone } from "@/lib/api";

const z = (
  id: string,
  name: string,
  group_id: string,
  view_id: string | null,
) => ({ id, name, group_id, view_id }) as DNSZone;

describe("makeZoneLabeler (#5148)", () => {
  const groups = new Map([
    ["g1", "Internal"],
    ["g2", "Edge"],
  ]);
  const views = new Map([["v1", "inside"]]);
  it("qualifies same-named zones by group and view", () => {
    const zs = [
      z("a", "corp.example.", "g1", "v1"),
      z("b", "corp.example.", "g2", null),
    ];
    const l = makeZoneLabeler(zs, groups, views);
    expect(l(zs[0])).toBe("corp.example. (Internal / inside)");
    expect(l(zs[1])).toBe("corp.example. (Edge)");
  });
  it("leaves a unique name plain", () => {
    const zs = [
      z("a", "one.example.", "g1", null),
      z("b", "two.example.", "g2", null),
    ];
    const l = makeZoneLabeler(zs, groups, views);
    expect(l(zs[0])).toBe("one.example.");
  });
});
