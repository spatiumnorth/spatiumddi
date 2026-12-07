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
    expect(l(zs[1])).toBe("corp.example. (Edge / no view)");
  });
  it("tells copies apart when no group or view name can be read", () => {
    const zs = [
      z("zone-aaaa-1", "fa.test.", "g1", "view-in-1"),
      z("zone-bbbb-2", "fa.test.", "g1", "view-out-2"),
      z("zone-cccc-3", "fb.test.", "g1", undefined as unknown as null),
      z("zone-dddd-4", "fb.test.", "g1", undefined as unknown as null),
    ];
    const l = makeZoneLabeler(zs, new Map(), new Map());
    expect(l(zs[0])).toBe("fa.test. (view view-in-)");
    expect(l(zs[1])).toBe("fa.test. (view view-out)");
    // writable-zones rows carry no view id: the zone's own id is left.
    expect(l(zs[2])).not.toBe(l(zs[3]));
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
