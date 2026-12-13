// Guard for #5406: the IPAM tree, Sites and Subnet planner told a screen
// reader to press the space bar to pick a row up while wiring only the
// PointerSensor, and announced internal ids. Each context now also has a
// KeyboardSensor and announcements that name what the operator sees.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Active, Over } from "@dnd-kit/core";
import { dndAccessibility } from "./dndAccessibility";

const PAGES = join(__dirname, "..", "pages");

describe("drag contexts wire the keyboard (#5406)", () => {
  for (const f of [
    "ipam/IPAMPage.tsx",
    "network/SitesPage.tsx",
    "ipam/SubnetPlannerEditorPage.tsx",
  ]) {
    it(`${f} has a KeyboardSensor and named announcements`, () => {
      const src = readFileSync(join(PAGES, f), "utf8");
      expect(src).toContain("useSensor(KeyboardSensor)");
      expect(src).toMatch(/accessibility=\{\w+\}/);
    });
  }
});

describe("dndAccessibility announcements", () => {
  const item = (id: string) => ({ id, data: { current: {} } }) as Active & Over;
  const a = dndAccessibility(
    (i) => (i.id === "s" ? "subnet 10.0.0.0/24" : "block 10.0.0.0/16"),
    "the row",
  ).announcements!;

  it("names the subnet and the block, never the id", () => {
    const over = a.onDragOver!({
      active: item("s"),
      over: item("b"),
    } as never) as string;
    expect(over).toBe("subnet 10.0.0.0/24 is over block 10.0.0.0/16.");
    expect(
      a.onDragCancel!({ active: item("s"), over: null } as never),
    ).toContain("subnet 10.0.0.0/24 was not moved");
  });

  it("falls back to a plain noun for an unknown item", () => {
    const b = dndAccessibility(() => undefined, "the row").announcements!;
    expect(b.onDragStart!({ active: item("subnet:uuid") } as never)).toBe(
      "Picked up the row.",
    );
  });
});
