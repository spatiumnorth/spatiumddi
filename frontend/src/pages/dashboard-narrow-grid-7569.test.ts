import { describe, expect, it } from "vitest";
import page from "./DashboardPage.tsx?raw";

// #7569: a grid with columns only from a breakpoint on has, below it, one
// column as wide as its longest line that may not wrap, so the cards stuck
// out of a narrow window and `truncate` never came into play. jsdom lays
// nothing out, so this reads the classes.
describe("Dashboard card grids", () => {
  const grids = [...page.matchAll(/"(grid [^"]*lg:grid-cols-2[^"]*)"/g)].map(
    (m) => m[1].split(" "),
  );

  it("names its column on a narrow window too", () => {
    expect(grids.length).toBeGreaterThanOrEqual(4);
    for (const classes of grids) {
      expect(classes.join(" ")).toMatch(/(^| )grid-cols-1( |$)/);
    }
  });
});
