/**
 * @vitest-environment jsdom
 *
 * The "Cluster load" chart: its scale is not cut off at the left edge (#6812),
 * and a few seconds take a few seconds' width of its three minutes (#6845).
 * jsdom lays nothing out, so this measures the SVG coordinates that the chart
 * computes for a box of a fixed size.
 */

import { cloneElement, type ReactElement } from "react";
import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("recharts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("recharts")>()),
  ResponsiveContainer: ({ children }: { children: ReactElement }) =>
    cloneElement(children, { width: 600, height: 224 } as object),
}));

const { HeroChart } = await import("./ClusterOverview");

afterEach(cleanup);

const sample = (seconds: number) => ({
  t: 1_800_000_000_000 + seconds * 1000,
  // The old axis went by the sample's number.
  i: seconds / 2,
  cpu: 40,
  mem: 60,
});

function chart(seconds: number[]) {
  return render(
    <HeroChart history={seconds.map(sample)} cpuPct={40} memPct={60} />,
  ).container;
}

/** The x of every point of the first curve. */
function curveX(box: HTMLElement) {
  const d = box.querySelector(".recharts-area-curve")!.getAttribute("d")!;
  const points = [...d.matchAll(/(-?[\d.]+),(-?[\d.]+)/g)].map((m) =>
    Number(m[1]),
  );
  return { left: Math.min(...points), right: Math.max(...points) };
}

/** Where the plot begins and how wide it is, from the grid lines. */
function plot(box: HTMLElement) {
  const line = box.querySelector(".recharts-cartesian-grid-horizontal line")!;
  const x = Number(line.getAttribute("x1"));
  return { x, width: Number(line.getAttribute("x2")) - x };
}

describe("cluster load chart", () => {
  it("draws 8 seconds as 8 of 180 seconds, at the right edge (#6845)", () => {
    const box = chart([0, 2, 4, 6, 8]);
    const { x, width } = plot(box);
    const { left, right } = curveX(box);
    expect(right).toBeCloseTo(x + width, 0);
    expect((right - left) / width).toBeCloseTo(8 / 180, 2);
  });

  it("leaves room for the whole of 100% left of the axis (#6812)", () => {
    const box = chart([0, 2]);
    const label = [
      ...box.querySelectorAll(".recharts-cartesian-axis-tick-value"),
    ].find((t) => t.textContent === "100%")!;
    // Right-aligned text: it starts its own width (29 px at most, at this
    // size) left of its x.
    expect(label.getAttribute("text-anchor")).toBe("end");
    expect(Number(label.getAttribute("x"))).toBeGreaterThanOrEqual(29);
  });
});
