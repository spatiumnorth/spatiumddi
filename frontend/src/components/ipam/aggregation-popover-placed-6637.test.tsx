/**
 * @vitest-environment jsdom
 *
 * The aggregation popover stays inside the page that would clip it (#6637).
 * jsdom lays nothing out, so the boxes are given.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AggregationCandidatesBadge } from "./AggregationSuggestions";

vi.mock("@/lib/api", () => ({
  ipamApi: {
    blockAggregationSuggestions: vi.fn(async () => [
      {
        supernet: "10.0.0.0/23",
        prefix_len: 23,
        total_size: 512,
        subnet_ids: [],
        subnet_networks: [],
        candidate_key: "k",
        snoozed_until: null,
      },
    ]),
  },
}));
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true }),
  permissionGate: () => ({}),
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  sessionStorage.clear();
});

// A page from x=300, `width` wide, and a badge ending at `badgeRight`.
async function open(width: number, badgeRight: number) {
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(
    function (this: Element) {
      if (this.tagName === "MAIN") return { left: 300, width } as DOMRect;
      const style = (this as HTMLElement).style;
      const w = Math.min(440, parseFloat(style.maxWidth) || 440);
      const right = badgeRight - (parseFloat(style.right) || 0);
      return { left: right - w, width: w } as DOMRect;
    },
  );
  sessionStorage.setItem("ipam-aggregation-popover-blk", "true");
  render(
    <QueryClientProvider client={new QueryClient()}>
      <main style={{ overflowX: "hidden" }}>
        <AggregationCandidatesBadge blockId="blk" />
      </main>
    </QueryClientProvider>,
  );
  const heading = await screen.findByText("Aggregation candidates");
  return heading.closest<HTMLElement>(".absolute")!;
}

describe("aggregation popover placement (#6637)", () => {
  it("moves right when it would run past the page's left edge", async () => {
    const panel = await open(900, 500);
    expect(panel.getBoundingClientRect().left).toBe(308);
  });

  it("stays on the badge's right edge when there is room", async () => {
    const panel = await open(900, 1100);
    expect(panel.style.right).toBe("0px");
  });

  it("is no wider than the page", async () => {
    const panel = await open(390, 500);
    expect(panel.style.maxWidth).toBe("374px");
    expect(panel.getBoundingClientRect().left).toBe(308);
  });
});
