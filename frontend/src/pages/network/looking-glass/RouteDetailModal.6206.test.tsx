/**
 * @vitest-environment jsdom
 *
 * A prefix without an announced path gets no RPKI verdict and is not called
 * a single path; opened from a list of withdrawn routes, the dialog shows the
 * withdrawn path (#6206).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

import type { BGPLGRouteDetail, BGPLGRouteDetailPath } from "@/lib/api";

const getRouteDetail = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    asnsApi: {
      ...actual.asnsApi,
      listStandardCommunities: async () => [],
    },
    lookingGlassApi: {
      ...actual.lookingGlassApi,
      getRouteDetail: (...a: unknown[]) => getRouteDetail(...a),
    },
  };
});

vi.mock("@/components/copilot/AskAIButton", () => ({
  AskAIButton: () => null,
}));

import { RouteDetailModal } from "./RouteDetailModal";

function path(over: Partial<BGPLGRouteDetailPath>): BGPLGRouteDetailPath {
  return {
    route_id: "r1",
    peer_id: "p1",
    peer_name: "edge1",
    collector_name: "lg1",
    origin_asn: 64500,
    next_hop: "192.0.2.1",
    local_pref: null,
    med: null,
    as_path: [64500],
    communities: [],
    large_communities: [],
    rpki_status: "unknown",
    is_best: true,
    first_seen_at: "2026-12-01T00:00:00Z",
    last_seen_at: "2026-12-01T00:00:00Z",
    flap_count: 0,
    withdrawn_at: null,
    ...over,
  } as BGPLGRouteDetailPath;
}

/** The answer as the API gives it: the summary counts every path returned. */
function detail(paths: BGPLGRouteDetailPath[]): BGPLGRouteDetail {
  const origins = [...new Set(paths.map((p) => p.origin_asn!))];
  const count = (s: string) => paths.filter((p) => p.rpki_status === s).length;
  return {
    prefix: "10.1.2.0/24",
    paths,
    summary: {
      path_count: paths.length,
      peer_count: paths.length,
      distinct_origin_asns: origins,
      multi_origin: origins.length > 1,
      anycast_candidate: paths.length > 1,
      rpki: {
        valid: count("valid"),
        invalid: count("invalid"),
        unknown: count("unknown"),
      },
      origin_names: {},
    },
    ipam: {} as BGPLGRouteDetail["ipam"],
  };
}

function open(paths: BGPLGRouteDetailPath[], withdrawn = false) {
  getRouteDetail.mockResolvedValue(detail(paths));
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <RouteDetailModal
          prefix="10.1.2.0/24"
          withdrawn={withdrawn}
          onClose={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return screen.findByRole("table");
}

const GONE = { withdrawn_at: "2026-12-02T00:00:00Z" };

afterEach(() => {
  cleanup();
  getRouteDetail.mockReset();
});

const dialog = () => screen.getByRole("dialog").textContent ?? "";

describe("route detail without an announced path (#6206)", () => {
  it("gives no verdict and no 'Single path' for no path", async () => {
    await open([]);
    expect(dialog()).toContain("No path is known for this prefix.");
    expect(dialog()).not.toContain("Single path");
    expect(dialog()).not.toContain("RPKI ROA");
    expect(screen.queryByText("valid")).toBeNull();
  });

  it("asks for the withdrawn path and shows it without judging it", async () => {
    const table = await open([path(GONE)], true);
    expect(getRouteDetail).toHaveBeenCalledWith("10.1.2.0/24", {
      withdrawn: true,
    });
    expect(table.textContent).toContain("edge1");
    expect(table.textContent).toContain("withdrawn");
    expect(dialog()).toContain("0 paths from 0 routers · 1 withdrawn");
    expect(dialog()).toContain("No path is announced now.");
    expect(dialog()).not.toContain("Single path");
    expect(dialog()).not.toContain("RPKI ROA");
  });

  it("judges only the announced paths", async () => {
    await open(
      [
        path({ rpki_status: "valid" }),
        path({
          ...GONE,
          route_id: "r2",
          peer_id: "p2",
          peer_name: "edge2",
          origin_asn: 64666,
          rpki_status: "invalid",
        }),
      ],
      true,
    );
    expect(dialog()).toContain("1 path from 1 router · 1 withdrawn");
    expect(dialog()).toContain("Single path");
    expect(dialog()).toContain("All paths are covered by a valid RPKI ROA");
    expect(dialog()).not.toContain("different origin ASNs");
    expect(dialog()).not.toContain("Anycast / multi-homed");
  });
});
