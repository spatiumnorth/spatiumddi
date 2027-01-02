/** @vitest-environment jsdom */
// #4625 — route detail opened from a listing that shows BMP pre-policy rows.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { asnsApi, lookingGlassApi } from "@/lib/api";
import { RouteDetailModal } from "./RouteDetailModal";
import { RoutesTab } from "./RoutesTab";

vi.mock("@/components/copilot/AskAIButton", () => ({
  AskAIButton: () => null,
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function show(node: React.ReactNode) {
  vi.spyOn(asnsApi, "listStandardCommunities").mockResolvedValue([]);
  vi.spyOn(lookingGlassApi, "listPeers").mockResolvedValue([]);
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

function path(id: string, rib_view: string, as_path: number[]) {
  return {
    route_id: id,
    peer_id: id,
    peer_name: `peer-${id}`,
    collector_name: "lg1",
    origin_asn: as_path[as_path.length - 1],
    next_hop: "192.0.2.1",
    local_pref: null,
    med: null,
    as_path,
    communities: [],
    large_communities: [],
    rib_view,
    rpki_status: "unknown",
    is_best: false,
    first_seen_at: "2026-01-01T00:00:00Z",
    last_seen_at: "2026-01-01T00:00:00Z",
    flap_count: 0,
    withdrawn_at: null,
  };
}

function detail(paths: ReturnType<typeof path>[]) {
  return vi.spyOn(lookingGlassApi, "getRouteDetail").mockResolvedValue({
    prefix: "10.99.0.0/24",
    paths,
    summary: {
      path_count: paths.length,
      peer_count: 1,
      distinct_origin_asns: [65002],
      multi_origin: false,
      anycast_candidate: false,
      rpki: { valid: 0, invalid: 0, unknown: paths.length },
      origin_names: {},
    },
    ipam: {},
  } as never);
}

async function openRow(table: string) {
  const search = vi.spyOn(lookingGlassApi, "searchRoutes").mockResolvedValue({
    items: [
      { ...path("a", "pre_policy", [65002]), id: "a", prefix: "10.99.0.0/24" },
    ],
    total: 1,
  } as never);
  show(<RoutesTab />);
  fireEvent.change(screen.getByDisplayValue("All but pre-policy"), {
    target: { value: table },
  });
  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  await vi.waitFor(() =>
    expect(search.mock.lastCall?.[0]?.rib_view).toBe(table || undefined),
  );
  fireEvent.click(await screen.findByText("10.99.0.0/24"));
}

describe("route detail and BMP pre-policy", () => {
  it.each([
    ["pre_policy", true],
    ["all", true],
    ["", undefined],
  ])("table %s asks with pre_policy=%s", async (table, asked) => {
    const get = detail([path("a", "pre_policy", [65002])]);
    await openRow(table);
    await vi.waitFor(() => expect(get).toHaveBeenCalled());
    expect(get.mock.calls[0]).toEqual([
      "10.99.0.0/24",
      { pre_policy: asked, withdrawn: false },
    ]);
  });

  it("labels a pre-policy path and names no winner from it", async () => {
    detail([path("a", "pre_policy", [65002])]);
    show(
      <RouteDetailModal prefix="10.99.0.0/24" prePolicy onClose={vi.fn()} />,
    );
    await screen.findByText(/· BMP pre-policy/);
    expect(screen.getByText(/which may have rejected it/)).toBeTruthy();
    expect(screen.queryByLabelText("Overall winner")).toBeNull();
  });

  it("does not let a shorter pre-policy path win", async () => {
    detail([
      path("rejected", "pre_policy", [65002]),
      path("used", "loc_rib", [65001, 65002]),
    ]);
    show(
      <RouteDetailModal prefix="10.99.0.0/24" prePolicy onClose={vi.fn()} />,
    );
    await screen.findByText(/once pre-policy paths are set aside/);
    expect(
      screen.getByLabelText("Overall winner").closest("tr")?.textContent,
    ).toContain("peer-used");
  });
});
