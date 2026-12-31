/**
 * @vitest-environment jsdom
 *
 * A session whose collector does not report is "unknown", and every page says
 * why and what was reported last (#6995).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";

import type {
  BGPLGCollector,
  BGPLGDashboardSummary,
  BGPLGPeer,
  BGPLGPeerDetail,
  BGPLGSession,
} from "@/lib/api";

const glass = {
  listSessions: vi.fn(),
  listPeers: vi.fn(),
  getPeerDetail: vi.fn(),
  searchRoutes: vi.fn(),
  getDashboardSummary: vi.fn(),
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    lookingGlassApi: glass,
    asnsApi: { ...actual.asnsApi, listStandardCommunities: async () => [] },
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { SessionsTab } = await import("./SessionsTab");
const { RoutesTab } = await import("./RoutesTab");
const { LookingGlassHealthCard } = await import("@/pages/DashboardPage");

const ago = (minutes: number) =>
  new Date(Date.now() - minutes * 60_000).toISOString();

const session = (name: string, over: Partial<BGPLGSession>): BGPLGSession => ({
  peer_id: name,
  peer_name: name,
  collector_id: "c1",
  collector_name: "lg-1",
  collector_status: "active",
  collector_enabled: true,
  collector_last_seen_at: ago(0),
  local_asn: 65000,
  peer_asn: 65001,
  peer_address: "192.0.2.1",
  enabled: true,
  session_state: "established",
  last_reported_state: "established",
  uptime_started_at: ago(180),
  prefixes_received: 2,
  prefixes_accepted: 2,
  last_state_change: null,
  last_flap_at: null,
  rpki_invalid_count: 0,
  down_since: null,
  ...over,
});

const LOST: Partial<BGPLGSession> = {
  collector_status: "unreachable",
  collector_last_seen_at: ago(45),
  session_state: "unknown",
};

const peer = (name: string, over: Partial<BGPLGPeer> = {}) =>
  ({
    ...session(name, {}),
    id: name,
    name,
    address_families: ["ipv4-unicast"],
    max_prefixes: 1000,
    import_filter: { mode: "accept_all" },
    ...over,
  }) as unknown as BGPLGPeer;

function show(what: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{what}</MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const sessions = (...rows: BGPLGSession[]) => {
  glass.listSessions.mockResolvedValue(rows);
  glass.listPeers.mockResolvedValue(rows.map((r) => peer(r.peer_name)));
  show(
    <SessionsTab
      collectors={[{ id: "c1" } as BGPLGCollector]}
      onEdit={() => {}}
      onViewRoutes={() => {}}
    />,
  );
};
const cells = async (name: string) =>
  within((await screen.findByText(name)).closest("tr")!)
    .getAllByRole("cell")
    .map((c) => c.textContent);

describe("the Sessions list", () => {
  it("draws no uptime for a session nobody sees, and says why", async () => {
    sessions(session("edge-1", {}), session("edge-2", LOST));
    expect((await cells("edge-1")).slice(2, 4)).toEqual([
      "established",
      "3h 0m",
    ]);
    expect((await cells("edge-2")).slice(2, 4)).toEqual([
      "unknownCollector lg-1 does not report (last contact 45m ago). Last reported state: established.",
      "—",
    ]);
  });

  it("gives no such reason when the collector itself says unknown", async () => {
    sessions(
      session("edge-1", {
        session_state: "unknown",
        last_reported_state: "unknown",
      }),
    );
    expect((await cells("edge-1"))[2]).toBe("unknown");
  });

  it("tells a collector that is disabled, and a session never reported", async () => {
    sessions(
      session("edge-1", {
        session_state: "unknown",
        collector_enabled: false,
      }),
      session("edge-2", { ...LOST, last_reported_state: null }),
    );
    expect((await cells("edge-1"))[2]).toBe(
      "unknownCollector lg-1 is disabled. Last reported state: established.",
    );
    expect((await cells("edge-2"))[2]).toBe(
      "unknownCollector lg-1 does not report (last contact 45m ago).",
    );
  });
});

describe("the peer dialog", () => {
  const open = async (status: string, enabled = true) => {
    glass.getPeerDetail.mockResolvedValue({
      peer: peer("edge-2", { session_state: "unknown" }),
      collector: {
        id: "c1",
        name: "lg-1",
        host: null,
        status,
        last_seen_ip: null,
        last_seen_at: ago(45),
        agent_version: null,
        enabled,
      },
      matched_asn: null,
      peer_router: null,
      route_stats: {
        active_total: 0,
        withdrawn_total: 0,
        best_count: 0,
        rpki: { valid: 0, invalid: 0, unknown: 0 },
        top_origin_asns: [],
        top_communities: [],
        has_vpn_routes: false,
        sample_routes: [],
      },
      active_alerts: [],
    } satisfies BGPLGPeerDetail);
    sessions(session("edge-2", LOST));
    fireEvent.click(await screen.findByText("edge-2"));
    const dialog = await screen.findByRole("dialog");
    await within(dialog).findByText("Last contact");
    return dialog.textContent!;
  };

  it("says why instead of an uptime, and when the collector was heard last", async () => {
    const text = await open("unreachable");
    expect(text).toContain(
      "Collector lg-1 does not report (last contact 45m ago). Last reported state: established.",
    );
    expect(text).toContain("Uptime—");
    expect(text).toContain("Statusunreachable");
    expect(text).toContain("Last contact45m ago");
    expect(text).not.toMatch(/Up for|Not established|\(disabled\)/);
  });

  it("does not leave a disabled collector at a green active", async () => {
    const text = await open("active", false);
    expect(text).toContain("Collector lg-1 is disabled.");
    expect(text).toContain("Statusactive (disabled)");
  });

  it("gives no such reason when the collector itself says unknown", async () => {
    const text = await open("active");
    expect(text).toContain("Not established");
    expect(text).not.toContain("does not report");
  });
});

describe("the Dashboard card", () => {
  const card = async (over: Partial<BGPLGDashboardSummary>) => {
    glass.getDashboardSummary.mockResolvedValue({
      peers_total: 3,
      peers_established: 3,
      peers_down: 0,
      peers_unknown: 0,
      routes_rpki_invalid: 0,
      routes_flapping: 0,
      ...over,
    });
    const { container } = show(<LookingGlassHealthCard />);
    await screen.findByText("View all →");
    return container.textContent;
  };

  it("counts the sessions nobody sees", async () => {
    const text = await card({ peers_established: 1, peers_unknown: 2 });
    expect(text).toContain("1 established");
    expect(text).toContain("2 unknown (collector does not report)");
    expect(text).not.toContain("down");
  });

  it("draws no such count while every collector reports", async () => {
    expect(await card({})).not.toContain("unknown");
  });
});

describe("the Routes list", () => {
  const note = async (unknown: number, peerId?: string) => {
    glass.searchRoutes.mockResolvedValue({ items: [], total: 0 });
    glass.listPeers.mockResolvedValue([
      peer("edge-0"),
      peer("spare", { session_state: "unknown", enabled: false }),
      peer("odd", { session_state: "unknown", last_reported_state: "unknown" }),
      ...Array.from({ length: unknown }, (_, n) =>
        peer(`edge-${n + 1}`, { session_state: "unknown" }),
      ),
    ]);
    show(<RoutesTab initialPeerId={peerId} />);
    await screen.findByRole("option", { name: "edge-0" });
    return screen.queryByRole("status")?.textContent;
  };

  it("says whose routes are the last ones reported", async () => {
    expect(await note(1)).toBe(
      "Routes of edge-1 are shown as last reported: its collector does not report.",
    );
  });

  it("counts the peers after the third", async () => {
    expect(await note(5)).toBe(
      "Routes of edge-1, edge-2, edge-3 and 2 more are shown as last reported: their collector does not report.",
    );
  });

  it("speaks only of the peer the list is filtered to", async () => {
    expect(await note(2, "edge-2")).toBe(
      "Routes of edge-2 are shown as last reported: its collector does not report.",
    );
    cleanup();
    expect(await note(2, "edge-0")).toBeUndefined();
  });

  it("says nothing while the collectors report", async () => {
    expect(await note(0)).toBeUndefined();
  });
});
