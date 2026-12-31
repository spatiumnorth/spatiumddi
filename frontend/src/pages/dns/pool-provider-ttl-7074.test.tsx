/**
 * @vitest-environment jsdom
 *
 * New Pool starts with a TTL the group's provider takes, and a member the
 * provider refused is not counted as live (#7074).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { DNSServerGroup, DNSZone } from "@/lib/api";

const member = (id: string, address: string, publish_error: string | null) => ({
  id,
  pool_id: "pool-1",
  address,
  weight: 1,
  enabled: true,
  serving_cidrs: [],
  site_id: null,
  last_check_state: "healthy",
  last_check_at: null,
  last_check_error: null,
  publish_error,
});

const POOL = {
  id: "pool-1",
  name: "web",
  record_name: "www",
  record_type: "A",
  ttl: 30,
  enabled: true,
  hc_type: "none",
  hc_interval_seconds: 30,
  ttl_warning: "Set the pool's TTL to 60 or more.",
  members: [
    member("m1", "192.0.2.1", "cf: ttl must be at least 60"),
    member("m2", "192.0.2.2", null),
  ],
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: { ...actual.dnsApi, listPools: () => Promise.resolve([POOL]) },
    sitesApi: { ...actual.sitesApi, list: () => new Promise<never>(() => {}) },
  };
});

const { PoolModal, PoolsView } = await import("./PoolsView");

const zone = { id: "z1", name: "example.com." } as DNSZone;

function show(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

afterEach(cleanup);

describe("pool TTL at a hosted provider (#7074)", () => {
  it.each([
    [["cloudflare"], "60"],
    [["bind9", "hetzner"], "60"],
    [["digitalocean"], "30"],
    [["bind9"], "30"],
  ])("a new pool in a %s group starts at %s", async (drivers, ttl) => {
    show(
      <PoolModal
        group={{ id: "g1", server_drivers: drivers } as DNSServerGroup}
        zone={zone}
        onClose={() => {}}
      />,
    );
    const field = (await screen.findByLabelText(
      "TTL (seconds)",
    )) as HTMLInputElement;
    expect(field.value).toBe(ttl);
  });

  it("counts a refused member as not live and says why", async () => {
    show(
      <PoolsView
        group={{ id: "g1", server_drivers: ["cloudflare"] } as DNSServerGroup}
        zone={zone}
      />,
    );
    await waitFor(() => screen.getByText("1/2 live"));
    screen.getByText("not published · not served");
    screen.getByText("cf: ttl must be at least 60");
    screen.getByText("Set the pool's TTL to 60 or more.");
  });
});
