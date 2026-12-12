/**
 * @vitest-environment jsdom
 *
 * The Pools tab's empty-pool line does not tell a user who may not change a
 * pool to edit it (#5099).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

let superadmin = false;

const POOL = {
  id: "p1",
  zone_id: "z1",
  name: "web",
  description: "",
  record_name: "www",
  record_type: "A",
  ttl: 30,
  enabled: true,
  hc_type: "none",
  hc_target_port: null,
  hc_path: "",
  hc_method: "GET",
  hc_verify_tls: true,
  hc_expected_status_codes: [],
  hc_interval_seconds: 30,
  hc_timeout_seconds: 5,
  hc_unhealthy_threshold: 2,
  hc_healthy_threshold: 2,
  next_check_at: null,
  last_checked_at: null,
  members: [],
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) => {
              if (typeof method === "symbol") return undefined;
              if (name === "dnsApi" && method === "listPools")
                return async () => [POOL];
              if (name === "authApi" && method === "myPermissions")
                return async () => ({
                  is_superadmin: superadmin,
                  grants: [
                    { action: "read", resource_type: "*", resource_id: null },
                  ],
                });
              return pending;
            },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { PoolsView } = await import("./PoolsView");

afterEach(cleanup);

async function open(su: boolean) {
  superadmin = su;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <PoolsView
          group={{ id: "g1", name: "default" } as never}
          zone={{ id: "z1", name: "example.com." } as never}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await screen.findByText(/No members/);
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });
}

describe("Pools tab empty pool (#5099)", () => {
  it("does not tell a read-only user to edit the pool", async () => {
    await open(false);
    expect(screen.queryByText(/edit the pool to add some/)).toBeNull();
  });
  it("tells a superadmin to edit it", async () => {
    await open(true);
    expect(screen.getByText(/edit the pool to add some/)).toBeTruthy();
  });
});
