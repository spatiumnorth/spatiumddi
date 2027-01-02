/**
 * @vitest-environment jsdom
 *
 * #7660: a record op of a split-horizon group that the server has not loaded
 * yet is counted and named on the server's Sync tab.
 */
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: pending,
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    dnsApi: {
      ...actual.dnsApi,
      getServerZoneState: pending,
      getServerSecondaryHealth: pending,
      getServerRuntimeState: pending,
      getServerRndcStatus: pending,
      getServerPendingOps: () =>
        Promise.resolve({
          server_id: "s1",
          counts: { rendered: 3 },
          items: [
            {
              op_id: "o1",
              zone_name: "example.com.",
              op: "create",
              state: "rendered",
              record: { name: "_acme-challenge", type: "TXT", value: "tok" },
              target_serial: 1,
              attempts: 0,
              last_error: null,
              created_at: "2027-01-02T00:00:00Z",
              applied_at: null,
              next_attempt_at: null,
            },
          ],
        }),
    },
  };
});

const { ServerDetailModal } = await import("./ServerDetailModal");

const server = {
  id: "s1",
  group_id: "g1",
  name: "ns1",
  driver: "bind9",
  host: "192.0.2.1",
  port: 53,
  roles: [],
  status: "active",
  is_enabled: true,
  is_primary: true,
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("record ops awaiting a load (#7660)", () => {
  it("counts them and names their state", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <ServerDetailModal server={server as never} onClose={() => {}} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await userEvent.click(screen.getByRole("tab", { name: /sync/i }));
    // The counter's label and the row's chip.
    expect(await screen.findAllByText("awaiting load")).toHaveLength(2);
    expect(screen.getByText("3")).toBeTruthy();
  });
});
