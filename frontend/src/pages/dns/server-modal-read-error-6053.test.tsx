/**
 * @vitest-environment jsdom
 *
 * #6053: the server detail modals' tabs say a refused read is a refusal, and
 * give the server's reason for any other failure.
 */
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const zoneState = vi.fn();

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
      getServerZoneState: (...a: unknown[]) => zoneState(...a),
      getServerSecondaryHealth: pending,
      getServerRuntimeState: pending,
      getServerRndcStatus: pending,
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

async function zonesTab(status: number, detail: string) {
  zoneState.mockImplementation(() =>
    Promise.reject(
      Object.assign(new Error("x"), {
        response: { status, data: { detail } },
      }),
    ),
  );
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
  await userEvent.click(screen.getByRole("tab", { name: /zones/i }));
  return screen.findByRole("alert");
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("server detail tab read errors (#6053)", () => {
  it("says a refusal is one", async () => {
    const box = await zonesTab(403, "Permission denied");
    expect(box.textContent).toBe(
      "You don't have permission to see this server's zone state (Permission denied).",
    );
  });

  it("gives the server's reason for any other failure", async () => {
    const box = await zonesTab(500, "database is down");
    expect(box.textContent).toBe(
      "Couldn't load this server's zone state: database is down",
    );
  });
});
