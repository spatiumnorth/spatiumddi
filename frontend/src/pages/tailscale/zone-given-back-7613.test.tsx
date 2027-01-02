/**
 * @vitest-environment jsdom
 *
 * Saving or deleting a mesh marks the DNS zones as out of date (#7613): its
 * zone is given back, and the zone page took its copy as fresh for 30 s.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const common = {
  id: "1",
  name: "mesh",
  description: "",
  enabled: true,
  api_key_present: true,
  api_key_expires_at: null,
  api_key_expiry_source: null,
  credential_state: "ok",
  credential_days_left: null,
  ipam_space_id: "s",
  dns_group_id: null,
  skip_expired: true,
  sync_interval_seconds: 60,
  last_synced_at: null,
  last_sync_error: null,
  device_count: null,
  peer_count: null,
  created_at: "",
  modified_at: "",
};
const tenant = {
  ...common,
  tailnet: "-",
  cgnat_cidr: "100.64.0.0/10",
  ipv6_cidr: "fd7a:115c:a1e0::/48",
  tailnet_domain: null,
};
const instance = {
  ...common,
  api_url: "https://netbird.example.com",
  verify_tls: true,
  network_cidr: "100.64.0.0/10",
  dns_domain: null,
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    tailscaleApi: {
      ...actual.tailscaleApi,
      listTenants: () => Promise.resolve([tenant]),
      updateTenant: () => Promise.resolve(tenant),
    },
    netbirdApi: {
      ...actual.netbirdApi,
      listInstances: () => Promise.resolve([instance]),
      updateInstance: () => Promise.resolve(instance),
    },
    ipamApi: {
      ...actual.ipamApi,
      listSpaces: () => Promise.resolve([{ id: "s", name: "Default" }]),
    },
    dnsApi: { ...actual.dnsApi, listGroups: () => Promise.resolve([]) },
  };
});
vi.mock("@/hooks/useModuleOn", () => ({ useModuleOn: () => true }));
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({ isSuperadmin: true, can: () => true }),
  };
});

const { TailscalePage } = await import("./TailscalePage");
const { NetbirdPage } = await import("../netbird/NetbirdPage");

afterEach(cleanup);

describe.each([
  ["Tailscale", TailscalePage],
  ["NetBird", NetbirdPage],
])("%s page (#7613)", (_name, Page) => {
  it("reads the DNS zones again after a save", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    qc.setQueryData(["dns-zones", "g1"], []);
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <Page />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    fireEvent.click(await screen.findByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(qc.getQueryState(["dns-zones", "g1"])?.isInvalidated).toBe(true),
    );
  });
});
