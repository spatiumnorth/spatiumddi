/**
 * @vitest-environment jsdom
 *
 * The Dashboard sends only the reads the signed-in user may make: each
 * refused one writes a `denied` audit row (#6365). A read held back says so
 * in its panel rather than drawing an empty estate.
 */
import { act, cleanup, fireEvent, render } from "@testing-library/react";
import { screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

type Grant = {
  action: string;
  resource_type: string;
  resource_id: string | null;
};
let grants: Grant[] = [];
let superadmin = false;
const calls = new Set<string>();

const INTEGRATIONS = [
  "kubernetes",
  "docker",
  "proxmox",
  "opnsense",
  "panos",
  "fortinet",
  "meraki",
  "cloud",
  "tailscale",
  "unifi",
  "netbird",
  "vsphere",
];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const answers: Record<string, unknown> = {
    "settingsApi.get": Object.fromEntries(
      INTEGRATIONS.map((n) => [`integration_${n}_enabled`, true]),
    ),
    "dnsApi.listGroups": [{ id: "g1", name: "grp" }],
  };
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
              if (name === "authApi" && method === "myPermissions")
                return () =>
                  Promise.resolve({ is_superadmin: superadmin, grants });
              const call = `${name}.${method}`;
              return () => {
                calls.add(call);
                return call in answers
                  ? Promise.resolve(answers[call])
                  : new Promise(() => {});
              };
            },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { DashboardPage } = await import("@/pages/DashboardPage");

afterEach(() => {
  cleanup();
  calls.clear();
  localStorage.clear();
  superadmin = false;
});

const settle = () =>
  act(async () => {
    await new Promise((r) => setTimeout(r, 100));
  });

/** Opens every tab in turn; returns the text each one showed. */
async function visitEveryTab() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const text: Record<string, string> = {};
  await settle();
  for (const tab of screen.getAllByRole("tab")) {
    fireEvent.click(tab);
    await settle();
    text[tab.textContent ?? ""] = document.body.textContent ?? "";
  }
  return text;
}

/** The reads any signed-in user may make. */
const OPEN_TO_ALL = [
  "settingsApi.get",
  "platformHealthApi.get",
  "dashboardsApi.securitySummary",
  "authApi.me",
];

const GATED = [
  "ipamApi.listSpaces",
  "ipamApi.listSubnets",
  "natApi.list",
  "dnsApi.listGroups",
  "dnsApi.listZones",
  "dnsApi.listServers",
  "dhcpApi.listServers",
  "dhcpApi.listGroups",
  "dhcpApi.fleetPoolOccupancy",
  "metricsApi.dnsTimeseries",
  "metricsApi.dhcpTimeseries",
  "auditApi.list",
  "alertsApi.listEvents",
  "alertsApi.listRules",
  "asnsApi.list",
  "vrfsApi.list",
  "domainsApi.list",
  "lookingGlassApi.getDashboardSummary",
  "tlsCertsApi.list",
  "newDeviceApi.summary",
  "conformityApi.summary",
  "conformityApi.listResults",
  "dashboardsApi.networkSummary",
  "dashboardsApi.integrationsSummary",
  "kubernetesApi.listClusters",
  "dockerApi.listHosts",
  "proxmoxApi.listNodes",
  "opnsenseApi.listRouters",
  "panosApi.list",
  "fortinetApi.list",
  "merakiApi.list",
  "cloudApi.listEndpoints",
  "tailscaleApi.listTenants",
  "unifiApi.listControllers",
  "netbirdApi.listInstances",
  "vsphereApi.listTargets",
  "ddiMirrorApi.list",
];

describe("Dashboard reads and the user's grants", () => {
  it("asks for nothing a user with no grants would be refused", async () => {
    grants = [];
    const text = await visitEveryTab();
    expect([...calls].filter((c) => !OPEN_TO_ALL.includes(c))).toEqual([]);
    expect(text.Overview).toContain("status unknown");
    expect(text.Overview).toContain("permission to see VRFs");
    expect(text.DHCP).toContain("permission to see DHCP servers");
    expect(text.DHCP).toContain("permission to see DHCP pool occupancy");
    expect(text.IPAM).toContain("permission to see subnets");
    expect(text.Network).toContain("permission to see network signals");
    expect(text.Conformity).toContain("permission to see conformity results");
    expect(text.DHCP).not.toContain("No DHCP servers registered");
  });

  it("asks for everything as a superadmin", async () => {
    superadmin = true;
    grants = [];
    await visitEveryTab();
    expect(GATED.filter((c) => !calls.has(c))).toEqual([]);
  });

  it("asks for what the grants reach and no more", async () => {
    grants = [
      { action: "admin", resource_type: "subnet", resource_id: null },
      { action: "read", resource_type: "dns_group", resource_id: null },
    ];
    await visitEveryTab();
    expect(calls).toContain("ipamApi.listSubnets");
    expect(calls).toContain("dnsApi.listServers");
    expect(calls).not.toContain("dnsApi.listZones");
    expect(calls).not.toContain("ipamApi.listSpaces");
    expect(calls).not.toContain("dhcpApi.listServers");
    expect(calls).not.toContain("vrfsApi.list");
  });

  it("still lists for a grant on a single space or subnet", async () => {
    grants = [
      { action: "read", resource_type: "ip_space", resource_id: "s1" },
      { action: "write", resource_type: "subnet", resource_id: "n1" },
      { action: "admin", resource_type: "subnet", resource_id: "n2" },
    ];
    await visitEveryTab();
    expect(calls).toContain("ipamApi.listSpaces");
    expect(calls).toContain("ipamApi.listSubnets");
    // A DNS group grant scoped to one group does not open the list route.
    expect(calls).not.toContain("dnsApi.listGroups");
  });
});
