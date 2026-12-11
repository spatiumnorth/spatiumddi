/**
 * @vitest-environment jsdom
 *
 * A Test Connection result in an integration's dialog is announced (#5123).
 * The line beside the button is role="status" when the test passed and
 * role="alert" when it failed, and it is cleared when the next Test starts,
 * so every answer is a freshly inserted live region: a failure after a pass,
 * or the same failure twice, is read out again rather than edited in place
 * inside a node a screen reader has already spoken.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const h = vi.hoisted(() => ({
  rows: [] as Record<string, unknown>[],
  test: vi.fn(),
}));

const list = () => Promise.resolve(h.rows);
const test = (...a: unknown[]) => h.test(...a);

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    ipamApi: {
      ...actual.ipamApi,
      listSpaces: () => Promise.resolve([{ id: "sp1", name: "space one" }]),
    },
    dnsApi: { ...actual.dnsApi, listGroups: () => Promise.resolve([]) },
    proxmoxApi: {
      ...actual.proxmoxApi,
      listNodes: list,
      testConnection: test,
    },
    dockerApi: { ...actual.dockerApi, listHosts: list, testConnection: test },
    kubernetesApi: {
      ...actual.kubernetesApi,
      listClusters: list,
      testConnection: test,
    },
    merakiApi: { ...actual.merakiApi, list, test },
    unifiApi: {
      ...actual.unifiApi,
      listControllers: list,
      testConnection: test,
    },
    fortinetApi: { ...actual.fortinetApi, list, test },
    panosApi: { ...actual.panosApi, list, test },
    opnsenseApi: {
      ...actual.opnsenseApi,
      listRouters: list,
      testConnection: test,
    },
    netbirdApi: {
      ...actual.netbirdApi,
      listInstances: list,
      testConnection: test,
    },
    tailscaleApi: {
      ...actual.tailscaleApi,
      listTenants: list,
      testConnection: test,
    },
    cloudApi: {
      ...actual.cloudApi,
      listEndpoints: list,
      testConnection: test,
    },
  };
});

const { ProxmoxPage } = await import("./proxmox/ProxmoxPage");
const { DockerPage } = await import("./docker/DockerPage");
const { KubernetesPage } = await import("./kubernetes/KubernetesPage");
const { MerakiPage } = await import("./meraki/MerakiPage");
const { UnifiPage } = await import("./unifi/UnifiPage");
const { FortinetPage } = await import("./fortinet/FortinetPage");
const { PanosPage } = await import("./panos/PanosPage");
const { OpnsensePage } = await import("./opnsense/OpnsensePage");
const { NetbirdPage } = await import("./netbird/NetbirdPage");
const { TailscalePage } = await import("./tailscale/TailscalePage");
const { CloudPage } = await import("./cloud/CloudPage");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

// A superset of every integration's fields: each form reads its own.
const BASE = {
  id: "r1",
  name: "lab",
  description: "old description",
  enabled: false,
  ipam_space_id: "sp1",
  dns_group_id: null,
  sync_interval_seconds: 600,
  host: "192.0.2.40",
  port: 8006,
  verify_tls: true,
  token_id: "tok@pve!x",
  token_secret_present: true,
  connection_type: "tcp",
  endpoint: "tcp://192.0.2.41:2376",
  client_key_present: true,
  api_server_url: "https://192.0.2.42:6443",
  token_present: true,
  base_url: "https://api.meraki.com/api/v1",
  org_id: "123",
  network_ids: [],
  api_key_present: true,
  mode: "local",
  auth_kind: "api_key",
  site_allowlist: [],
  vdom: "root",
  api_token_present: true,
  api_version: "11.1",
  is_panorama: false,
  vsys: "vsys1",
  device_group: "",
  api_key: "key",
  api_secret_present: true,
  api_url: "https://192.0.2.43",
  network_cidr: "100.64.0.0/10",
  cgnat_cidr: "100.64.0.0/10",
  ipv6_cidr: "fd7a:115c:a1e0::/48",
  tailnet: "example.com",
  provider: "aws",
  provider_config: {},
  regions: [],
  pod_cidr: "",
  service_cidr: "",
  last_sync_at: null,
  last_sync_error: null,
  mirror_vms: true,
  mirror_lxc: true,
  include_stopped: false,
  infer_vnet_subnets: false,
  mirror_containers: false,
  include_default_networks: false,
  include_stopped_containers: false,
  mirror_pods: false,
  skip_expired: true,
  mirror_policy_objects: true,
  mirror_vlans: true,
  mirror_dhcp_reservations: true,
  mirror_nat_rules: true,
  mirror_clients: true,
  mirror_networks: true,
  mirror_fixed_ips: true,
  include_wired: true,
  include_wireless: true,
  include_vpn: false,
  mirror_address_objects: true,
  mirror_interfaces: true,
  mirror_dhcp_leases: true,
  mirror_static_mappings: true,
  mirror_arp: false,
  mirror_load_balancers: false,
  mirror_stopped_instances: false,
  public_space_id: null,
};
const CASES: [string, () => React.ReactElement][] = [
  ["Proxmox", () => <ProxmoxPage />],
  ["Docker", () => <DockerPage />],
  ["Kubernetes", () => <KubernetesPage />],
  ["Meraki", () => <MerakiPage />],
  ["UniFi", () => <UnifiPage />],
  ["FortiGate", () => <FortinetPage />],
  ["PAN-OS", () => <PanosPage />],
  ["OPNsense", () => <OpnsensePage />],
  ["NetBird", () => <NetbirdPage />],
  ["Tailscale", () => <TailscalePage />],
  ["Cloud", () => <CloudPage />],
];

function open(page: () => React.ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{page()}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe.each(CASES)("%s dialog Test Connection (#5123)", (_name, page) => {
  it("a failure after a pass is a new alert, and the old line is gone while the next test runs", async () => {
    h.rows = [BASE];
    let answer: (v: unknown) => void = () => {};
    h.test
      .mockResolvedValueOnce({ ok: true, message: "reachable, all good" })
      .mockImplementationOnce(
        () => new Promise((resolve) => (answer = resolve)),
      );
    open(page);
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    // The row also has a Test button (Cloud names it "Test connection" by
    // aria-label); the dialog's is the one whose text says so.
    const button = () => screen.getByText(/^test connection$/i);
    await screen.findByText(/^test connection$/i, {}, { timeout: 5000 });
    // A stored secret is write-only; Meraki, FortiGate and PAN-OS only test
    // with one typed in.
    document
      .querySelectorAll<HTMLInputElement>('input[type="password"]')
      .forEach((el) => fireEvent.change(el, { target: { value: "secret" } }));
    fireEvent.click(button());
    const passed = await screen.findByText(/reachable, all good/);
    expect(passed.getAttribute("role")).toBe("status");

    fireEvent.click(button());
    // While the second test runs, the first answer is not left standing.
    expect(screen.queryByText(/reachable, all good/)).toBeNull();

    await waitFor(() => expect(h.test).toHaveBeenCalledTimes(2));
    await act(async () => answer({ ok: false, message: "refused by peer" }));
    const failed = await screen.findByText(/refused by peer/);
    expect(failed.getAttribute("role")).toBe("alert");
    // A new node, not the passed line with its role and text swapped.
    expect(failed).not.toBe(passed);
    expect(h.test).toHaveBeenCalledTimes(2);
  });
});
