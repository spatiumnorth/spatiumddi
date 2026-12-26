/**
 * @vitest-environment jsdom
 *
 * The answer of a "Test Connection" goes away when a setting the test used is
 * changed, in every dialog and form that has the button (#6390): a green line
 * beside another address, key or CA bundle is about settings nobody tested.
 * (The sign-in provider dialog is not covered here.)
 */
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
import { afterEach, describe, expect, it, vi } from "vitest";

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
    dnsApi: {
      ...actual.dnsApi,
      listGroups: () => Promise.resolve([]),
      testWindowsCredentials: test,
      testServerConnection: test,
      listServers: list,
    },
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
    vsphereApi: {
      ...actual.vsphereApi,
      listTargets: list,
      testConnection: test,
    },
    ddiMirrorApi: {
      ...actual.ddiMirrorApi,
      list,
      testConnection: test,
    },
    dhcpApi: {
      ...actual.dhcpApi,
      listGroups: () => Promise.resolve([]),
      getServer: () => Promise.resolve(h.rows[0]),
      testFortigateCredentials: test,
      testWindowsCredentials: test,
    },
    networkApi: {
      ...actual.networkApi,
      testConnection: test,
      getDevice: () => Promise.resolve(h.rows[0]),
    },
    aiApi: {
      ...actual.aiApi,
      listProviders: () => Promise.resolve([]),
      getDefaultSystemPrompt: async () => "",
      testUnsaved: test,
    },
    netboxImportApi: { ...actual.netboxImportApi, testConnection: test },
    dnsImportApi: {
      ...actual.dnsImportApi,
      powerDNSTestConnection: test,
      technitiumTestConnection: test,
    },
    cloudApi: {
      ...actual.cloudApi,
      listEndpoints: list,
      testConnection: test,
    },
  };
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
const { VspherePage } = await import("./vsphere/VspherePage");
const { DDIMirrorPage } = await import("./admin/DDIMirrorPage");
const { CreateServerModal } = await import("./dhcp/CreateServerModal");
const { ServerModal } = await import("./dns/DNSPage");
const { DeviceFormModal } = await import("./network/DeviceFormModal");
const { AIProvidersPage } = await import("./admin/AIProvidersPage");
const { NetBoxImportPage } = await import("./admin/NetBoxImportPage");
const { DNSImportPage } = await import("./admin/DNSImportPage");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function open(node: React.ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const PASSED = { ok: true, success: true, message: "reachable, all good" };
const answer = () => screen.queryByText(/reachable, all good/);
const type = (el: Element, value: string) =>
  fireEvent.change(el, { target: { value } });
const secrets = () =>
  document.querySelectorAll('input[type="password"], textarea');
const fillSecrets = (value: string) =>
  secrets().forEach((el) => type(el, value));
/** The dialog's button: its text says so (a row's says it by title only). */
const testButton = () => screen.getByText(/^test connection$/i);

/** The input of a form field whose label does not wrap or name it. */
const fieldInput = (label: string) =>
  screen.getByText(label).parentElement!.querySelector("input")!;

async function pressAndSee() {
  fireEvent.click(await screen.findByText(/^test connection$/i));
  expect(await screen.findByText(/reachable, all good/)).toBeTruthy();
}

const PAGES: [string, () => React.ReactElement][] = [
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
  ["vSphere", () => <VspherePage />],
  ["DDI mirror", () => <DDIMirrorPage />],
];

describe.each(PAGES)("%s dialog", (name, page) => {
  it("drops the answer when a credential is changed, not for the name", async () => {
    h.rows = [{ ...BASE, username: "admin", password_present: true }];
    h.test.mockResolvedValue(PASSED);
    open(page());
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    await screen.findByText(/^test connection$/i, {}, { timeout: 5000 });
    fillSecrets("secret");
    await pressAndSee();
    // A setting the test does not use leaves the answer standing.
    type(screen.getAllByDisplayValue("lab")[0], "lab two");
    expect(answer()).toBeTruthy();
    fillSecrets("another");
    expect(secrets().length, name).toBeGreaterThan(0);
    expect(answer()).toBeNull();
  });

  it("does not show an answer for settings edited while the test ran", async () => {
    h.rows = [{ ...BASE, username: "admin", password_present: true }];
    let resolve: (v: unknown) => void = () => {};
    h.test.mockImplementation(() => new Promise((r) => (resolve = r)));
    open(page());
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    await screen.findByText(/^test connection$/i, {}, { timeout: 5000 });
    fillSecrets("secret");
    fireEvent.click(testButton());
    await waitFor(() => expect(h.test).toHaveBeenCalled());
    fillSecrets("another");
    await act(async () => resolve(PASSED));
    expect(answer()).toBeNull();
  });
});

const WIN = {
  id: "s1",
  name: "lab",
  description: "",
  server_group_id: null,
  ha_peer_url: "",
  host: "dhcp1.corp.example",
  port: 67,
  has_credentials: true,
  winrm_settings: {
    winrm_port: 5985,
    transport: "ntlm",
    use_tls: false,
    verify_tls: true,
  },
};

describe("Windows DHCP dialog", () => {
  it("drops the answer when the WinRM port changes", async () => {
    const server = { ...WIN, driver: "windows_dhcp" };
    h.rows = [server];
    h.test.mockResolvedValue(PASSED);
    open(<CreateServerModal server={server as never} onClose={() => {}} />);
    await screen.findByLabelText("WinRM Port");
    await pressAndSee();
    type(screen.getByLabelText("WinRM Port"), "8099");
    expect(answer()).toBeNull();
  });
});

describe("FortiGate DHCP dialog", () => {
  it("drops the answer when the token is emptied and the CA bundle replaced", async () => {
    const server = {
      ...WIN,
      driver: "fortigate",
      port: 443,
      verify_tls: true,
      vdom: "root",
      winrm_settings: null,
    };
    h.rows = [server];
    h.test.mockResolvedValue(PASSED);
    open(<CreateServerModal server={server as never} onClose={() => {}} />);
    await screen.findByText(/^test connection$/i);
    fillSecrets("secret");
    await pressAndSee();
    fillSecrets("another CA");
    expect(answer()).toBeNull();
  });
});

describe("Windows DNS dialog", () => {
  it("drops the answer when the WinRM port changes", async () => {
    const server = { ...WIN, driver: "windows_dns", port: 53, roles: [] };
    h.rows = [server];
    h.test.mockResolvedValue(PASSED);
    open(
      <ServerModal groupId="g1" server={server as never} onClose={() => {}} />,
    );
    // The WinRM probe's button, above the stored-credential one.
    await screen.findByText("WinRM Port");
    fireEvent.click(screen.getAllByText(/^test connection$/i)[0]);
    expect(await screen.findByText(/reachable, all good/)).toBeTruthy();
    type(fieldInput("WinRM Port"), "8099");
    expect(answer()).toBeNull();
  });
});

describe("SNMP device dialog", () => {
  it("drops the answer when the community changes", async () => {
    h.test.mockResolvedValue({
      success: true,
      sys_descr: "reachable, all good",
      elapsed_ms: 1,
    });
    const device = {
      id: "d1",
      name: "sw1",
      hostname: "sw1",
      ip_address: "192.0.2.10",
      device_type: "switch",
      ip_space_id: "sp1",
      snmp_version: "v2c",
      snmp_port: 161,
      snmp_timeout_seconds: 5,
      snmp_retries: 1,
      has_community: true,
      poll_interval_seconds: 300,
    };
    h.rows = [device];
    open(<DeviceFormModal device={device as never} onClose={() => {}} />);
    await pressAndSee();
    type(fieldInput("Community string"), "another");
    expect(answer()).toBeNull();
  });
});

describe("AI provider dialog", () => {
  it("drops the answer for a new key, keeps it for the chosen model", async () => {
    h.test.mockResolvedValue({
      ok: true,
      detail: "reachable, all good",
      latency_ms: 3,
      sample_models: ["model-one"],
    });
    open(<AIProvidersPage />);
    const add = await screen.findByRole("button", { name: /new provider/i });
    // Enabled once the permissions have answered.
    await waitFor(() => expect(add).toHaveProperty("disabled", false));
    fireEvent.click(add);
    type(await screen.findByLabelText("Name"), "lab");
    await pressAndSee();
    fireEvent.click(screen.getByRole("button", { name: "model-one" }));
    expect(answer()).toBeTruthy();
    fillSecrets("another");
    expect(answer()).toBeNull();
  });
});

describe("PAN-OS keygen test", () => {
  // The test mints a key and puts it in the form itself: that change is the
  // test's own, so its answer stays.
  async function keygen() {
    h.rows = [{ ...BASE, api_key_present: true }];
    open(<PanosPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    fireEvent.click(await screen.findByRole("radio", { name: /username/i }));
    type(fieldInput("Username"), "spatiumddi");
    type(fieldInput("Password"), "secret");
    // The keygen hint names the button too, so ask for the button itself.
    fireEvent.click(screen.getByRole("button", { name: /^test connection$/i }));
    await waitFor(() => expect(h.test).toHaveBeenCalled());
  }

  it("keeps the answer when the minted key lands in the form", async () => {
    h.test.mockResolvedValue({ ...PASSED, api_key: "minted-key" });
    await keygen();
    expect(await screen.findByText(/reachable, all good/)).toBeTruthy();
    expect(screen.getByDisplayValue("minted-key")).toBeTruthy();
    type(screen.getByDisplayValue("192.0.2.40"), "192.0.2.99");
    expect(answer()).toBeNull();
  });

  it("hides it when the host was edited while the keygen ran", async () => {
    let resolve: (v: unknown) => void = () => {};
    h.test.mockImplementation(() => new Promise((r) => (resolve = r)));
    await keygen();
    type(screen.getByDisplayValue("192.0.2.40"), "192.0.2.99");
    await act(async () => resolve({ ...PASSED, api_key: "minted-key" }));
    expect(screen.getByDisplayValue("minted-key")).toBeTruthy();
    expect(answer()).toBeNull();
  });
});

describe("DNS stored-credential test", () => {
  it("drops the answer when the host changes", async () => {
    const server = {
      id: "s2",
      name: "lab",
      driver: "technitium_api",
      host: "192.0.2.50",
      port: 5380,
      api_port: null,
      roles: [],
      notes: "",
      is_enabled: true,
      has_credentials: true,
    };
    h.rows = [server];
    h.test.mockResolvedValue(PASSED);
    open(
      <ServerModal groupId="g1" server={server as never} onClose={() => {}} />,
    );
    await pressAndSee();
    type(screen.getByDisplayValue("192.0.2.50"), "192.0.2.51");
    expect(answer()).toBeNull();
  });
});

describe("import forms", () => {
  it("Technitium drops the answer when the token changes", async () => {
    h.test.mockResolvedValue({ zone_count: 7, importable_zone_count: 7 });
    open(<DNSImportPage />);
    fireEvent.click(await screen.findByRole("tab", { name: /technitium/i }));
    type(screen.getByLabelText("API URL"), "http://dns.example:5380");
    fillSecrets("token");
    fireEvent.click(screen.getByText(/^test connection$/i));
    expect(await screen.findByText(/7 zones found/)).toBeTruthy();
    fillSecrets("another");
    expect(screen.queryByText(/7 zones found/)).toBeNull();
  });

  it("NetBox drops a failed test's message when the token changes", async () => {
    h.test.mockRejectedValue(new Error("reachable, all good? no: refused"));
    open(<NetBoxImportPage />);
    type(await screen.findByLabelText(/base url/i), "https://netbox.example");
    fillSecrets("token");
    await pressAndSee();
    fillSecrets("another");
    expect(answer()).toBeNull();
  });

  it("PowerDNS drops the answer when the server name changes", async () => {
    h.test.mockResolvedValue({ daemon_type: "reachable, all good" });
    open(<DNSImportPage />);
    fireEvent.click(await screen.findByRole("tab", { name: /powerdns/i }));
    type(screen.getByLabelText("API URL"), "http://pdns.example:8081");
    type(screen.getByLabelText("API key"), "key");
    await pressAndSee();
    type(screen.getByLabelText("Server name (optional)"), "other");
    expect(answer()).toBeNull();
  });
});
