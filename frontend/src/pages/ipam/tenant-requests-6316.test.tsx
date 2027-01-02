/**
 * @vitest-environment jsdom
 *
 * Every request the API refuses a tenant user leaves a `denied` audit row, so
 * the console does not send the ones it knows will be refused (#6316): opening
 * a block or a subnet, and the dialogs on them.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";
import type { IPAddress } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};
function answer(api: string, method: string, value: unknown) {
  (answers[api] ??= {})[method] = () => Promise.resolve(value);
}
const sent = new Set<string>();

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
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : (...args: unknown[]) => {
                    sent.add(`${name}.${method}`);
                    return (answers[name]?.[method] ?? pending)(...args);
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

const { IPAMPage, AddAddressModal, DeleteOrOrphanModal, EditAddressModal } =
  await import("./IPAMPage");

afterEach(() => {
  cleanup();
  sent.clear();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

const { SettingsPage } = await import("../SettingsPage");

const space = {
  id: "sp-1",
  name: "lab-space",
  description: "",
  custom_fields: {},
  tags: {},
};
const block = {
  id: "blk-1",
  space_id: "sp-1",
  parent_block_id: null,
  network: "10.88.0.0/16",
  name: "lab-block",
  description: "",
  utilization_percent: 0,
  allocated_ips: 0,
  total_ips: 65536,
  dns_group_ids: ["g-1"],
  custom_fields: {},
  tags: {},
};
const subnet = {
  id: "sn-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "10.88.1.0/24",
  name: "lab-subnet",
  status: "active",
  utilization_percent: 0,
  allocated_ips: 1,
  total_ips: 254,
  dns_group_ids: ["g-1"],
  dns_servers: [],
  custom_fields: {},
  tags: {},
};
const address = {
  id: "a-1",
  subnet_id: "sn-1",
  address: "10.88.1.5",
  hostname: "host-a",
  description: "",
  mac_address: null,
  status: "static_dhcp",
  custom_fields: {},
  tags: {},
  alias_count: 1,
} as unknown as IPAddress;

/** The reads the API refuses every tenant user that these views make for
 *  anyone else. */
const REFUSED_ON_BLOCK = ["subnetHoldsApi.list", "customFieldsApi.list"];
const REFUSED_ON_SUBNET = [
  "aiApi.available",
  "addressSetsApi.list",
  "ipamApi.dnsSyncSummary",
  "ipamApi.dnsSyncPreview",
  "networkApi.getSubnetNetworkContext",
];

async function open(ui: ReactNode, tenantUser: boolean, url = "/ipam") {
  answer("authApi", "me", { is_tenant_user: tenantUser });
  answer("authApi", "myPermissions", {
    is_superadmin: false,
    grants: [{ action: "*", resource_type: "*", resource_id: null }],
  });
  answer("ipamApi", "listSpaces", [space]);
  answer("ipamApi", "getSpace", space);
  answer("ipamApi", "listBlocks", [block]);
  answer("ipamApi", "getBlock", block);
  answer("ipamApi", "listSubnets", [subnet]);
  answer("ipamApi", "getSubnet", subnet);
  answer("ipamApi", "listAddresses", [address]);
  answer("ipamApi", "getAddress", address);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  // The app draws no page before this answer is in (``ProtectedRoute``).
  qc.setQueryData(["auth-me"], { is_tenant_user: tenantUser });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
  await new Promise((r) => setTimeout(r, 200));
}

const views: [string, string, string[]][] = [
  ["a block", "/ipam?block=blk-1", REFUSED_ON_BLOCK],
  ["a subnet", "/ipam?subnet=sn-1", REFUSED_ON_SUBNET],
];

describe("opening IPAM views (#6316)", () => {
  it.each(views)(
    "sends a tenant user's %s nothing the API refuses",
    async (_what, url, refused) => {
      await open(<IPAMPage />, true, url);
      expect(refused.filter((m) => sent.has(m))).toEqual([]);
    },
  );

  it.each(views)("still reads them on %s for others", async (_w, url, want) => {
    await open(<IPAMPage />, false, url);
    expect(want.filter((m) => !sent.has(m))).toEqual([]);
  });
});

const dialogs: [string, ReactNode, string[], RegExp][] = [
  [
    "Allocate IP",
    <AddAddressModal key="a" subnetId="sn-1" onClose={() => {}} />,
    ["customFieldsApi.list", "dhcpApi.listScopesBySubnet"],
    /DNS aliases are not available to tenant users/,
  ],
  [
    "Edit IP",
    <EditAddressModal key="e" address={address} onClose={() => {}} />,
    [
      "customFieldsApi.list",
      "ipamApi.listAliases",
      "dhcpApi.listScopesBySubnet",
    ],
    /DHCP scopes are not available to tenant users/,
  ],
  [
    "Delete IP",
    <DeleteOrOrphanModal
      key="d"
      address={address}
      onClose={() => {}}
      onOrphan={() => {}}
      onPurge={() => {}}
    />,
    ["ipamApi.listAliases"],
    /DNS aliases are not available to tenant users/,
  ],
];

describe("IPAM dialogs (#6316)", () => {
  it.each(dialogs)(
    "%s asks a tenant user nothing refused, and says what is missing",
    async (_what, ui, refused, says) => {
      await open(ui, true);
      expect(refused.filter((m) => sent.has(m))).toEqual([]);
      expect(screen.getAllByText(says).length).toBeGreaterThan(0);
      expect(screen.queryByText(/No DHCP scope exists/)).toBeNull();
      expect(screen.queryByText("No aliases.")).toBeNull();
    },
  );
});

describe("the Settings page (#6316)", () => {
  it.each([
    [true, false],
    [false, true],
  ])("tenant user %s: reads the defaults %s", async (tenantUser, reads) => {
    await open(<SettingsPage />, tenantUser, "/settings");
    expect(sent.has("settingsApi.getDefaults")).toBe(reads);
  });
});
