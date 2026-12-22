/**
 * @vitest-environment jsdom
 *
 * A tenant user's roles grant what the tenancy refuses, so inside IPAM it is
 * not offered DHCP scope, address set or DNS alias controls (#5977), and a
 * refused read is not reported as "not set".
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
const refused = () =>
  Promise.reject(
    Object.assign(new Error("forbidden"), {
      isAxiosError: true,
      response: {
        status: 403,
        data: { detail: "This endpoint is not available to tenant users" },
      },
    }),
  );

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
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { AddAddressModal, AddressSetsSubnetPanel, EditAddressModal } =
  await import("./IPAMPage");
const { DHCPSubnetPanel } = await import("@/pages/dhcp/DHCPSubnetPanel");
const { CreateScopeModal } = await import("@/pages/dhcp/CreateScopeModal");
const { HoldsPanel } = await import("./HoldsPanel");
const { BulkAllocateModal } = await import("./BulkAllocateModal");
const { IPDetailModal } = await import("./IPDetailModal");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

/** A user every grant allows, bound to a tenant or not. */
function signedIn(tenantUser: boolean) {
  answer("authApi", "me", { is_tenant_user: tenantUser });
  answer("authApi", "myPermissions", {
    is_superadmin: false,
    grants: [{ action: "*", resource_type: "*", resource_id: null }],
  });
}

async function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const button = (name: RegExp) =>
  screen.getByRole("button", { name }) as HTMLButtonElement;

const address = {
  id: "a-1",
  subnet_id: "sn-1",
  address: "10.0.0.5",
  hostname: "host-a",
  description: "",
  mac_address: null,
  status: "allocated",
  custom_fields: {},
  tags: {},
  forward_zone_id: "z-1",
} as unknown as IPAddress;

describe("a tenant user inside IPAM (#5977)", () => {
  it("cannot open New DHCP Scope from the subnet's DHCP Pools tab", async () => {
    signedIn(true);
    (answers.dhcpApi ??= {}).listScopesBySubnet = refused;
    await open(<DHCPSubnetPanel subnetId="sn-1" />);
    await screen.findByText(/permission to see this subnet's DHCP scopes/);
    const create = button(/Create Scope/);
    expect(create.disabled).toBe(true);
    expect(create.title).toBe("Not available to tenant users.");
  });

  it("is not offered New address set", async () => {
    signedIn(true);
    (answers.addressSetsApi ??= {}).list = refused;
    await open(
      <AddressSetsSubnetPanel
        subnet={{ id: "sn-1", space_id: "sp-1", block_id: "b-1" } as never}
      />,
    );
    await screen.findByText(/permission to see this subnet's address sets/);
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByText("New address set")).toBeNull();
  });

  it("is told Allocate IP has no aliases for it, not that no zone is set", async () => {
    signedIn(true);
    (answers.ipamApi ??= {}).getEffectiveSubnetDns = refused;
    await open(<AddAddressModal subnetId="sn-1" onClose={() => {}} />);
    await screen.findByText("DNS aliases are not available to tenant users.");
    expect(screen.queryByText(/Requires a DNS zone/)).toBeNull();
    expect(screen.queryByRole("button", { name: /Add alias/ })).toBeNull();
  });

  it("is not offered Add on an address's DNS Aliases", async () => {
    signedIn(true);
    (answers.ipamApi ??= {}).listAliases = refused;
    answer("ipamApi", "getAddress", address);
    await open(<EditAddressModal address={address} onClose={() => {}} />);
    await screen.findByText(/permission to see aliases/);
    const input = await screen.findByPlaceholderText(/alias name/);
    await vi.waitFor(() =>
      expect(input.parentElement?.classList.contains("hidden")).toBe(true),
    );
  });
});

describe("the other controls the API refuses a tenant user (#5977)", () => {
  const block = { id: "b-1", space_id: "sp-1", network: "10.0.0.0/16" };
  const detail = () => (
    <IPDetailModal
      address={{ ...address, mac_address: "02:00:00:00:00:01" }}
      canEdit
      onClose={() => {}}
      onEdit={() => {}}
      onScan={() => {}}
    />
  );

  it("is not offered Hold a CIDR", async () => {
    signedIn(true);
    (answers.subnetHoldsApi ??= {}).list = refused;
    await open(<HoldsPanel block={block as never} />);
    // Long enough for the grants and the tenant answer to land.
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByText("+ Hold a CIDR")).toBeNull();
  });

  it("is offered Hold a CIDR outside every tenant", async () => {
    signedIn(false);
    answer("subnetHoldsApi", "list", []);
    await open(<HoldsPanel block={block as never} />);
    expect(await screen.findByText("+ Hold a CIDR")).toBeTruthy();
  });

  it("cannot Wake, Scan with Nmap or check blocklists from an address", async () => {
    signedIn(true);
    await open(detail());
    for (const name of [/^Wake$/, /Scan with Nmap/, /Check now/]) {
      await vi.waitFor(() => {
        expect(button(name).disabled).toBe(true);
        expect(button(name).title).toBe("Not available to tenant users.");
      });
    }
  });

  it("keeps them for a user outside every tenant", async () => {
    signedIn(false);
    await open(detail());
    for (const name of [/^Wake$/, /Scan with Nmap/, /Check now/]) {
      await vi.waitFor(() => expect(button(name).disabled).toBe(false));
    }
  });
});

describe("a refused read is not reported as not set (#5977)", () => {
  it("New DHCP Scope says the subnet's DHCP group could not be read", async () => {
    signedIn(false);
    answer("dhcpApi", "listGroups", []);
    (answers.ipamApi ??= {}).getEffectiveSubnetDhcp = refused;
    await open(<CreateScopeModal subnetId="sn-1" onClose={() => {}} />);
    await screen.findByText(/permission to see this subnet's DHCP group/);
    expect(screen.queryByText(/No DHCP group set/)).toBeNull();
  });

  it("Allocate IP does not claim the subnet has no DNS zone", async () => {
    signedIn(false);
    (answers.ipamApi ??= {}).getEffectiveSubnetDns = refused;
    await open(<AddAddressModal subnetId="sn-1" onClose={() => {}} />);
    await screen.findByText(/permission to see this subnet's DNS settings/);
    expect(screen.queryByText(/Requires a DNS zone/)).toBeNull();
  });

  it("Bulk allocate does not claim the subnet has no DNS zone", async () => {
    signedIn(false);
    (answers.ipamApi ??= {}).getEffectiveSubnetDns = refused;
    await open(
      <BulkAllocateModal
        subnet={{ id: "sn-1", network: "10.0.0.0/24" } as never}
        onClose={() => {}}
      />,
    );
    await screen.findByText("This subnet's DNS zone could not be read.");
    expect(screen.queryByText(/No DNS zones are pinned/)).toBeNull();
  });
});
