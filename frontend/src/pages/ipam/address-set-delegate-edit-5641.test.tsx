/**
 * @vitest-environment jsdom
 *
 * A delegate holding `write` (not `admin`) on an address set is now answered
 * that set by the list route (#5641), so the subnet page offers the row
 * controls on the addresses inside it and on no other, and none to a reader.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { Subnet } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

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
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

const { SubnetDetail } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

const sets = [
  {
    id: "set-1",
    name: "mine",
    subnet_id: "sub-1",
    range_kind: "contiguous",
    start_address: "10.1.0.1",
    end_address: "10.1.0.9",
    explicit_addresses: [],
  },
];

async function openAs(grants: [string, string, string | null][]) {
  answers.authApi = {
    myPermissions: () =>
      Promise.resolve({
        is_superadmin: false,
        grants: grants.map(([action, resource_type, resource_id]) => ({
          action,
          resource_type,
          resource_id,
        })),
      }),
  };
  answers.addressSetsApi = { list: () => Promise.resolve(sets) };
  answers.ipamApi = {
    listAddresses: () =>
      Promise.resolve([
        {
          id: "ip-2",
          subnet_id: "sub-1",
          address: "10.1.0.50",
          status: "allocated",
          hostname: "db",
          description: "",
          custom_fields: {},
          tags: {},
        },
        {
          id: "ip-1",
          subnet_id: "sub-1",
          address: "10.1.0.5",
          status: "allocated",
          hostname: "web",
          description: "",
          custom_fields: {},
          tags: {},
        },
      ]),
  };
  answers.dhcpApi = { listScopesBySubnet: () => Promise.resolve([]) };
  const subnet = {
    id: "sub-1",
    space_id: "sp-1",
    block_id: "blk-1",
    network: "10.1.0.0/24",
    name: "lab",
    total_ips: 254,
    allocated_ips: 1,
    utilization_percent: 0,
    dns_group_ids: [],
  } as unknown as Subnet;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <SubnetDetail subnet={subnet} onSubnetEdited={() => {}} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await act(async () => {
    await new Promise((r) => setTimeout(r, 120));
  });
}

describe("row edit for an address-set write delegate (#5641)", () => {
  it("offers the row checkbox inside its set only", async () => {
    await openAs([
      ["read", "subnet", "sub-1"],
      ["write", "address_set", "set-1"],
    ]);
    expect(screen.getByText("10.1.0.5")).toBeTruthy();
    expect(screen.queryByLabelText("Select 10.1.0.5")).not.toBeNull();
    expect(screen.getByText("10.1.0.50")).toBeTruthy();
    expect(screen.queryByLabelText("Select 10.1.0.50")).toBeNull();
  });

  it("offers none to a reader", async () => {
    await openAs([["read", "subnet", "sub-1"]]);
    expect(screen.getByText("10.1.0.5")).toBeTruthy();
    expect(screen.queryByLabelText("Select 10.1.0.5")).toBeNull();
  });
});
