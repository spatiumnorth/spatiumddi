/**
 * @vitest-environment jsdom
 *
 * Allocate IP is enabled for a delegate holding `write` on an address set
 * even though the set list answers it 403 (#5207), and stays disabled, naming
 * the grant it needs, for a user the server refuses.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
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

const refused = () =>
  Promise.reject(
    Object.assign(new Error("forbidden"), {
      isAxiosError: true,
      response: { status: 403, data: { detail: "Permission denied" } },
    }),
  );

const failed = () =>
  Promise.reject(
    Object.assign(new Error("server error"), {
      isAxiosError: true,
      response: { status: 500, data: { detail: "boom" } },
    }),
  );

async function openAs(
  grants: [string, string, string | null][],
  setList: Answer = refused,
  tenantUser = false,
) {
  answers.authApi = {
    me: () => Promise.resolve({ is_tenant_user: tenantUser }),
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
  answers.addressSetsApi = { list: setList };
  answers.ipamApi = {
    listAddresses: () => Promise.resolve([]),
    // The server hands a set delegate only addresses inside its sets; in a
    // subnet holding none of them there is no candidate.
    previewNextIp: () =>
      Promise.resolve({ address: null, strategy: "sequential" }),
  };
  answers.dhcpApi = { listScopesBySubnet: () => Promise.resolve([]) };
  const subnet = {
    id: "sub-1",
    space_id: "sp-1",
    block_id: "blk-1",
    network: "10.1.0.0/24",
    name: "lab",
    total_ips: 254,
    allocated_ips: 0,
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
    await new Promise((r) => setTimeout(r, 80));
  });
  return screen.getAllByRole("button", { name: /Allocate IP/ })[0];
}

describe("Allocate IP for an address-set delegate (#5207)", () => {
  it("is enabled for write on a set when the set list is refused", async () => {
    const btn = await openAs([
      ["read", "subnet", "sub-1"],
      ["write", "address_set", "set-1"],
    ]);
    expect((btn as HTMLButtonElement).disabled).toBe(false);
  });

  it("is enabled for a tenant delegate, whose set list is never refused", async () => {
    // The console does not ask a tenant user's set list (#6316), so there is
    // no 403 to tell the delegate by.
    const btn = await openAs(
      [
        ["read", "subnet", "sub-1"],
        ["write", "address_set", "set-1"],
      ],
      () => new Promise(() => {}),
      true,
    );
    expect((btn as HTMLButtonElement).disabled).toBe(false);
  });

  it("stays disabled, naming write on the subnet or a set, for a reader", async () => {
    const btn = await openAs([["read", "subnet", "sub-1"]]);
    expect((btn as HTMLButtonElement).disabled).toBe(true);
    expect(btn.getAttribute("title")).toBe(
      "Requires write permission on this subnet or on an address set in it",
    );
  });

  it("stays disabled when the set list fails for a reason other than a refusal", async () => {
    const btn = await openAs(
      [
        ["read", "subnet", "sub-1"],
        ["write", "address_set", "set-1"],
      ],
      failed,
    );
    expect((btn as HTMLButtonElement).disabled).toBe(true);
  });

  it("says an empty Next available is about the delegate's sets, not a full subnet", async () => {
    const btn = await openAs([
      ["read", "subnet", "sub-1"],
      ["write", "address_set", "set-1"],
    ]);
    fireEvent.click(btn);
    await act(async () => {
      await new Promise((r) => setTimeout(r, 80));
    });
    expect(
      screen.getByText(/No free IP in an address set you may write/),
    ).toBeTruthy();
    expect(screen.queryByText(/No free IPs in this subnet/)).toBeNull();
  });
});
