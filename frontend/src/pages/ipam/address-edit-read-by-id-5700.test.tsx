/**
 * @vitest-environment jsdom
 *
 * A row's Edit pencil is held back, with the missing grant as its reason,
 * when the dialog's read by id would be refused (#5700).
 *
 * The server answers `GET /ipam/addresses/{id}` to a type-level `ip_address`
 * read, or to a read scoped to this one subnet (#5206) when the caller has no
 * type-level subnet read. A role that reads every subnet and writes one lists
 * the rows and may save an edit, but could not open the form.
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

const STAMP = "2026-10-22T00:00:00Z";

function signInAs(grants: [string, string, string | null][]) {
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
}

async function openSubnet() {
  answers.ipamApi = {
    listAddresses: () =>
      Promise.resolve([
        {
          id: "a",
          subnet_id: "sub-1",
          address: "10.1.0.5",
          status: "allocated",
          role: null,
          hostname: "h-a",
          fqdn: null,
          description: "",
          mac_address: null,
          tags: {},
          custom_fields: {},
          created_at: STAMP,
          modified_at: STAMP,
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
    utilization_percent: 1,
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
  await screen.findByText("h-a");
  // Let the permission answer land: every gate is closed while it loads.
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });
}

const REASON =
  "Opening an address's edit form needs read permission on IP addresses";

describe("the address Edit pencil (#5700)", () => {
  it("is disabled, naming the grant, for a type-level subnet read", async () => {
    signInAs([
      ["read", "subnet", null],
      ["write", "subnet", "sub-1"],
    ]);
    await openSubnet();
    const pencil = screen.getByRole("button", { name: "Edit 10.1.0.5" });
    expect((pencil as HTMLButtonElement).disabled).toBe(true);
    expect(pencil.getAttribute("title")).toBe(REASON);
  });

  it("is enabled for a read scoped to this subnet (#5206)", async () => {
    signInAs([
      ["read", "subnet", "sub-1"],
      ["write", "subnet", "sub-1"],
    ]);
    await openSubnet();
    const pencil = screen.getByRole("button", { name: "Edit 10.1.0.5" });
    expect((pencil as HTMLButtonElement).disabled).toBe(false);
  });

  it("is enabled when the role also reads addresses", async () => {
    signInAs([
      ["read", "subnet", null],
      ["read", "ip_address", null],
      ["write", "subnet", "sub-1"],
    ]);
    await openSubnet();
    const pencil = screen.getByRole("button", { name: "Edit 10.1.0.5" });
    expect((pencil as HTMLButtonElement).disabled).toBe(false);
  });
});
