/**
 * @vitest-environment jsdom
 *
 * An address at static_dhcp with no reservation says so (#6492): the DHCP Pool
 * cell, and the status badge's save.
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

function addressRow(extra: Record<string, unknown>) {
  return {
    id: "a",
    subnet_id: "sub-1",
    address: "10.1.0.5",
    status: "static_dhcp",
    role: null,
    hostname: "h-a",
    fqdn: null,
    description: "",
    mac_address: "02:00:00:00:00:05",
    tags: {},
    custom_fields: {},
    created_at: "2026-10-22T00:00:00Z",
    modified_at: "2026-10-22T00:00:00Z",
    ...extra,
  };
}

async function openSubnet(row: Record<string, unknown>) {
  answers.authApi = {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  };
  answers.ipamApi = {
    listAddresses: () => Promise.resolve([row]),
    updateAddress: () =>
      Promise.resolve({
        ...row,
        status: "static_dhcp",
        dhcp_static_warning: WHY,
        dhcp_static_changed: false,
      }),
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
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });
}

const WHY = "No DHCP scope serves 10.1.0.5 - no reservation was created.";

describe("static_dhcp without a reservation (#6492)", () => {
  it("does not read Reservation", async () => {
    await openSubnet(addressRow({ static_assignment_id: null }));
    expect(screen.getByText("No reservation")).toBeTruthy();
    expect(screen.queryByText("Reservation")).toBeNull();
  });

  it("reads Reservation when there is one", async () => {
    await openSubnet(addressRow({ static_assignment_id: "st-1" }));
    expect(screen.getByText("Reservation")).toBeTruthy();
    expect(screen.queryByText("No reservation")).toBeNull();
  });

  it("says why after the status badge's save", async () => {
    await openSubnet(addressRow({ status: "allocated" }));
    fireEvent.click(screen.getByTitle(/pick a different status/));
    fireEvent.change(screen.getByDisplayValue("allocated"), {
      target: { value: "static_dhcp" },
    });
    expect(await screen.findByText(WHY)).toBeTruthy();
  });
});
