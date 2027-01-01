/**
 * @vitest-environment jsdom
 *
 * An inline status edit to Static DHCP whose reservation is refused comes back
 * as another status; the list says why (#6482).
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

const WARNING =
  "MAC 02:00:00:00:00:01 is already reserved in this DHCP group (scope lab). " +
  "The address is stored as allocated.";

const ROW = {
  id: "a",
  subnet_id: "sub-1",
  address: "10.1.0.5",
  status: "allocated",
  role: null,
  hostname: "desk",
  fqdn: null,
  description: "",
  mac_address: "02:00:00:00:00:01",
  tags: {},
  custom_fields: {},
  created_at: "2026-10-22T00:00:00Z",
  modified_at: "2026-10-22T00:00:00Z",
};

const SUBNET = {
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

function show(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("an inline status edit whose reservation is refused (#6482)", () => {
  it("says why the status did not take", async () => {
    const sent = vi.fn();
    answers.authApi = {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    };
    answers.ipamApi = {
      listAddresses: () => Promise.resolve([ROW]),
      updateAddress: (...args) => {
        sent(...args);
        return Promise.resolve({
          ...ROW,
          dhcp_static_warning: WARNING,
          dhcp_static_changed: false,
        });
      },
    };
    answers.dhcpApi = { listScopesBySubnet: () => Promise.resolve([]) };
    show(<SubnetDetail subnet={SUBNET} onSubnetEdited={() => {}} />);

    fireEvent.doubleClick(await screen.findByText("allocated"));
    fireEvent.change(screen.getByRole("combobox", { name: "Status" }), {
      target: { value: "static_dhcp" },
    });

    expect(await screen.findByText(WARNING)).toBeTruthy();
    await waitFor(() =>
      expect(sent).toHaveBeenCalledWith("a", { status: "static_dhcp" }),
    );
  });
});
