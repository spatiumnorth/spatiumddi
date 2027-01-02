/**
 * @vitest-environment jsdom
 *
 * The reason of a refused inline edit or Restore is not shown above the next
 * subnet's addresses (#6876).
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
import type { Subnet } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

// Anything a test does not answer stays pending.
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
  sessionStorage.clear();
});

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

const subnet = (id: string, network: string) =>
  ({
    id,
    space_id: "sp-1",
    block_id: "blk-1",
    network,
    name: id,
    total_ips: 254,
    allocated_ips: 1,
    utilization_percent: 1,
    dns_group_ids: [],
  }) as unknown as Subnet;
const ONE = subnet("sub-1", "10.1.0.0/24");
const TWO = subnet("sub-2", "10.2.0.0/24");

const refusal = (detail: string) => ({
  response: { status: 422, data: { detail } },
});

function show(row: object, updateAddress: Answer) {
  answers.authApi = {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  };
  answers.ipamApi = {
    listAddresses: (id) => Promise.resolve(id === "sub-1" ? [row] : []),
    updateAddress,
  };
  answers.dhcpApi = { listScopesBySubnet: () => Promise.resolve([]) };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const page = (s: Subnet) => (
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <SubnetDetail subnet={s} onSubnetEdited={() => {}} />
      </MemoryRouter>
    </QueryClientProvider>
  );
  const view = render(page(ONE));
  return (s: Subnet) => view.rerender(page(s));
}

async function editStatus() {
  fireEvent.doubleClick(await screen.findByText("allocated"));
  fireEvent.change(screen.getByRole("combobox", { name: "Status" }), {
    target: { value: "static_dhcp" },
  });
}

describe("a refusal in one subnet's address list (#6876)", () => {
  it("is not left over the next subnet after an edit", async () => {
    const open = show(ROW, () => Promise.reject(refusal("MAC is required")));
    await editStatus();
    expect(await screen.findByText("MAC is required")).toBeTruthy();
    open(TWO);
    expect(screen.queryByText("MAC is required")).toBeNull();
    open(ONE);
    expect(screen.queryByText("MAC is required")).toBeNull();
  });

  it("is kept for its own subnet when it answers after the switch", async () => {
    let refuse: () => void = () => {};
    const open = show(
      ROW,
      () =>
        new Promise((_resolve, reject) => {
          refuse = () => reject(refusal("MAC is required"));
        }),
    );
    const sent = () => refuse;
    const before = sent();
    await editStatus();
    await waitFor(() => expect(sent()).not.toBe(before));
    open(TWO);
    await act(async () => refuse());
    expect(screen.queryByText("MAC is required")).toBeNull();
    open(ONE);
    expect(await screen.findByText("MAC is required")).toBeTruthy();
  });

  it("is not left over the next subnet after a Restore", async () => {
    const open = show({ ...ROW, status: "orphan" }, () =>
      Promise.reject(refusal("an A record is in the way")),
    );
    fireEvent.click((await screen.findAllByLabelText(/^Restore/))[0]);
    expect(await screen.findByText("an A record is in the way")).toBeTruthy();
    open(TWO);
    expect(screen.queryByText("an A record is in the way")).toBeNull();
  });
});
