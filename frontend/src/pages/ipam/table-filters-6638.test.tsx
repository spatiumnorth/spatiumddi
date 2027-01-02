/**
 * @vitest-environment jsdom
 *
 * The filters and the sort of a subnet's address table and of an IP space's
 * table go by what their columns show (#6638).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";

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

// Radix's context menu stalls jsdom; the tree rows need none of it here.
vi.mock("@/components/ui/context-menu", () => {
  const Pass = ({ children }: { children?: ReactNode }) => <>{children}</>;
  const Nothing = () => null;
  return {
    ContextMenu: Pass,
    ContextMenuTrigger: Pass,
    ContextMenuPortal: Pass,
    ContextMenuGroup: Pass,
    ContextMenuContent: Nothing,
    ContextMenuLabel: Nothing,
    ContextMenuSeparator: Nothing,
    ContextMenuItem: Nothing,
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { IPAMPage } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

const spaces = [{ id: "sp1", name: "first-space" }];
const subnet = (id: string, network: string, name: string, status: string) => ({
  id,
  space_id: "sp1",
  block_id: "b1",
  network,
  name,
  status,
  utilization_percent: 0,
  total_ips: 254,
  allocated_ips: 0,
});
const subnets = [
  subnet("s1", "10.0.0.0/24", "alpha", "active"),
  subnet("s2", "10.0.1.0/24", "", "quarantine"),
];
const block = {
  id: "b1",
  space_id: "sp1",
  parent_block_id: null,
  network: "10.0.0.0/22",
  name: "",
  utilization_percent: 0,
  total_ips: 1024,
  allocated_ips: 0,
};

const address = (
  id: string,
  ip: string,
  extra: Record<string, unknown> = {},
) => ({
  id,
  subnet_id: "s1",
  address: ip,
  status: "allocated",
  hostname: null,
  fqdn: null,
  mac_address: null,
  description: "",
  tags: {},
  alias_count: 0,
  ...extra,
});

const v4 = [
  address("a1", "10.0.0.10", {
    hostname: "web1",
    fqdn: "web1.example.test",
    mac_address: "02:16:c7:00:00:10",
    tags: { env: "prod" },
  }),
  address("a2", "10.0.0.200", { status: "deprecated" }),
];
const v6 = ["2001:db8::10", "2001:db8::100", "2001:db8::2"].map((ip, i) =>
  address(`v${i}`, ip),
);

async function openSubnet(rows = v4) {
  answers.authApi = {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  };
  answers.ipamApi = {
    listSpaces: () => Promise.resolve(spaces),
    listBlocks: () => Promise.resolve([block]),
    listSubnets: () => Promise.resolve(subnets),
    listAddresses: () => Promise.resolve(rows),
  };
  answers.dhcpApi = {
    listScopesBySubnet: () => Promise.resolve([{ id: "sc1" }]),
    listPools: () =>
      Promise.resolve([
        {
          id: "p1",
          name: "lab-pool",
          pool_type: "dynamic",
          start_ip: "10.0.0.100",
          end_ip: "10.0.0.250",
        },
      ]),
  };
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={["/ipam?subnet=s1"]}>
        <IPAMPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await row(rows[0].address);
}

const row = async (ip: string) =>
  (await screen.findAllByText(ip))[0].closest("tr") as HTMLElement;
const shown = (ip: string) => screen.queryByText(ip) !== null;
// The head's boxes, in column order.
const boxes = () => screen.getAllByPlaceholderText("Filter…");
const openFilters = () =>
  fireEvent.click(screen.getByTitle("Filter by address"));
const column = (title: string) => {
  const head = screen.getByTitle(title).closest("th") as HTMLElement;
  const index = [...head.parentElement!.children].indexOf(head);
  return head.closest("thead")!.rows[1].cells[index];
};
const type = (title: string, value: string) =>
  fireEvent.change(within(column(title)).getByRole("textbox"), {
    target: { value },
  });
const only = async (kept: string, gone: string) => {
  await waitFor(() => expect(shown(gone)).toBe(false));
  expect(shown(kept)).toBe(true);
};

describe("a subnet's address table (#6638)", () => {
  it("filters by the DHCP pool the column shows", async () => {
    await openSubnet();
    await screen.findByText("lab-pool");
    openFilters();
    type("Filter by DHCP Pool", "lab-po");
    await only("10.0.0.200", "10.0.0.10");
    type("Filter by DHCP Pool", "no-such-pool");
    await waitFor(() => expect(shown("10.0.0.200")).toBe(false));
  });

  it("tells an address with a reservation from one without (#6492)", async () => {
    await openSubnet([
      address("r1", "10.0.0.20", {
        status: "static_dhcp",
        static_assignment_id: "st-1",
      }),
      address("r2", "10.0.0.21", {
        status: "static_dhcp",
        static_assignment_id: null,
      }),
    ]);
    openFilters();
    type("Filter by DHCP Pool", "no reservation");
    await only("10.0.0.21", "10.0.0.20");
  });

  it("finds a host by the full name the column shows", async () => {
    await openSubnet();
    openFilters();
    type("Filter by hostname", "web1.example.test");
    await only("10.0.0.10", "10.0.0.200");
  });

  it.each(["^02:16:c7:..:..:10$", "^0216[0-9a-f]+10$", "^0216\\w+10$"])(
    "keeps the MAC expression %s as typed",
    async (expression) => {
      await openSubnet();
      openFilters();
      type("Filter by MAC", expression);
      fireEvent.click(within(column("Filter by MAC")).getByRole("button"));
      fireEvent.click(screen.getByText(/regex/i));
      await only("10.0.0.10", "10.0.0.200");
    },
  );

  it("offers the statuses that rows have", async () => {
    await openSubnet();
    openFilters();
    const select = within(column("Filter by status")).getByRole("combobox");
    fireEvent.change(select, { target: { value: "deprecated" } });
    await only("10.0.0.200", "10.0.0.10");
  });

  it("clears the tag chips with Clear all filters", async () => {
    await openSubnet();
    const tags = screen.getByPlaceholderText(/^Filter addresses by tag/);
    fireEvent.change(tags, { target: { value: "env:prod" } });
    fireEvent.keyDown(tags, { key: "Enter" });
    await only("10.0.0.10", "10.0.0.200");
    fireEvent.click(screen.getByTitle("Clear all filters"));
    await screen.findByText("10.0.0.200");
  });

  it("sorts IPv6 by address, not by text", async () => {
    await openSubnet(v6);
    fireEvent.click(screen.getByRole("button", { name: /^address/i }));
    const order = () =>
      screen
        .getAllByText(/^2001:db8::/)
        .map((el) => el.textContent)
        .filter((t, i, all) => all.indexOf(t) === i);
    await waitFor(() =>
      expect(order()).toEqual(["2001:db8::2", "2001:db8::10", "2001:db8::100"]),
    );
  });
});

describe("an IP space's table (#6638)", () => {
  const openSpace = async () => {
    await openSubnet();
    fireEvent.click(screen.getAllByText("first-space")[0]);
    await screen.findByRole("checkbox", { name: "Select 10.0.1.0/24" });
    fireEvent.click(screen.getByTitle("Filter by Name"));
  };
  const listed = (cidr: string) =>
    screen.queryByRole("checkbox", { name: `Select ${cidr}` }) !== null;

  it("does not pass a row without a name through the Name filter", async () => {
    await openSpace();
    fireEvent.change(boxes()[1], { target: { value: "alpha" } });
    expect(listed("10.0.0.0/24")).toBe(true);
    expect(listed("10.0.1.0/24")).toBe(false);
  });

  it("offers quarantine", async () => {
    await openSpace();
    fireEvent.change(within(column("Filter by Status")).getByRole("combobox"), {
      target: { value: "quarantine" },
    });
    expect(listed("10.0.1.0/24")).toBe(true);
    expect(listed("10.0.0.0/24")).toBe(false);
  });
});
