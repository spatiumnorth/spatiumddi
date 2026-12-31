/**
 * @vitest-environment jsdom
 *
 * #6553: the Leases tab's subnet filter compared a subnet's id with a lease's
 * scope id, so it emptied the list; a list that could not be read said
 * "No leases.".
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

const getLeases = vi.fn();
const listHistory = vi.fn();
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: {
      ...actual.ipamApi,
      listSubnets: () =>
        Promise.resolve([{ id: "sub1", network: "10.0.1.0/24" }]),
    },
    dhcpApi: {
      ...actual.dhcpApi,
      getLeases: (...a: unknown[]) => getLeases(...a),
    },
    dhcpLeaseHistoryApi: {
      ...actual.dhcpLeaseHistoryApi,
      list: (...a: unknown[]) => listHistory(...a),
    },
  };
});
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({ can: () => true, isSuperadmin: false }),
  };
});

const { LeasesTab, LeaseHistoryTab } = await import("./DHCPPage");
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function mount() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <LeasesTab server={{ id: "s1" } as never} />
    </QueryClientProvider>,
  );
}

const lease = {
  id: "l1",
  scope_id: "scope1",
  ip_address: "10.0.1.9",
  mac_address: "02:00:00:00:00:09",
  duid: null,
  iaid: null,
  hostname: "h9",
  state: "active",
  expires_at: null,
  last_seen_at: null,
};

describe("DHCP server Leases tab (#6553)", () => {
  it("asks the server for the chosen subnet's leases and lists them", async () => {
    getLeases.mockResolvedValue({ items: [lease], total: 1 });
    mount();
    await screen.findByText("10.0.1.9");
    const select = (
      await screen.findByRole("option", { name: "10.0.1.0/24" })
    ).closest("select")!;
    fireEvent.change(select, { target: { value: "sub1" } });
    await waitFor(() =>
      expect(getLeases).toHaveBeenLastCalledWith("s1", {
        page: 1,
        page_size: 100,
        subnet_id: "sub1",
      }),
    );
    expect(await screen.findByText("10.0.1.9")).toBeTruthy();
    expect(screen.queryByText(/page filtered/)).toBeNull();
  });

  it("keeps a chosen device class listed for a subnet with no lease of it", async () => {
    getLeases.mockImplementation((_id: string, p: { subnet_id?: string }) =>
      Promise.resolve(
        p.subnet_id
          ? { items: [], total: 0 }
          : { items: [{ ...lease, device_class: "Phone" }], total: 1 },
      ),
    );
    mount();
    const byClass = (
      await screen.findByRole("option", { name: "Phone" })
    ).closest("select")!;
    fireEvent.change(byClass, { target: { value: "Phone" } });
    const subnet = screen
      .getByRole("option", { name: "10.0.1.0/24" })
      .closest("select")!;
    fireEvent.change(subnet, { target: { value: "sub1" } });
    expect(await screen.findByText("No leases.")).toBeTruthy();
    expect(byClass.isConnected).toBe(true);
    expect(byClass.value).toBe("Phone");
  });

  it("says a failed read failed, and reads again on Try again", async () => {
    getLeases.mockRejectedValueOnce(new Error("boom"));
    getLeases.mockResolvedValue({ items: [lease], total: 1 });
    mount();
    expect(await screen.findByText(/Couldn't load leases/)).toBeTruthy();
    expect(screen.queryByText("No leases.")).toBeNull();
    expect(screen.queryByText(/0 leases/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("10.0.1.9")).toBeTruthy();
  });

  it("says so too when the lease history cannot be read", async () => {
    listHistory.mockRejectedValue(new Error("boom"));
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <LeaseHistoryTab server={{ id: "s1" } as never} />
      </QueryClientProvider>,
    );
    expect(
      await screen.findByText(/Couldn't load the lease history/),
    ).toBeTruthy();
    expect(screen.queryByText("No history entries match.")).toBeNull();
  });
});
