/**
 * @vitest-environment jsdom
 *
 * #6433: the Database replication card, an appliance's Network interfaces
 * section and the vendor preset panel say a failed read, with a retry, instead
 * of drawing a default or nothing.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const getSync = vi.fn();
const getNetif = vi.fn();
const listPresets = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    applianceApprovalApi: {
      ...actual.applianceApprovalApi,
      getPostgresSynchronous: getSync,
    },
    applianceApi: { ...actual.applianceApi, getNetworkInterfaces: getNetif },
    dhcpApi: { ...actual.dhcpApi, listVendorPresets: listPresets },
  };
});
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({
    can: () => true,
    isSuperadmin: true,
    isLoading: false,
  }),
}));

const { DatabaseReplicationCard } =
  await import("./appliance/DatabaseReplicationCard");
const { ApplianceNetworkInterfacesSection } =
  await import("./appliance/NetworkInterfacesSection");
const { VendorPresetPicker } = await import("./dhcp/VendorPresetPicker");

function mount(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
  return qc;
}

const failure = Object.assign(new Error("Network Error"), {});
const synced = {
  enabled: true,
  method: "any",
  number: 1,
  data_durability: "required",
  instances: 3,
};

beforeEach(() => {
  getSync.mockReset().mockRejectedValue(failure);
  getNetif.mockReset().mockRejectedValue(failure);
  listPresets.mockReset().mockRejectedValue(failure);
});
afterEach(cleanup);

describe("#6433 Database replication card", () => {
  it("names no setting and no cluster size, and retries", async () => {
    mount(<DatabaseReplicationCard />);
    await screen.findByText(/Couldn't load the replication settings/);
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByText(/this cluster has/)).toBeNull();

    getSync.mockResolvedValue(synced);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    const box = (await screen.findByRole("checkbox")) as HTMLInputElement;
    expect(box.checked).toBe(true);
  });

  it("keeps the last answer when a later read fails", async () => {
    getSync.mockResolvedValueOnce(synced);
    const qc = mount(<DatabaseReplicationCard />);
    await screen.findByRole("checkbox");
    await qc.refetchQueries();
    expect(getSync).toHaveBeenCalledTimes(2);
    expect(screen.getByRole("checkbox")).toBeTruthy();
    expect(screen.queryByText(/Couldn't load/)).toBeNull();
  });
});

describe("#6433 Network interfaces section", () => {
  it("keeps its heading, says so, and keeps saying so while it re-asks", async () => {
    const qc = mount(<ApplianceNetworkInterfacesSection applianceId="a1" />);
    await screen.findByText(/Couldn't load the network interfaces/);
    expect(screen.getByText("Network interfaces")).toBeTruthy();

    getNetif.mockReturnValue(new Promise(() => {}));
    void qc.refetchQueries();
    await Promise.resolve();
    expect(
      screen.getByText(/Couldn't load the network interfaces/),
    ).toBeTruthy();
    expect(screen.getByRole("button", { name: "Try again" })).toBeTruthy();
  });

  it("offers no retry on a refusal", async () => {
    getNetif.mockRejectedValue({ response: { status: 403, data: {} } });
    mount(<ApplianceNetworkInterfacesSection applianceId="a1" />);
    await screen.findByText(/don't have permission to see the network/);
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
  });
});

describe("#6433 vendor presets", () => {
  it("says the presets could not be read instead of an empty Vendor list", async () => {
    mount(<VendorPresetPicker onApply={() => {}} />);
    fireEvent.click(screen.getByText(/Add vendor preset/));
    await screen.findByText(/Couldn't load the vendor presets/);
    expect(screen.queryByRole("combobox")).toBeNull();

    listPresets.mockResolvedValue([]);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("combobox")).toBeTruthy();
  });
});
