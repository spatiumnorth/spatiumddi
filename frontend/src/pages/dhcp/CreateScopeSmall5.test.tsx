/**
 * @vitest-environment jsdom
 *
 * New DHCP Scope: no half-made scope without a word (#6750, #6758), and the
 * console says what a PXE profile really sends (#6547, #6554).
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

const getSubnet = vi.fn();
const getSettings = vi.fn<() => Promise<unknown>>();
const createScope = vi.fn();
const listPxeProfiles = vi.fn();

vi.mock("@/lib/api", () => ({
  dhcpApi: {
    listGroups: () => Promise.resolve([]),
    listOptionCodes: () => Promise.resolve([]),
    listOptionTemplates: () => Promise.resolve([]),
    listPxeProfiles: () => listPxeProfiles(),
    createScope: (...a: unknown[]) => createScope(...a),
  },
  ipamApi: {
    getSubnet: (id: string) => getSubnet(id),
    listSubnets: () => Promise.resolve([]),
    getEffectiveSubnetDhcp: () =>
      Promise.resolve({
        dhcp_server_group_id: "g1",
        inherited_from_block_id: null,
        inherited_from_space: false,
      }),
  },
  settingsApi: { get: () => getSettings() },
}));
vi.mock("./windowsFailover", () => ({
  GROUP_FAILOVER_QUERY_KEY: "dhcp-group-failover",
  useGroupFailover: () => ({ data: undefined }),
}));

const SUBNET = {
  id: "sub-a",
  network: "10.20.21.0/24",
  gateway: "10.20.21.1",
  name: "staff",
};
const PROFILE = {
  id: "p1",
  name: "boot",
  enabled: true,
  next_server: "tftp.example.net",
  matches: [{ id: "m1", priority: 1, boot_filename: "ipxe.efi" }],
};

const { CreateScopeModal } = await import("./CreateScopeModal");

function open() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <CreateScopeModal subnetId="sub-a" onClose={() => {}} />
    </QueryClientProvider>,
  );
}

function control(label: string): HTMLInputElement {
  return screen.getByText(label, { selector: "label" })
    .nextElementSibling as HTMLInputElement;
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("New DHCP Scope before and without its pre-fill (#6750)", () => {
  it("does not save while the defaults are still being read", async () => {
    getSubnet.mockReturnValue(new Promise(() => {}));
    getSettings.mockReturnValue(new Promise(() => {}));
    listPxeProfiles.mockResolvedValue([]);
    open();
    await screen.findByText(/Reading the subnet and the defaults/);
    fireEvent.submit(document.querySelector("form")!);
    expect(createScope).not.toHaveBeenCalled();
  });

  it("says what is not filled in when a read fails", async () => {
    getSubnet.mockRejectedValue(new Error("boom"));
    getSettings.mockRejectedValue(new Error("boom"));
    listPxeProfiles.mockResolvedValue([]);
    open();
    expect(await screen.findByText(/Couldn't read the subnet/)).toBeTruthy();
    expect(
      screen.getByText(/defaults from Settings .* are not filled in/),
    ).toBeTruthy();
  });
});

describe("New DHCP Scope with a PXE profile", () => {
  it("warns about option 67 and an unsent host name", async () => {
    getSubnet.mockResolvedValue(SUBNET);
    getSettings.mockResolvedValue({});
    listPxeProfiles.mockResolvedValue([PROFILE]);
    open();
    await waitFor(() => expect(control("End IP").value).toBe("10.20.21.254"));
    const select = await screen.findByLabelText("PXE profile");
    await screen.findByRole("option", { name: /boot/ });
    fireEvent.change(select, { target: { value: "p1" } });
    expect(screen.getByText(/not sent: not an IPv4 address/)).toBeTruthy();
    expect(screen.queryByText(/also has a Bootfile Name/)).toBeNull();
    fireEvent.change(control("Bootfile Name (option 67)"), {
      target: { value: "snponly.efi" },
    });
    fireEvent.blur(control("Bootfile Name (option 67)"));
    expect(screen.getByRole("alert").textContent).toContain(
      "also has a Bootfile Name (option 67), snponly.efi",
    );
  });
});
