/**
 * @vitest-environment jsdom
 *
 * #6434: the multicast and BACnet number boxes refuse text that is no number
 * instead of sending it as blank.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const createPort = vi.fn();
const updateGroup = vi.fn();
const updateDevice = vi.fn();

const group = {
  id: "g1",
  space_id: "s1",
  address: "239.1.1.1",
  name: "cam",
  application: "",
  description: "",
  rtp_payload_type: 96,
  bandwidth_mbps_estimate: null,
  customer_id: null,
  domain_id: null,
};

const device = {
  id: "d1",
  ip_address_id: "ip1",
  address: "10.0.0.9",
  device_instance: 1001,
  vendor_id: 5,
  vendor_name: "",
  vendor_label: "",
  device_name: "ahu",
  model_name: "",
  firmware_rev: "",
  location: "",
  max_apdu: 1476,
  segmentation_supported: null,
  network_number: null,
  udp_port: 47808,
  is_bbmd: false,
  is_foreign_device: false,
  seen_via: "manual",
  notes: "",
  subnet_id: null,
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    multicastApi: {
      ...actual.multicastApi,
      listDomains: () => Promise.resolve([]),
      listPorts: () => Promise.resolve([]),
      createPort,
      update: updateGroup,
    },
    customersApi: {
      ...actual.customersApi,
      list: () => Promise.resolve({ items: [] }),
    },
    ipamApi: {
      ...actual.ipamApi,
      listSubnets: () => Promise.resolve([]),
    },
    bacnetApi: {
      ...actual.bacnetApi,
      listDevices: () => Promise.resolve({ items: [device], total: 1 }),
      listBbmds: () => Promise.resolve([]),
      updateDevice,
    },
  };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));
vi.mock("@/hooks/useOwnershipModules", () => ({
  useOwnershipModules: () => ({ customer: false, site: false }),
}));
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

const { MulticastGroupModal, PortsTab } = await import("./MulticastGroupsPage");
const { BACnetDevicesPage } = await import("./BACnetDevicesPage");

function mount(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  createPort.mockReset().mockResolvedValue({});
  updateGroup.mockReset().mockResolvedValue({});
  updateDevice.mockReset().mockResolvedValue({});
});
afterEach(cleanup);

describe("#6434 multicast", () => {
  it("refuses an SDP line as the payload type, keeping the stored one", async () => {
    mount(
      <MulticastGroupModal
        existing={group as never}
        spaces={[]}
        onClose={() => {}}
      />,
    );
    fireEvent.change(screen.getByLabelText("RTP payload type (0-127)"), {
      target: { value: "96 L24/48000" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Save/ }));
    expect(
      await screen.findByText(
        "RTP payload type must be a whole number from 0 to 127.",
      ),
    ).toBeTruthy();
    expect(updateGroup).not.toHaveBeenCalled();
  });

  it("refuses a range typed into the end port", async () => {
    mount(<PortsTab groupId="g1" />);
    fireEvent.change(screen.getByPlaceholderText("Port"), {
      target: { value: "5004" },
    });
    fireEvent.change(screen.getByPlaceholderText("End (opt)"), {
      target: { value: "5004-5005" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(
      await screen.findByText(
        "End port must be a whole number from 0 to 65535.",
      ),
    ).toBeTruthy();
    expect(createPort).not.toHaveBeenCalled();
  });
});

describe("#6434 BACnet device", () => {
  it.each([
    ["e.g. 5", "Vendor ID must be a whole number from 0 to 65535."],
    ["e.g. 1476", "Max APDU must be a whole number from 50 to 65535."],
    [
      "1 – 65534",
      "BACnet network number must be a whole number from 1 to 65534.",
    ],
  ])("refuses the box '%s' typed as 9k", async (box, sentence) => {
    mount(<BACnetDevicesPage />);
    fireEvent.click(await screen.findByTitle(/edit/i));
    fireEvent.change(await screen.findByPlaceholderText(box), {
      target: { value: "9k" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Save/ }));
    await waitFor(() => expect(screen.getByText(sentence)).toBeTruthy());
    expect(updateDevice).not.toHaveBeenCalled();
  });
});
