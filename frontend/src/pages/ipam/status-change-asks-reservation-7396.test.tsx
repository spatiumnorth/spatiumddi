/**
 * @vitest-environment jsdom
 *
 * A change of status that deletes a DHCP reservation says so before it saves:
 * the status badge of the address table asks, and Bulk edit says how many of
 * the selected addresses have one (#7396).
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

const { BulkEditAddressesModal, SubnetDetail } = await import("./IPAMPage");
const { AddressImportModal } = await import("./ImportExportModals");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

const ROW = {
  id: "a",
  subnet_id: "sub-1",
  address: "10.1.0.5",
  status: "static_dhcp",
  role: null,
  hostname: "printer",
  fqdn: null,
  description: "",
  mac_address: "02:00:00:00:00:01",
  static_assignment_id: "st-1",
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

function table(row: Record<string, unknown>) {
  const sent = vi.fn();
  answers.authApi = {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  };
  answers.ipamApi = {
    listAddresses: () => Promise.resolve([row]),
    updateAddress: (...args) => {
      sent(...args);
      return Promise.resolve(row);
    },
  };
  answers.dhcpApi = { listScopesBySubnet: () => Promise.resolve([]) };
  show(<SubnetDetail subnet={SUBNET} onSubnetEdited={() => {}} />);
  return sent;
}

async function pickStatus(badge: string, value: string) {
  fireEvent.doubleClick(await screen.findByText(badge));
  fireEvent.change(screen.getByRole("combobox", { name: "Status" }), {
    target: { value },
  });
}

describe("the status badge of an address with a reservation (#7396)", () => {
  it("asks first and saves only on confirm", async () => {
    const sent = table(ROW);

    await pickStatus("static_dhcp", "allocated");

    expect(
      await screen.findByText(/has a DHCP reservation.*deletes it/),
    ).toBeTruthy();
    expect(sent).not.toHaveBeenCalled();
    fireEvent.click(
      screen.getByRole("button", { name: "Change status and delete" }),
    );
    await waitFor(() =>
      expect(sent).toHaveBeenCalledWith("a", { status: "allocated" }),
    );
  });

  it("saves nothing on cancel", async () => {
    const sent = table(ROW);

    await pickStatus("static_dhcp", "allocated");
    fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));

    expect(screen.queryByText(/has a DHCP reservation/)).toBeNull();
    expect(sent).not.toHaveBeenCalled();
  });

  it("shows a refused change in the open dialog", async () => {
    table(ROW);
    answers.ipamApi.updateAddress = () => Promise.reject(new Error("refused"));

    await pickStatus("static_dhcp", "allocated");
    const confirm = await screen.findByRole("button", {
      name: "Change status and delete",
    });
    fireEvent.click(confirm);

    await waitFor(() =>
      expect(screen.getByRole("dialog").textContent).toContain("refused"),
    );
  });

  it("saves at once where there is no reservation", async () => {
    const sent = table({
      ...ROW,
      status: "allocated",
      static_assignment_id: null,
    });

    await pickStatus("allocated", "reserved");

    await waitFor(() =>
      expect(sent).toHaveBeenCalledWith("a", { status: "reserved" }),
    );
  });
});

describe("Bulk edit of the status (#7396)", () => {
  it("says how many reservations the change deletes", async () => {
    answers.authApi = {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    };
    show(
      <BulkEditAddressesModal
        ipIds={["a", "b", "c", "d"]}
        reservationCount={3}
        onClose={() => {}}
        onDone={() => {}}
      />,
    );
    const said = /3 of the 4 addresses have a DHCP reservation/;
    expect(screen.queryByText(said)).toBeNull();

    fireEvent.click(screen.getByRole("checkbox", { name: "Status" }));
    expect(screen.getByText(said)).toBeTruthy();

    fireEvent.change(screen.getByRole("combobox", { name: "New status" }), {
      target: { value: "static_dhcp" },
    });
    expect(screen.queryByText(said)).toBeNull();
  });

  it("counts them from the selected rows of the table", async () => {
    table(ROW);
    await screen.findByText("static_dhcp");
    fireEvent.click(
      screen.getByRole("checkbox", { name: /Select 10\.1\.0\.5/ }),
    );
    fireEvent.click(screen.getByRole("button", { name: /Bulk edit/i }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Status" }));

    expect(
      screen.getByText(/1 of the 1 address has a DHCP reservation/),
    ).toBeTruthy();
  });
});

describe("the preview of an address import (#7396)", () => {
  it("marks the rows whose reservation the import deletes", async () => {
    const said =
      "Deletes the DHCP reservation of 10.1.0.5: the file sets the status to 'allocated'.";
    answers.ipamIoApi = {
      previewAddresses: () =>
        Promise.resolve({
          summary: { creates: 0, updates: 1, conflicts: 0, errors: 0 },
          creates: [],
          updates: [
            {
              kind: "address",
              action: "update",
              network: "10.1.0.5",
              name: "printer",
              details: { dhcp_static_removes: said },
            },
          ],
          conflicts: [],
          errors: [],
        }),
    };
    show(
      <AddressImportModal
        subnet={SUBNET}
        onClose={() => {}}
        onCommitted={() => {}}
      />,
    );
    fireEvent.change(document.querySelector('input[type="file"]')!, {
      target: { files: [new File(["address\n"], "a.csv")] },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));

    expect(await screen.findByText(said)).toBeTruthy();
    expect(
      screen.getByText(/This import deletes 1 DHCP reservation\./),
    ).toBeTruthy();
  });
});
