/**
 * @vitest-environment jsdom
 *
 * What DNS Zone "None" does, as the dialogs show and send it: aliases wait
 * for a zone (#6880), and no extra zone goes with it (#6879).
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
import type { ReactNode } from "react";
import type { DNSZone, IPAddress } from "@/lib/api";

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
                    (answers[name]?.[method as string] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { AddAddressModal, EditAddressModal, BulkEditAddressesModal } =
  await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const k of Object.keys(answers)) delete answers[k];
});

function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

const zones = [
  { id: "z-own", group_id: "g1", name: "own.test.", kind: "forward" },
  { id: "z-out", group_id: "g1", name: "out.test.", kind: "forward" },
] as DNSZone[];

function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

function stubs() {
  answer("authApi", "myPermissions", () =>
    Promise.resolve({ is_superadmin: true, grants: [] }),
  );
  answer("dnsApi", "listZones", () => Promise.resolve(zones));
  answer("dnsApi", "listGroups", () => Promise.resolve([]));
  answer("dnsApi", "listViews", () => Promise.resolve([]));
  answer("customFieldsApi", "list", () => Promise.resolve([]));
  answer("ipamApi", "getEffectiveSubnetDns", () =>
    Promise.resolve({
      dns_group_ids: ["g1"],
      dns_zone_id: "z-own",
      dns_additional_zone_ids: ["z-out"],
    }),
  );
}

const zoneSelect = async () => {
  const option = await screen.findByRole("option", { name: /None \(/ });
  return option.closest("select") as HTMLSelectElement;
};

const address = {
  id: "ip-1",
  subnet_id: "sub-1",
  address: "10.0.0.5",
  hostname: "web",
  status: "allocated",
  description: "",
  forward_zone_id: "z-own",
  tags: {},
  custom_fields: {},
} as unknown as IPAddress;

describe('DNS Zone "None" in the IPAM dialogs', () => {
  it("Allocate IP offers and sends no extra zone beside None (#6879)", async () => {
    stubs();
    const create = vi.fn((..._a: unknown[]) => new Promise(() => {}));
    answer("ipamApi", "nextAddress", create);
    answer("ipamApi", "getSubnet", () =>
      Promise.resolve({ id: "sub-1", dns_split_horizon: true }),
    );
    answer("ipamApi", "previewNextIp", () =>
      Promise.resolve({ address: "10.0.0.2", strategy: "sequential" }),
    );
    open(<AddAddressModal subnetId="sub-1" onClose={() => {}} />);
    fireEvent.change(screen.getByPlaceholderText("Required"), {
      target: { value: "web" },
    });
    fireEvent.click(await screen.findByRole("checkbox", { name: "out.test" }));

    fireEvent.change(await zoneSelect(), { target: { value: "" } });

    expect(screen.queryByRole("checkbox", { name: "out.test" })).toBeNull();
    expect(screen.getByText(/Not available with DNS Zone None/)).toBeTruthy();
    const button = screen.getByRole("button", {
      name: "Allocate",
    }) as HTMLButtonElement;
    await waitFor(() => expect(button.disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0][1]).toMatchObject({ dns_zone_id: "" });
    expect(
      (create.mock.calls[0][1] as { extra_zone_ids?: string[] }).extra_zone_ids,
    ).toBeUndefined();
  });

  it("Edit address says aliases wait, and Save re-reads them (#6880)", async () => {
    stubs();
    const listAliases = vi.fn(() => Promise.resolve([]));
    answer("ipamApi", "listAliases", listAliases);
    answer("ipamApi", "getAddress", () => Promise.resolve(address));
    answer("ipamApi", "updateAddress", () => Promise.resolve(address));
    open(<EditAddressModal address={address} onClose={() => {}} />);
    await screen.findByText(/or its DNS Zone is None/);
    await waitFor(() => expect(listAliases).toHaveBeenCalledTimes(1));

    const select = await zoneSelect();
    await waitFor(() => expect(select.value).toBe("z-own"));
    fireEvent.change(select, { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() => expect(listAliases).toHaveBeenCalledTimes(2));
  });

  it("Edit address says an alias added out of DNS is waiting (#6880)", async () => {
    stubs();
    answer("ipamApi", "listAliases", () => Promise.resolve([]));
    answer("ipamApi", "getAddress", () => Promise.resolve(address));
    answer("ipamApi", "addAlias", () =>
      Promise.resolve({ fqdn: "www.own.test", waiting: true }),
    );
    open(
      <EditAddressModal
        address={{ ...address, forward_zone_id: null }}
        onClose={() => {}}
      />,
    );
    const name = await screen.findByPlaceholderText(/alias name/);
    fireEvent.change(name, { target: { value: "www" } });
    const add = screen.getByRole("button", {
      name: "Add",
    }) as HTMLButtonElement;
    await waitFor(() => expect(add.disabled).toBe(false));
    fireEvent.click(add);

    await screen.findByText(/www\.own\.test is saved, and is published once/);
  });

  it("Edit address lists a waiting alias and can remove it (#6880)", async () => {
    stubs();
    const listAliases = vi.fn(() =>
      Promise.resolve([
        {
          id: "al-1",
          name: "www",
          record_type: "CNAME",
          value: "web.own.test.",
          zone_id: "z-own",
          fqdn: "www.own.test",
          waiting: true,
        },
      ]),
    );
    const deleteAlias = vi.fn(() => Promise.resolve());
    answer("ipamApi", "listAliases", listAliases);
    answer("ipamApi", "deleteAlias", deleteAlias);
    answer("ipamApi", "getAddress", () => Promise.resolve(address));
    open(
      <EditAddressModal
        address={{ ...address, forward_zone_id: null }}
        onClose={() => {}}
      />,
    );

    await screen.findByText("waiting for a DNS zone");
    expect(listAliases).toHaveBeenCalledWith("ip-1", true);
    expect(screen.queryByText(/web\.own\.test\./)).toBeNull();
    fireEvent.click(screen.getByTitle("Delete alias"));

    await waitFor(() =>
      expect(deleteAlias).toHaveBeenCalledWith("ip-1", "al-1"),
    );
  });

  it("Bulk edit says what None does to aliases (#6880)", async () => {
    stubs();
    open(
      <BulkEditAddressesModal
        ipIds={["ip-1"]}
        subnetId="sub-1"
        onClose={() => {}}
        onDone={() => {}}
      />,
    );
    fireEvent.click(await screen.findByRole("checkbox", { name: "DNS Zone" }));
    expect(
      screen.getByText(/aliases are withdrawn and come\s+back/),
    ).toBeTruthy();
  });
});

describe("Edit address on a subnet with one zone (#6911)", () => {
  const oneZone = (row: IPAddress) => {
    stubs();
    answer("ipamApi", "getAddress", () => Promise.resolve(row));
    answer("ipamApi", "listAliases", () => Promise.resolve([]));
    answer("dnsApi", "listZones", () => Promise.resolve([zones[0]]));
    answer("ipamApi", "getEffectiveSubnetDns", () =>
      Promise.resolve({
        dns_group_ids: ["g1"],
        dns_zone_id: "z-own",
        dns_additional_zone_ids: [],
      }),
    );
    const update = vi.fn((..._a: unknown[]) => new Promise(() => {}));
    answer("ipamApi", "updateAddress", update);
    return update;
  };
  const save = () =>
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

  it("says an unpublished address has no record, and can publish it", async () => {
    const row = { ...address, forward_zone_id: null } as IPAddress;
    const update = oneZone(row);
    open(<EditAddressModal address={row} onClose={() => {}} />);
    const select = await zoneSelect();
    expect(select.value).toBe("");
    expect(select.selectedOptions[0].textContent).toContain(
      "None (no DNS record)",
    );
    fireEvent.change(select, { target: { value: "z-own" } });
    save();
    await waitFor(() => expect(update).toHaveBeenCalled());
    expect(update.mock.calls[0][1]).toMatchObject({ dns_zone_id: "z-own" });
  });

  it("opens a published address on its zone, and can withdraw it", async () => {
    const update = oneZone(address);
    open(<EditAddressModal address={address} onClose={() => {}} />);
    const select = await zoneSelect();
    await waitFor(() => expect(select.value).toBe("z-own"));
    fireEvent.change(select, { target: { value: "" } });
    save();
    await waitFor(() => expect(update).toHaveBeenCalled());
    expect(update.mock.calls[0][1]).toMatchObject({ dns_zone_id: null });
  });
});
