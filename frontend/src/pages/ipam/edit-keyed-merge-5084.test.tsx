/**
 * @vitest-environment jsdom
 *
 * #5084 — an IPAM edit dialog's Save keeps a custom field, tag or address-set
 * member another client changed after the dialog opened, when the operator
 * changed a different one. The API replaces the whole map (or list) it is
 * sent, so each test opens the real dialog on the row as stored, lets
 * "another client" change the stored row, makes the operator's edit, and
 * holds what the Save SENDS against both changes.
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
import type { CustomField, Subnet } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
/** Per API object, the calls a test answers. Anything else stays pending. */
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
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const {
  AddressSetModal,
  EditAddressModal,
  EditBlockModal,
  EditSpaceModal,
  EditSubnetModal,
} = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

/** A spy that resolves with ``value`` and records what it was sent. */
function sink(value: unknown = {}) {
  return vi.fn((..._args: unknown[]) => Promise.resolve(value));
}

function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

async function press(name: string) {
  const button = screen.getByRole("button", { name }) as HTMLButtonElement;
  await waitFor(() => expect(button.disabled).toBe(false));
  fireEvent.click(button);
}

/** The control a `<Field label>` wraps (the label has no `htmlFor`). */
async function findControl(label: string): Promise<HTMLInputElement> {
  return (await screen.findByText(label, { selector: "label" }))
    .nextElementSibling as HTMLInputElement;
}

async function edit(shown: string, value: string) {
  fireEvent.change(await screen.findByDisplayValue(shown), {
    target: { value },
  });
}

function text(resource_type: string, name: string): CustomField {
  return {
    id: `cf-${name}`,
    resource_type,
    name,
    label: `Field ${name.toUpperCase()}`,
    field_type: "text",
    options: null,
    is_required: false,
    is_searchable: false,
    default_value: null,
    display_order: 0,
    description: "",
  } as CustomField;
}

/**
 * A row the API stores: ``get`` answers what is stored at that moment, so a
 * change ``other`` makes after the dialog opened is what a Save re-reads.
 */
function stored<T extends object>(initial: T) {
  let row = initial;
  return {
    get: () => Promise.resolve(row),
    other: (patch: Partial<T>) => {
      row = { ...row, ...patch };
    },
  };
}

const subnet = {
  id: "sub-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "10.1.0.0/24",
  name: "named",
  description: "",
  vlan_id: null,
  vxlan_id: null,
  gateway: null,
  status: "active",
  tags: {},
  custom_fields: {},
  utilization_percent: 0,
  allocated_ips: 0,
  total_ips: 254,
} as unknown as Subnet;

const block = {
  id: "b-1",
  space_id: "sp-1",
  parent_block_id: null,
  network: "10.98.0.0/16",
  name: "core",
  description: "",
  tags: {},
  custom_fields: {},
};

describe("Edit Subnet keeps another client's change (#5084)", () => {
  it("to a custom field the Save did not change", async () => {
    answer("customFieldsApi", "list", () =>
      Promise.resolve([text("subnet", "a"), text("subnet", "b")]),
    );
    const row = stored({
      ...subnet,
      custom_fields: { a: "a-first", b: "b-first" },
    });
    answer("ipamApi", "getSubnet", row.get);
    const updateSubnet = sink(subnet);
    answer("ipamApi", "updateSubnet", updateSubnet);
    open(<EditSubnetModal subnet={subnet} onClose={() => {}} />);

    await screen.findByDisplayValue("b-first");
    row.other({ custom_fields: { a: "a-first", b: "b-second" } });
    await edit("a-first", "a-second");
    await press("Save");

    await waitFor(() => expect(updateSubnet).toHaveBeenCalledTimes(1));
    expect(updateSubnet.mock.calls[0][1]).toEqual({
      custom_fields: { a: "a-second", b: "b-second" },
    });
  });

  it("to a tag the Save did not change", async () => {
    answer("customFieldsApi", "list", () => Promise.resolve([]));
    const row = stored({ ...subnet, tags: { ta: "one", tb: "two" } });
    answer("ipamApi", "getSubnet", row.get);
    const updateSubnet = sink(subnet);
    answer("ipamApi", "updateSubnet", updateSubnet);
    open(<EditSubnetModal subnet={subnet} onClose={() => {}} />);

    await screen.findByDisplayValue("two");
    row.other({ tags: { ta: "one", tb: "two-second" } });
    await edit("one", "one-second");
    await press("Save");

    await waitFor(() => expect(updateSubnet).toHaveBeenCalledTimes(1));
    expect(updateSubnet.mock.calls[0][1]).toEqual({
      tags: { ta: "one-second", tb: "two-second" },
    });
  });

  it("sends no custom fields when only the Description changed and one is stored empty", async () => {
    answer("customFieldsApi", "list", () =>
      Promise.resolve([text("subnet", "a"), text("subnet", "b")]),
    );
    const row = stored({
      ...subnet,
      description: "desc-first",
      custom_fields: { a: "", b: "b-fourth" },
    });
    answer("ipamApi", "getSubnet", row.get);
    const updateSubnet = sink(subnet);
    answer("ipamApi", "updateSubnet", updateSubnet);
    open(<EditSubnetModal subnet={subnet} onClose={() => {}} />);

    await screen.findByDisplayValue("b-fourth");
    row.other({ custom_fields: { a: "", b: "b-fifth" } });
    await edit("desc-first", "desc-second");
    await press("Save");

    await waitFor(() => expect(updateSubnet).toHaveBeenCalledTimes(1));
    expect(updateSubnet.mock.calls[0][1]).toEqual({
      description: "desc-second",
    });
  });

  it("does not store a value the subnet only inherits", async () => {
    answer("customFieldsApi", "list", () =>
      Promise.resolve([text("subnet", "a"), text("subnet", "b")]),
    );
    const row = stored({ ...subnet, custom_fields: { b: "b-first" } });
    answer("ipamApi", "getSubnet", row.get);
    answer("ipamApi", "effectiveFields", () =>
      Promise.resolve({
        subnet_id: subnet.id,
        tags: {},
        tag_sources: {},
        custom_fields: { a: "from-block", b: "b-first" },
        custom_field_sources: { a: "block:blk-1", b: "subnet" },
      }),
    );
    const updateSubnet = sink(subnet);
    answer("ipamApi", "updateSubnet", updateSubnet);
    open(<EditSubnetModal subnet={subnet} onClose={() => {}} />);

    await screen.findByPlaceholderText(/from-block/);
    await edit("b-first", "b-second");
    await press("Save");

    await waitFor(() => expect(updateSubnet).toHaveBeenCalledTimes(1));
    expect(updateSubnet.mock.calls[0][1]).toEqual({
      custom_fields: { b: "b-second" },
    });
  });

  it("refuses a custom field both changed, and sends nothing", async () => {
    answer("customFieldsApi", "list", () =>
      Promise.resolve([text("subnet", "a")]),
    );
    const row = stored({ ...subnet, custom_fields: { a: "a-first" } });
    answer("ipamApi", "getSubnet", row.get);
    const updateSubnet = sink(subnet);
    answer("ipamApi", "updateSubnet", updateSubnet);
    open(<EditSubnetModal subnet={subnet} onClose={() => {}} />);

    await screen.findByDisplayValue("a-first");
    row.other({ custom_fields: { a: "a-theirs" } });
    await edit("a-first", "a-mine");
    await press("Save");

    expect(
      await screen.findByText(/custom field a was changed by someone else/),
    ).toBeTruthy();
    expect(updateSubnet).not.toHaveBeenCalled();
  });
});

describe("Edit IP Block keeps another client's change (#5084)", () => {
  it("to a custom field the Save did not change", async () => {
    answer("customFieldsApi", "list", () =>
      Promise.resolve([text("ip_block", "a"), text("ip_block", "b")]),
    );
    const row = stored({
      ...block,
      custom_fields: { a: "a-first", b: "b-first" },
    });
    answer("ipamApi", "getBlock", row.get);
    const updateBlock = sink(block);
    answer("ipamApi", "updateBlock", updateBlock);
    open(<EditBlockModal block={block as never} onClose={() => {}} />);

    await screen.findByDisplayValue("b-first");
    row.other({ custom_fields: { a: "a-first", b: "b-second" } });
    await edit("a-first", "a-second");
    await press("Save");

    await waitFor(() => expect(updateBlock).toHaveBeenCalledTimes(1));
    expect(updateBlock.mock.calls[0][1]).toEqual({
      custom_fields: { a: "a-second", b: "b-second" },
    });
  });
});

describe("Edit Address keeps another client's change (#5084)", () => {
  it("to a custom field the Save did not change", async () => {
    answer("customFieldsApi", "list", () =>
      Promise.resolve([text("ip_address", "a"), text("ip_address", "b")]),
    );
    const address = {
      id: "ip-1",
      subnet_id: "sub-1",
      address: "10.85.20.41",
      status: "allocated",
      role: null,
      hostname: "web01",
      fqdn: null,
      description: "",
      mac_address: null,
      tags: {},
      custom_fields: { a: "a-first", b: "b-first" },
      created_at: "2026-10-02T00:00:00Z",
      modified_at: "2026-10-02T00:00:00Z",
    };
    const row = stored(address);
    answer("ipamApi", "getAddress", row.get);
    const updateAddress = sink(address);
    answer("ipamApi", "updateAddress", updateAddress);
    open(<EditAddressModal address={address as never} onClose={() => {}} />);

    expect((await findControl("Field B")).value).toBe("b-first");
    row.other({ custom_fields: { a: "a-first", b: "b-second" } });
    await edit("a-first", "a-second");
    await press("Save");

    await waitFor(() => expect(updateAddress).toHaveBeenCalledTimes(1));
    expect(updateAddress.mock.calls[0][1]).toMatchObject({
      custom_fields: { a: "a-second", b: "b-second" },
    });
  });
});

describe("Edit IP Space keeps another client's change (#5084)", () => {
  it("to a tag the Save did not change", async () => {
    const space = {
      id: "sp-1",
      name: "corp",
      description: "",
      is_default: false,
      tags: { ta: "one", tb: "two" },
    };
    const row = stored(space);
    answer("ipamApi", "getSpace", row.get);
    const updateSpace = sink(space);
    answer("ipamApi", "updateSpace", updateSpace);
    open(
      <EditSpaceModal
        space={space as never}
        onClose={() => {}}
        onDeleted={() => {}}
      />,
    );

    await screen.findByDisplayValue("two");
    row.other({ tags: { ta: "one", tb: "two-second" } });
    await edit("one", "one-second");
    await press("Save");

    await waitFor(() => expect(updateSpace).toHaveBeenCalledTimes(1));
    expect(updateSpace.mock.calls[0][1]).toEqual({
      tags: { ta: "one-second", tb: "two-second" },
    });
  });
});

describe("Edit address set keeps another client's change (#5084)", () => {
  const set = {
    id: "as-1",
    name: "printers",
    description: "",
    subnet_id: "sub-1",
    customer_id: null,
    site_id: null,
    range_kind: "explicit",
    start_address: null as string | null,
    end_address: null as string | null,
    explicit_addresses: ["10.1.0.5", "10.1.0.6"],
    tags: {},
    custom_fields: {},
    created_at: "2026-10-02T00:00:00Z",
    modified_at: "2026-10-02T00:00:00Z",
  };

  function openSet() {
    const row = stored(set);
    answer("addressSetsApi", "get", row.get);
    const update = sink(set);
    answer("addressSetsApi", "update", update);
    open(
      <AddressSetModal
        subnet={subnet}
        existing={set as never}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    );
    return { row, update };
  }

  it("to a member the Save did not change", async () => {
    const { row, update } = openSet();

    const members = await screen.findByDisplayValue(/10\.1\.0\.6/);
    row.other({ explicit_addresses: ["10.1.0.5", "10.1.0.6", "10.1.0.9"] });
    fireEvent.change(members, { target: { value: "10.1.0.5\n10.1.0.7" } });
    await press("Save");

    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0][1]).toMatchObject({
      range_kind: "explicit",
      explicit_addresses: ["10.1.0.5", "10.1.0.9", "10.1.0.7"],
    });
  });

  it("refuses a Save when another client changed the range kind", async () => {
    const { row, update } = openSet();

    const members = await screen.findByDisplayValue(/10\.1\.0\.6/);
    row.other({
      range_kind: "contiguous",
      start_address: "10.1.0.10",
      end_address: "10.1.0.20",
      explicit_addresses: [],
    });
    fireEvent.change(members, { target: { value: "10.1.0.5\n10.1.0.7" } });
    await press("Save");

    expect(
      await screen.findByText(/range of this set was changed by someone else/),
    ).toBeTruthy();
    expect(update).not.toHaveBeenCalled();
  });
});
