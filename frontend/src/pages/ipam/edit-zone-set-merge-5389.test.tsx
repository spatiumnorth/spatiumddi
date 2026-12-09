/**
 * @vitest-environment jsdom
 *
 * #5389 - Edit IP Space / IP Block / Subnet keep a zone another client added
 * to (or removed from) the Additional Zones list after the dialog opened,
 * when the operator's Save changed a different zone. The list is a set: the
 * Save applies only the zones the operator added and removed onto the list
 * stored now.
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
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({
    can: () => true,
    hasAnyGrantFor: () => true,
    canExplicit: () => true,
    isSuperadmin: true,
    isLoading: false,
    isError: false,
    unanswered: null,
  }),
}));

const { EditBlockModal, EditSpaceModal, EditSubnetModal } = await import(
  "./IPAMPage"
);

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}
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
function stored<T extends object>(initial: T) {
  let row = initial;
  return {
    get: () => Promise.resolve(row),
    other: (patch: Partial<T>) => {
      row = { ...row, ...patch };
    },
  };
}

const zone = (id: string) => ({
  id,
  group_id: "g1",
  name: `${id}.example.com.`,
  zone_type: "primary",
  kind: "forward",
});
function dnsAnswers() {
  answer("dnsApi", "listGroups", () =>
    Promise.resolve([{ id: "g1", name: "group-one" }]),
  );
  answer("dnsApi", "listZones", () =>
    Promise.resolve(["z0", "z1", "z2", "z3"].map(zone)),
  );
}

const dnsFields = {
  dns_inherit_settings: false,
  dns_group_ids: ["g1"],
  dns_zone_id: "z0",
  dns_additional_zone_ids: ["z1"],
};
const subnet = {
  id: "sub-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "10.1.0.0/24",
  name: "named",
  description: "",
  tags: {},
  custom_fields: {},
  status: "active",
  ...dnsFields,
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
  ...dnsFields,
};
const space = {
  id: "sp-1",
  name: "corp",
  description: "",
  is_default: false,
  tags: {},
  dns_group_ids: ["g1"],
  dns_zone_id: "z0",
  dns_additional_zone_ids: ["z1"],
};

/** Open the Additional Zones expander and wait for the picker. */
async function pickers() {
  // Subnet and block open on another tab; the space opens on DNS.
  const tab = await screen.findByText("DNS", { selector: "button" });
  fireEvent.click(tab);
  await screen.findByText("Additional Zones");
  await screen.findByRole("button", { name: /z3\.example\.com/ });
}
// A zone's row in the Available / Selected list (double-click moves it).
const row = (z: string) =>
  screen.getByRole("button", { name: new RegExp(`${z}\\.example\\.com`) });
const add = (z: string) => fireEvent.doubleClick(row(z));

type Case = {
  title: string;
  getter: [string, string];
  updater: [string, string];
  row: object;
  ui: () => ReactNode;
};
const cases: Case[] = [
  {
    title: "Edit Subnet",
    getter: ["ipamApi", "getSubnet"],
    updater: ["ipamApi", "updateSubnet"],
    row: subnet,
    ui: () => <EditSubnetModal subnet={subnet} onClose={() => {}} />,
  },
  {
    title: "Edit IP Block",
    getter: ["ipamApi", "getBlock"],
    updater: ["ipamApi", "updateBlock"],
    row: block,
    ui: () => <EditBlockModal block={block as never} onClose={() => {}} />,
  },
  {
    title: "Edit IP Space",
    getter: ["ipamApi", "getSpace"],
    updater: ["ipamApi", "updateSpace"],
    row: space,
    ui: () => (
      <EditSpaceModal
        space={space as never}
        onClose={() => {}}
        onDeleted={() => {}}
      />
    ),
  },
];

describe.each(cases)(
  "$title keeps another client's Additional Zones change (#5389)",
  ({ getter, updater, row: stub, ui }) => {
    function setup() {
      dnsAnswers();
      const s = stored(stub);
      answer(getter[0], getter[1], s.get);
      const update = sink(stub);
      answer(updater[0], updater[1], update);
      open(ui());
      return { s, update };
    }

    it("when the Save added a different zone", async () => {
      const { s, update } = setup();
      await pickers();
      s.other({ dns_additional_zone_ids: ["z1", "z2"] });
      add("z3");
      await press("Save");
      await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
      expect(update.mock.calls[0][1]).toEqual({
        dns_additional_zone_ids: ["z1", "z2", "z3"],
      });
    });

    it("when the Save removed a zone another client left alone", async () => {
      const { s, update } = setup();
      await pickers();
      s.other({ dns_additional_zone_ids: ["z1", "z2"] });
      fireEvent.doubleClick(row("z1"));
      await press("Save");
      await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
      expect(update.mock.calls[0][1]).toEqual({
        dns_additional_zone_ids: ["z2"],
      });
    });

    it("sends nothing when the other client already made the same change", async () => {
      const { s, update } = setup();
      await pickers();
      s.other({ dns_additional_zone_ids: ["z1", "z3"] });
      add("z3");
      await press("Save");
      await waitFor(() => expect(update).not.toHaveBeenCalled());
      await new Promise((r) => setTimeout(r, 50));
      expect(update).not.toHaveBeenCalled();
    });

    it("says so when the row is gone on the fresh read", async () => {
      const { update } = setup();
      await pickers();
      answer(getter[0], getter[1], () =>
        Promise.reject(new Error("Not found")),
      );
      add("z3");
      await press("Save");
      await screen.findByText(/not found/i);
      expect(update).not.toHaveBeenCalled();
    });
    it("refuses with words when another client switched DNS to inherited", async () => {
      const { s, update } = setup();
      await pickers();
      s.other({
        dns_inherit_settings: true,
        dns_group_ids: null,
        dns_zone_id: null,
        dns_additional_zone_ids: null,
      } as never);
      add("z3");
      await press("Save");
      await screen.findByText(/switched to inherit from the parent/i);
      expect(update).not.toHaveBeenCalled();
    });
  },
);
