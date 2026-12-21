/**
 * @vitest-environment jsdom
 *
 * Edit DHCP Scope, Edit Client Class and Edit Option Template keep a DHCP
 * option another client changed while the dialog was open, when the Save
 * changed a different option (#5178). The API stores the options as sent, so
 * the dialog re-reads the row at Save and applies only its own changes.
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
import type { ComponentType, ReactNode } from "react";
import type { DHCPScope, PhoneProfile, PXEProfile } from "@/lib/api";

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

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { CreateScopeModal } = await import("@/pages/dhcp/CreateScopeModal");
const { CreateClientClassModal } =
  await import("@/pages/dhcp/CreateClientClassModal");
const { CreateOptionTemplateModal } =
  await import("@/pages/dhcp/CreateOptionTemplateModal");
const { ProfileEditor } = await import("@/pages/dhcp/PXEProfilesPage");
const { PhoneProfileEditorModal } =
  await import("@/pages/dhcp/PhoneProfilesTab");
const { mergeKeyed, mergeList, StaleEntriesError } =
  await import("@/pages/dhcp/dhcpOptionKeys");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const save = () =>
  fireEvent.click(screen.getByRole("button", { name: /^Save/ }));

// Reads: the first is the dialog's open, the second the Save's re-read.
const sequence = <T,>(...reads: T[]) => {
  let n = 0;
  return () => Promise.resolve(reads[Math.min(n++, reads.length - 1)]);
};

const ntp = (v: string) => ({ code: 42, name: "ntp-servers", value: [v] });
const dom = (v: string) => ({ code: 15, name: "domain-name", value: v });

describe("Edit DHCP Scope (#5178)", () => {
  const scope = (options: unknown[], relay: string[] = []) =>
    ({
      id: "sc-1",
      subnet_id: "sn-1",
      group_id: "g-1",
      name: "s",
      description: "",
      enabled: true,
      lease_time: 3600,
      min_lease_time: null,
      max_lease_time: null,
      lease_cache_threshold: null,
      lease_cache_max_age: null,
      hostname_sync_mode: "on_lease",
      dns_track_dynamic_leases: true,
      pxe_profile_id: null,
      address_family: "ipv4",
      options,
      relay_addresses: relay,
    }) as unknown as DHCPScope;

  function setup(reads: DHCPScope[]) {
    const updateScope = vi.fn(() => Promise.resolve(reads[0]));
    answers.dhcpApi = {
      getScope: sequence(...reads),
      listGroups: () =>
        Promise.resolve([{ id: "g-1", name: "G", mode: "standalone" }]),
      listOptionCodes: () => Promise.resolve([]),
      updateScope,
    };
    return updateScope;
  }

  it("keeps the option another client changed", async () => {
    const opened = scope([dom("first.test"), ntp("192.0.2.10")]);
    const updateScope = setup([
      opened,
      scope([dom("second.test"), ntp("192.0.2.10")]),
    ]);
    open(<CreateScopeModal scope={opened} onClose={() => {}} />);
    const box = await screen.findByDisplayValue("192.0.2.10");
    await screen.findByText("G");
    fireEvent.change(box, { target: { value: "192.0.2.20" } });
    fireEvent.blur(box);
    save();
    await waitFor(() => expect(updateScope).toHaveBeenCalled());
    const body = (updateScope.mock.calls[0] as unknown[])[1] as {
      options: unknown[];
    };
    expect(body.options).toEqual([dom("second.test"), ntp("192.0.2.20")]);
  });

  it("a reorder-only Save sends nothing", async () => {
    const opened = scope([dom("first.test"), ntp("192.0.2.10")]);
    const updateScope = setup([opened]);
    const onClose = vi.fn();
    open(<CreateScopeModal scope={opened} onClose={onClose} />);
    const box = await screen.findByDisplayValue("first.test");
    await screen.findByText("G");
    fireEvent.blur(box);
    save();
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(updateScope).not.toHaveBeenCalled();
  });

  it("keeps a relay address another client added", async () => {
    const opened = scope([], ["10.0.0.1"]);
    const updateScope = setup([opened, scope([], ["10.0.0.1", "10.0.0.2"])]);
    open(<CreateScopeModal scope={opened} onClose={() => {}} />);
    const box = await screen.findByDisplayValue("10.0.0.1");
    await screen.findByText("G");
    fireEvent.change(box, { target: { value: "10.0.0.1, 10.0.0.3" } });
    save();
    await waitFor(() => expect(updateScope).toHaveBeenCalled());
    const body = (updateScope.mock.calls[0] as unknown[])[1] as {
      relay_addresses: string[];
    };
    expect(body.relay_addresses).toEqual(["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
  });

  it("refuses a Save when another client changed the same option", async () => {
    const opened = scope([dom("first.test"), ntp("192.0.2.10")]);
    const updateScope = setup([
      opened,
      scope([dom("first.test"), ntp("192.0.2.99")]),
    ]);
    const onClose = vi.fn();
    open(<CreateScopeModal scope={opened} onClose={onClose} />);
    const box = await screen.findByDisplayValue("192.0.2.10");
    await screen.findByText("G");
    fireEvent.change(box, { target: { value: "192.0.2.20" } });
    fireEvent.blur(box);
    save();
    expect(
      await screen.findByText(/ntp-servers \(option 42\) was changed by/),
    ).toBeTruthy();
    expect(updateScope).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });
});

describe.each([
  {
    title: "Edit Client Class",
    list: "listClientClasses",
    update: "updateClientClass",
    modal: CreateClientClassModal,
    prop: "klass",
    extra: { address_family: "ipv4", match_expression: "" },
  },
  {
    title: "Edit Option Template",
    list: "listOptionTemplates",
    update: "updateOptionTemplate",
    modal: CreateOptionTemplateModal,
    prop: "template",
    extra: { address_family: "ipv4" },
  },
])("$title (#5178)", ({ list, update, modal: Modal, prop, extra }) => {
  const row = (options: Record<string, unknown>) => ({
    id: "r-1",
    name: "n",
    description: "",
    options,
    ...extra,
  });

  it("keeps the option another client changed", async () => {
    const opened = row({ "domain-name": "first.test", "ntp-servers": ["a"] });
    const upd = vi.fn(() => Promise.resolve(opened));
    answers.dhcpApi = {
      [list]: sequence(
        [opened],
        [row({ "domain-name": "second.test", "ntp-servers": ["a"] })],
      ),
      listOptionCodes: () => Promise.resolve([]),
      listServers: () => Promise.resolve([]),
      [update]: upd,
    };
    const props = { [prop]: opened, groupId: "g-1", onClose: () => {} };
    const Dialog = Modal as unknown as ComponentType<Record<string, unknown>>;
    open(<Dialog {...props} />);
    const box = await screen.findByDisplayValue("a");
    fireEvent.change(box, { target: { value: "b" } });
    fireEvent.blur(box);
    save();
    await waitFor(() => expect(upd).toHaveBeenCalled());
    const body = (upd.mock.calls[0] as unknown[])[2] as {
      options: Record<string, unknown>;
    };
    expect(body.options).toEqual({
      "domain-name": "second.test",
      "ntp-servers": ["b"],
    });
  });

  it("refuses a Save when another client changed the same option", async () => {
    const opened = row({ "domain-name": "first.test", "ntp-servers": ["a"] });
    const upd = vi.fn(() => Promise.resolve(opened));
    answers.dhcpApi = {
      [list]: sequence(
        [opened],
        [row({ "domain-name": "first.test", "ntp-servers": ["z"] })],
      ),
      listOptionCodes: () => Promise.resolve([]),
      listServers: () => Promise.resolve([]),
      [update]: upd,
    };
    const props = { [prop]: opened, groupId: "g-1", onClose: () => {} };
    const Dialog = Modal as unknown as ComponentType<Record<string, unknown>>;
    open(<Dialog {...props} />);
    const box = await screen.findByDisplayValue("a");
    fireEvent.change(box, { target: { value: "b" } });
    fireEvent.blur(box);
    save();
    expect(
      await screen.findByText(/ntp-servers .*was changed by/),
    ).toBeTruthy();
    expect(upd).not.toHaveBeenCalled();
  });
});

describe("Edit PXE profile (#5178)", () => {
  const rule = (n: number, file: string) => ({
    id: `r-${n}`,
    priority: n,
    match_kind: "first_stage",
    vendor_class_match: "PXEClient",
    arch_codes: [n],
    boot_filename: file,
    boot_file_url_v6: null,
  });
  const prof = (matches: unknown[]) =>
    ({
      id: "p-1",
      group_id: "g-1",
      name: "prof",
      description: "d",
      next_server: "10.0.0.1",
      enabled: true,
      matches,
    }) as unknown as PXEProfile;

  function edit(opened: PXEProfile, stored: PXEProfile) {
    const updatePxeProfile = vi.fn(() => Promise.resolve(stored));
    answers.dhcpApi = {
      getPxeProfile: sequence(opened, stored),
      updatePxeProfile,
    };
    open(
      <ProfileEditor
        mode="edit"
        groupId="g-1"
        existing={opened}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    );
    return updatePxeProfile;
  }

  it("keeps a rule another client added and one it edited", async () => {
    const opened = prof([rule(10, "a"), rule(20, "b")]);
    const upd = edit(
      opened,
      prof([rule(10, "a"), rule(20, "b2"), rule(30, "c")]),
    );
    fireEvent.change(await screen.findByDisplayValue("a"), {
      target: { value: "a2" },
    });
    save();
    await waitFor(() => expect(upd).toHaveBeenCalled());
    const body = (upd.mock.calls[0] as unknown[])[1] as {
      matches: { id?: string; boot_filename: string }[];
    };
    expect(body.matches.map((m) => [m.id, m.boot_filename])).toEqual([
      ["r-10", "a2"],
      ["r-20", "b2"],
      ["r-30", "c"],
    ]);
  });

  it("refuses a Save when another client edited the same rule", async () => {
    const opened = prof([rule(10, "a")]);
    const upd = edit(opened, prof([rule(10, "other")]));
    fireEvent.change(await screen.findByDisplayValue("a"), {
      target: { value: "a2" },
    });
    save();
    expect(
      await screen.findByText(/boot rule "other" was changed by/),
    ).toBeTruthy();
    expect(upd).not.toHaveBeenCalled();
  });
});

describe("Edit Phone Profile (#5178)", () => {
  const prof = (o150: string, o66: string) =>
    ({
      id: "pp-1",
      group_id: "g-1",
      name: "Cisco",
      description: "d",
      enabled: false,
      vendor: null,
      vendor_class_match: "Cisco",
      option_set: [
        { code: 150, name: "tftp-server", value: o150 },
        { code: 66, name: "tftp-server-name", value: o66 },
      ],
      scope_ids: [],
    }) as unknown as PhoneProfile;

  function edit(opened: PhoneProfile, stored: PhoneProfile) {
    const update = vi.fn(() => Promise.resolve(stored));
    answers.dhcpApi = {
      listPhoneProfiles: sequence([opened], [stored]),
      listVoipVendors: () => Promise.resolve([]),
      listScopesByGroup: () => Promise.resolve([]),
      updatePhoneProfile: update,
      setPhoneProfileScopes: vi.fn(),
    };
    answers.ipamApi = { listSubnets: () => Promise.resolve([]) };
    open(
      <PhoneProfileEditorModal
        groupId="g-1"
        profile={opened}
        onClose={() => {}}
      />,
    );
    return update;
  }

  it("keeps an option another client changed", async () => {
    const update = edit(
      prof("10.0.0.5", "tftp.a"),
      prof("10.0.0.5", "tftp.other"),
    );
    fireEvent.change(await screen.findByDisplayValue("10.0.0.5"), {
      target: { value: "10.0.0.6" },
    });
    save();
    await waitFor(() => expect(update).toHaveBeenCalled());
    const body = (update.mock.calls[0] as unknown[])[1] as {
      option_set: { code: number; value: string }[];
    };
    expect(body.option_set.map((o) => [o.code, o.value])).toEqual([
      [150, "10.0.0.6"],
      [66, "tftp.other"],
    ]);
  });

  it("refuses a Save when another client changed the same option", async () => {
    const update = edit(prof("10.0.0.5", "tftp.a"), prof("10.0.0.9", "tftp.a"));
    fireEvent.change(await screen.findByDisplayValue("10.0.0.5"), {
      target: { value: "10.0.0.6" },
    });
    save();
    expect(
      await screen.findByText(/tftp-server \(option 150\) was changed by/),
    ).toBeTruthy();
    expect(update).not.toHaveBeenCalled();
  });
});

describe("Edit Phone Profile scopes (#5605)", () => {
  const withScopes = (ids: string[]) =>
    ({
      id: "pp-1",
      group_id: "g-1",
      name: "Cisco",
      description: "d",
      enabled: false,
      vendor: null,
      vendor_class_match: "Cisco",
      option_set: [],
      scope_ids: ids,
    }) as unknown as PhoneProfile;

  function editScopes(opened: string[], stored: string[]) {
    const set = vi.fn(() => Promise.resolve(withScopes([])));
    answers.dhcpApi = {
      listPhoneProfiles: sequence([withScopes(opened)], [withScopes(stored)]),
      listVoipVendors: () => Promise.resolve([]),
      listScopesByGroup: () =>
        Promise.resolve(
          ["a", "b", "c"].map((n) => ({
            id: n,
            subnet_id: n,
            name: `scope-${n}`,
          })),
        ),
      updatePhoneProfile: vi.fn(),
      setPhoneProfileScopes: set,
    };
    answers.ipamApi = { listSubnets: () => Promise.resolve([]) };
    open(
      <PhoneProfileEditorModal
        groupId="g-1"
        profile={withScopes(opened)}
        onClose={() => {}}
      />,
    );
    return set;
  }

  it("keeps a scope another client attached while the dialog was open", async () => {
    const set = editScopes(["a"], ["a", "c"]);
    fireEvent.click(
      (await screen.findByText("scope-b")).parentElement!.querySelector(
        "input",
      )!,
    );
    save();
    await waitFor(() => expect(set).toHaveBeenCalled());
    const ids = (set.mock.calls[0] as unknown[])[1] as string[];
    expect([...ids].sort()).toEqual(["a", "b", "c"]);
  });

  it("does not attach again a scope another client detached", async () => {
    const set = editScopes(["a", "b"], ["b"]);
    fireEvent.click(
      (await screen.findByText("scope-c")).parentElement!.querySelector(
        "input",
      )!,
    );
    save();
    await waitFor(() => expect(set).toHaveBeenCalled());
    const ids = (set.mock.calls[0] as unknown[])[1] as string[];
    expect([...ids].sort()).toEqual(["b", "c"]);
  });
});

describe("Edit Phone Profile scopes stale refusal (#5798)", () => {
  const prof = (ids: string[]) =>
    ({
      id: "pp-1",
      group_id: "g-1",
      name: "Cisco",
      description: "d",
      enabled: false,
      vendor: null,
      vendor_class_match: "Cisco",
      option_set: [],
      scope_ids: ids,
    }) as unknown as PhoneProfile;

  function setup(set: (...a: unknown[]) => Promise<unknown>) {
    answers.dhcpApi = {
      listPhoneProfiles: sequence([prof(["a"])], [prof(["a", "c"])]),
      listVoipVendors: () => Promise.resolve([]),
      listScopesByGroup: () =>
        Promise.resolve(
          ["a", "b", "c"].map((n) => ({
            id: n,
            subnet_id: n,
            name: `scope-${n}`,
          })),
        ),
      updatePhoneProfile: vi.fn(),
      setPhoneProfileScopes: set,
    };
    answers.ipamApi = { listSubnets: () => Promise.resolve([]) };
    open(
      <PhoneProfileEditorModal
        groupId="g-1"
        profile={prof(["a"])}
        onClose={() => {}}
      />,
    );
  }

  it("sends the stored list as expected_scope_ids", async () => {
    const set = vi.fn((..._a: unknown[]) => Promise.resolve(prof([])));
    setup(set);
    fireEvent.click(
      (await screen.findByText("scope-b")).parentElement!.querySelector(
        "input",
      )!,
    );
    save();
    await waitFor(() => expect(set).toHaveBeenCalled());
    const args = set.mock.calls[0] as unknown[];
    expect([...(args[2] as string[])].sort()).toEqual(["a", "c"]);
  });

  it("a 409 tells the operator the list changed", async () => {
    const set = vi.fn((..._a: unknown[]) =>
      Promise.reject({
        response: {
          status: 409,
          data: {
            detail: {
              code: "SCOPE_ATTACHMENTS_CONFLICT",
              message: "Another client changed this profile's scopes.",
            },
          },
        },
      }),
    );
    setup(set);
    fireEvent.click(
      (await screen.findByText("scope-b")).parentElement!.querySelector(
        "input",
      )!,
    );
    save();
    expect(
      await screen.findByText(/Another client changed this profile's scopes/),
    ).toBeTruthy();
  });
});

describe("merge helpers (#5178)", () => {
  it("a removal of an option another client edited is refused", () => {
    expect(() => mergeKeyed({ a: 1, b: 2 }, { b: 2 }, { a: 9, b: 2 })).toThrow(
      StaleEntriesError,
    );
  });

  it("an option both sides set to the same value is not a conflict", () => {
    expect(mergeKeyed({ a: 1 }, { a: 2 }, { a: 2, c: 3 })).toEqual({
      a: 2,
      c: 3,
    });
  });

  it("a list with a key twice is applied whole only when nothing moved", () => {
    const key = (o: { code: number }) => String(o.code);
    const label = (o: { code: number }) => String(o.code);
    const was = [
      { code: 43, value: "x" },
      { code: 43, value: "y" },
    ];
    const mine = [{ code: 43, value: "x" }];
    expect(mergeList(was, mine, was, key, label, "the set")).toEqual(mine);
    expect(() =>
      mergeList(
        was,
        mine,
        [...was, { code: 1, value: "" }],
        key,
        label,
        "the set",
      ),
    ).toThrow(/the set was changed by/);
  });
});
