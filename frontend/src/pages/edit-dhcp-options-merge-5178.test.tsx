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
import type { DHCPScope } from "@/lib/api";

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

const { CreateScopeModal } = await import("@/pages/dhcp/CreateScopeModal");
const { CreateClientClassModal } =
  await import("@/pages/dhcp/CreateClientClassModal");
const { CreateOptionTemplateModal } =
  await import("@/pages/dhcp/CreateOptionTemplateModal");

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
});
