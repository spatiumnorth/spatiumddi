/**
 * @vitest-environment jsdom
 *
 * Eleven small console fixes, one block per issue: #6763, #6838, #6846,
 * #6525, #7052, #7056, #7057, #7062, #7108, #6759, #6765.
 *
 * jsdom measures no widths, so #7056 and #7057 are held to the class that
 * lets a long word break (or cuts it) and to the full text staying readable.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { ReactNode } from "react";
import type { ApplianceRow, IPAddress, Subnet } from "@/lib/api";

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

vi.mock("@/hooks/useFeatureModules", async () => ({
  ...(await vi.importActual<typeof import("@/hooks/useFeatureModules")>(
    "@/hooks/useFeatureModules",
  )),
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

const { BulkEditAddressesModal, EditSubnetModal, SubnetDetail } =
  await import("./ipam/IPAMPage");
const { OverlayDetailPage } = await import("./network/OverlayDetailPage");
const { E911Page } = await import("./network/E911Page");
const { AsnsPage } = await import("./network/AsnsPage");
const { DomainsPage } = await import("./admin/DomainsPage");
const { FeaturesPage } = await import("./admin/FeaturesPage");
const { ChangeRequestsPage } = await import("./admin/ChangeRequestsPage");
const { RolesPage } = await import("./admin/RolesPage");
const RequestsPage = (await import("./RequestsPage")).default;
const { MaintenanceTab } = await import("./appliance/MaintenanceTab");
const { ApplianceDrilldownModal, ClusterMembershipModal } =
  await import("./appliance/FleetTab");

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  for (const name of Object.keys(answers)) delete answers[name];
});

function answer(api: string, method: string, value: unknown) {
  (answers[api] ??= {})[method] = () => Promise.resolve(value);
}

function signIn(superadmin: boolean) {
  answer("authApi", "myPermissions", {
    is_superadmin: superadmin,
    grants: [],
  });
}

async function mount(ui: ReactNode, path = "/") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
  await act(async () => {
    await new Promise((r) => setTimeout(r, 30));
  });
}

async function click(el: HTMLElement) {
  await act(async () => {
    fireEvent.click(el);
    await new Promise((r) => setTimeout(r, 30));
  });
}

const BREAKS = "[overflow-wrap:anywhere]";
const LONG = `https://wiki.example.com/${"a".repeat(120)}`;

const subnet = {
  id: "sub-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "10.1.0.0/24",
  name: "lab",
  description: "",
  vlan_id: 100,
  vlan_ref_id: null,
  vlan: null,
  status: "active",
  tags: {},
  custom_fields: {},
  dns_group_ids: [],
  utilization_percent: 0,
  allocated_ips: 0,
  total_ips: 254,
  created_at: "2026-12-01T00:00:00Z",
  modified_at: "2026-12-01T00:00:00Z",
} as unknown as Subnet;

describe("#6763 Edit Subnet and a cleared VLAN", () => {
  async function edit(row: Subnet) {
    signIn(true);
    answer("ipamApi", "getSubnet", row);
    answer("customFieldsApi", "list", []);
    await mount(<EditSubnetModal subnet={row} onClose={() => {}} />);
    await screen.findByDisplayValue("lab");
  }

  it("does not call the tag of the VLAN just taken off unassigned", async () => {
    await edit({
      ...subnet,
      vlan_ref_id: "v-1",
      vlan: { id: "v-1", vlan_id: 100, name: "users", router_id: "r-1" },
    } as unknown as Subnet);
    answer("vlansApi", "listRouters", []);
    const picker = screen
      .getAllByRole("combobox")
      .find((s) => (s as HTMLSelectElement).value === "v-1");
    // The VLAN list is not read here; unlink through whichever box holds it.
    if (picker) fireEvent.change(picker, { target: { value: "" } });
    else await click(screen.getByRole("button", { name: /unlink|remove/i }));
    expect(document.body.textContent).not.toMatch(/Current VLAN tag/);
  });

  it("still names a tag that never had a VLAN", async () => {
    await edit(subnet);
    expect(document.body.textContent).toMatch(/Current VLAN tag: 100/);
  });
});

describe("#6838 the Site of an E911 location", () => {
  it("claims no lookup through it", async () => {
    signIn(true);
    answer("e911Api", "listErls", { items: [], total: 0 });
    answer("sitesApi", "list", { items: [], total: 0 });
    await mount(<E911Page />);
    await click(
      (await screen.findAllByRole("button", { name: /Add location/ }))[0],
    );
    const tip = screen
      .getAllByRole("combobox")
      .map((s) => s.getAttribute("title") ?? "")
      .find((t) => t.startsWith("The building"))!;
    expect(tip).not.toMatch(/resolves through it|compliance report/);
    expect(tip).toMatch(/lookup does not use it/);
  });
});

describe("#6846 the way back to the setup wizard", () => {
  it("is a link under Maintenance", async () => {
    signIn(true);
    await mount(<MaintenanceTab />);
    expect(
      screen
        .getByRole("link", { name: "Open the setup wizard" })
        .getAttribute("href"),
    ).toBe("/appliance/setup");
  });
});

const appliance = (over: Record<string, unknown>) =>
  ({
    state: "approved",
    deployment_kind: "appliance",
    assigned_roles: [],
    capabilities: {},
    cluster_health: {},
    kubeapi_expose_cidrs: [],
    current_slot: "slot_a",
    durable_default: "slot_a",
    is_trial_boot: false,
    cluster_role: null,
    desired_cluster_role: null,
    last_seen_at: new Date().toISOString(),
    paired_at: "2026-12-01T10:00:00Z",
    ...over,
  }) as unknown as ApplianceRow;

describe("#6525 Clear failed upgrade", () => {
  it("does not promise a few seconds", async () => {
    signIn(true);
    await mount(
      <ApplianceDrilldownModal
        row={appliance({
          id: "ap-1",
          hostname: "node-a",
          clear_upgrade_requested: true,
        })}
        onClose={() => {}}
        onApprove={() => {}}
        approving={false}
        onReject={() => {}}
        onRekey={() => {}}
        onDelete={() => {}}
        onRowUpdated={() => {}}
      />,
    );
    expect(document.body.textContent).toMatch(/can take up to a minute/);
    expect(document.body.textContent).not.toMatch(/a few seconds\) confirms/);
  });
});

describe("#7052 the approvals opt-in", () => {
  it("promises only what a policy can hold", async () => {
    signIn(true);
    answer("featureModulesApi", "list", [
      {
        id: "governance.approvals",
        label: "Approval workflows",
        group: "Governance",
        description: "two-person gating",
        default_enabled: false,
        enabled: false,
        requires: [],
      },
    ]);
    await mount(<FeaturesPage />);
    await click(await screen.findByLabelText("Enable Approval workflows"));
    const text = document.body.textContent ?? "";
    expect(text).toMatch(/Deletes and block sync that a policy covers/);
    expect(text).toMatch(/cannot be put under a policy yet/);
    expect(text).not.toMatch(/deletes, bulk changes, factory reset/);
  });
});

describe("#7062 somebody who is no approver", () => {
  const empty = { items: [], total: 0 };

  it("is told the queue and history hold only their own", async () => {
    signIn(false);
    answer("changeRequestsApi", "listPage", empty);
    await mount(<ChangeRequestsPage />);
    expect(document.body.textContent).toMatch(
      /None of your own requests is waiting\. Only an approver/,
    );
    await click(screen.getByRole("tab", { name: /history/i }));
    await waitFor(() =>
      expect(document.body.textContent).toMatch(
        /None of your own requests has been decided/,
      ),
    );
  });

  it("is told the same on Requests", async () => {
    signIn(false);
    answer("requestsApi", "listPage", empty);
    await mount(<RequestsPage />);
    expect(document.body.textContent).toMatch(
      /None of your own requests in state .Pending.\. Only an approver/,
    );
  });

  it("does not say it to a superadmin", async () => {
    signIn(true);
    answer("changeRequestsApi", "listPage", empty);
    await mount(<ChangeRequestsPage />);
    expect(document.body.textContent).toMatch(/Nothing waiting for approval/);
  });
});

describe("#7056 a long word in a request", () => {
  it("can break in every free-text column", async () => {
    signIn(true);
    const long = (tag: string) => `${tag}${"x".repeat(80)}`;
    answer("requestsApi", "listPage", {
      total: 1,
      items: [
        {
          id: "r1",
          operation: "create_dns_record",
          state: "failed",
          preview_text: long("preview"),
          justification: long("reason"),
          error: long("error"),
          target_context: long("target"),
          decision_note: long("note"),
          requester_display: "amy",
          requested_by_display: "amy",
          created_at: "2026-12-01T00:00:00Z",
          expires_at: "2026-12-02T00:00:00Z",
          args: {},
        },
      ],
    });
    await mount(<RequestsPage />);
    for (const tag of ["preview", "reason", "error", "target"]) {
      const el = await screen.findByText(new RegExp(long(tag)));
      expect(el.closest("td")!.className).toContain(BREAKS);
      // Its own break-words would override what the cell hands down.
      expect(el.closest("p")!.className).not.toContain("break-words");
    }
  });
});

describe("#7057 a long word in other lists", () => {
  it("leaves the status and buttons of the address list in place", async () => {
    signIn(true);
    answer("ipamApi", "listAddresses", [
      {
        id: "a1",
        subnet_id: "sub-1",
        address: "10.1.0.10",
        status: "allocated",
        hostname: "h",
        description: LONG,
        tags: {},
        custom_fields: {},
        created_at: subnet.created_at,
        modified_at: subnet.modified_at,
      } as unknown as IPAddress,
    ]);
    await mount(<SubnetDetail subnet={subnet} onSubnetEdited={() => {}} />);
    const text = await screen.findByText(LONG);
    expect(text.closest("td")!.className).toContain(BREAKS);
    expect(text.className).toContain("line-clamp-2");
    expect(text.getAttribute("title")).toBe(LONG);
  });

  it("breaks a role's description and leaves an ordinary one alone", async () => {
    signIn(true);
    const role = (id: string, description: string) => ({
      id,
      name: id,
      description,
      permissions: [],
      is_builtin: false,
    });
    answer("rolesApi", "list", [
      role("long", LONG),
      role("plain", "Read-only access to every resource."),
    ]);
    await mount(<RolesPage />);
    expect((await screen.findByText(LONG)).className).toContain(BREAKS);
    expect(
      screen.getByText("Read-only access to every resource.").className,
    ).not.toContain(BREAKS);
  });

  it("cuts an ASN's description, with the whole of it as the tooltip", async () => {
    signIn(true);
    answer("asnsApi", "list", {
      total: 1,
      items: [
        {
          id: "as1",
          number: 64500,
          name: "lab",
          description: LONG,
          kind: "private",
          registry: "unknown",
          whois_state: "n/a",
          tags: {},
        },
      ],
    });
    await mount(<AsnsPage />);
    const cell = await screen.findByText(LONG);
    expect(cell.className).toContain("truncate");
    expect(cell.getAttribute("title")).toBe(LONG);
  });
});

describe("#7108 the cluster dialog", () => {
  it("says which appliance is silent, lists it last and dates twin names", async () => {
    await mount(
      <ClusterMembershipModal
        onClose={() => {}}
        rows={[
          appliance({
            id: "old",
            hostname: "node2",
            last_seen_at: "2026-01-01T00:00:00Z",
            paired_at: "2025-12-01T10:00:00Z",
          }),
          appliance({ id: "new", hostname: "node2" }),
          appliance({ id: "other", hostname: "node3" }),
        ]}
      />,
    );
    const rows = screen
      .getAllByRole("checkbox")
      .map((c) => c.closest("label")!.textContent ?? "");
    expect(rows).toHaveLength(3);
    expect(rows[2]).toMatch(/node2.*paired .*no heartbeat for \d+d/);
    expect(rows[0]).toMatch(/node2paired /);
    expect(rows[1]).toBe("node3");
  });
});

describe("#6759 a routing policy's priority", () => {
  const policy = {
    id: "p1",
    name: "voice",
    priority: 0,
    match_kind: "dscp",
    match_value: "EF",
    action: "drop",
    action_target: null,
    enabled: true,
    notes: "",
  };

  async function openPolicies() {
    signIn(true);
    answer("overlaysApi", "get", {
      id: "o1",
      name: "mesh",
      kind: "sdwan",
      status: "building",
      default_path_strategy: "active_backup",
      notes: "",
      site_count: 0,
      policy_count: 1,
    });
    answer("overlaysApi", "listPolicies", [policy]);
    answers.overlaysApi!.getPolicy = () => Promise.resolve(policy);
    await mount(
      <Routes>
        <Route path="/o/:id" element={<OverlayDetailPage />} />
      </Routes>,
      "/o/o1",
    );
    await click(await screen.findByRole("tab", { name: /Policies/ }));
  }

  it("keeps 0 when only the notes change", async () => {
    await openPolicies();
    const update = vi.fn((..._a: unknown[]) => Promise.resolve(policy));
    answers.overlaysApi!.updatePolicy = update;
    await click(await screen.findByTitle("Edit"));
    fireEvent.change(await screen.findByLabelText("Notes"), {
      target: { value: "new" },
    });
    await click(screen.getByRole("button", { name: /^Save/ }));
    await waitFor(() => expect(update).toHaveBeenCalled());
    expect(update.mock.calls[0][2]).toEqual({ notes: "new" });
  });

  it("names Match value and Action target whatever is chosen (#6765)", async () => {
    await openPolicies();
    const add = screen.getByRole("button", {
      name: /New policy/,
    }) as HTMLButtonElement;
    await waitFor(() => expect(add.disabled).toBe(false));
    await click(add);
    const kind = screen.getByLabelText("Match kind") as HTMLSelectElement;
    for (const k of Array.from(kind.options).map((o) => o.value)) {
      fireEvent.change(kind, { target: { value: k } });
      expect(screen.getByLabelText("Match value")).toBeTruthy();
    }
    const action = screen.getByLabelText("Action") as HTMLSelectElement;
    for (const a of Array.from(action.options).map((o) => o.value)) {
      fireEvent.change(action, { target: { value: a } });
      expect(screen.getByLabelText("Action target")).toBeTruthy();
    }
  });
});

describe("#6765 other unnamed boxes", () => {
  it("names Customer and Registrar in New domain", async () => {
    signIn(true);
    answer("domainsApi", "list", { items: [], total: 0 });
    answer("customersApi", "list", { items: [], total: 0 });
    answer("providersApi", "list", { items: [], total: 0 });
    await mount(<DomainsPage />);
    await click(
      (await screen.findAllByRole("button", { name: /New domain/i }))[0],
    );
    expect(screen.getByLabelText("Customer").tagName).toBe("SELECT");
    expect(screen.getByLabelText("Registrar (Provider)").tagName).toBe(
      "SELECT",
    );
  });

  it("names the boxes a tick opens in Bulk edit", async () => {
    signIn(true);
    answer("customFieldsApi", "list", []);
    answer("ipamApi", "getEffectiveSubnetDns", {
      dns_group_ids: ["g1"],
      dns_zone_id: "z1",
      dns_additional_zone_ids: [],
    });
    answer("dnsApi", "listGroups", [{ id: "g1", name: "g" }]);
    answer("dnsApi", "listZones", [{ id: "z1", name: "example.com." }]);
    await mount(
      <BulkEditAddressesModal
        ipIds={["a1"]}
        subnetId="sub-1"
        onClose={() => {}}
        onDone={() => {}}
      />,
    );
    for (const box of ["Status", "Description", "Role", "Reserved until"])
      await click(screen.getByRole("checkbox", { name: box }));
    await click(await screen.findByRole("checkbox", { name: "DNS Zone" }));
    for (const name of [
      "New status",
      "New description",
      "New role",
      "New reserved until",
      "New DNS zone",
    ])
      expect(screen.getByLabelText(name)).toBeTruthy();
  });
});
