/**
 * @vitest-environment jsdom
 *
 * The rest of the controls and lists a tenant user's roles allow and the
 * tenancy refuses (#6027): each says so, or is not offered, and its refused
 * read is not asked. A user outside every tenant sees no change.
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
import type { IPAddress, Subnet } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};
const asked = new Set<string>();
function answer(api: string, method: string, value: unknown) {
  (answers[api] ??= {})[method] = () => Promise.resolve(value);
}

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
                : (...args: unknown[]) => {
                    asked.add(`${name}.${method}`);
                    return (answers[name]?.[method] ?? pending)(...args);
                  },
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
  CreateSpaceModal,
  CreateSubnetModal,
  EditAddressModal,
  EditSubnetModal,
  SpaceVrfBadges,
  SubnetDetail,
} = await import("./IPAMPage");
const { IPDetailModal } = await import("./IPDetailModal");
const { PopulateFromDnsButton } = await import("./PopulateFromDnsModal");
const { BulkCustomFieldsSection } =
  await import("@/components/ipam/BulkCustomFieldsSection");
const { TagRows } = await import("@/components/ipam/TagRows");
const { TagFilterChips } = await import("@/components/TagFilterChips");
const { CustomerPicker, ProviderPicker, SitePicker } =
  await import("@/components/ownership/pickers");
const { AsnPicker } = await import("@/components/ipam/asn-picker");
const { VrfPicker } = await import("@/components/ipam/vrf-picker");

afterEach(() => {
  cleanup();
  asked.clear();
  for (const name of Object.keys(answers)) delete answers[name];
});

/** A user every grant allows, bound to a tenant or not. */
function signedIn(tenantUser: boolean) {
  answer("authApi", "me", { is_tenant_user: tenantUser });
  answer("authApi", "myPermissions", {
    is_superadmin: false,
    grants: [{ action: "*", resource_type: "*", resource_id: null }],
  });
}

/** Renders once the tenant answer is in, as ``ProtectedRoute`` does. */
async function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const { authApi } = await import("@/lib/api");
  await qc.prefetchQuery({
    queryKey: ["auth-me"],
    queryFn: () => authApi.me(),
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const settle = () => new Promise((r) => setTimeout(r, 30));
const tab = (name: string) =>
  fireEvent.click(screen.getByRole("tab", { name }));
const select = (el: HTMLElement) => el as HTMLSelectElement;

const subnet = {
  id: "sn-1",
  space_id: "sp-1",
  block_id: "b-1",
  network: "10.0.0.0/24",
  name: "lan",
  description: "",
  status: "active",
  tags: {},
  custom_fields: {},
  dns_inherit_settings: true,
  dhcp_inherit_settings: true,
  ddns_inherit_settings: true,
  discovery_enabled: false,
  discovery_interval_minutes: 360,
  total_ips: 254,
  allocated_ips: 0,
  utilization_percent: 0,
} as unknown as Subnet;

const pickers = () => (
  <>
    <VrfPicker value="v-1" onChange={() => {}} />
    <AsnPicker value={null} onChange={() => {}} />
    <CustomerPicker value={null} onChange={() => {}} />
    <SitePicker value="s-1" onChange={() => {}} />
    <ProviderPicker value={null} onChange={() => {}} />
  </>
);

const definitions = () => (
  <BulkCustomFieldsSection
    definitions={[]}
    enabled={false}
    onEnabledChange={() => {}}
    optIn={{}}
    onOptInChange={() => {}}
    values={{}}
    onValuesChange={() => {}}
    target="selected IPs"
  />
);

const PICKER_READS = [
  "vrfsApi.list",
  "asnsApi.list",
  "customersApi.list",
  "sitesApi.list",
  "providersApi.list",
];

describe("pickers, custom fields and tag suggestions (#6027)", () => {
  it("are disabled with the reason and keep the stored link", async () => {
    signedIn(true);
    await open(pickers());
    const all = screen.getAllByRole("combobox").map(select);
    expect(all).toHaveLength(5);
    for (const s of all) {
      expect(s.disabled).toBe(true);
      expect(s.title).toBe("Not available to tenant users.");
      expect(s.textContent).not.toContain("None");
    }
    expect(all[0].value).toBe("linked");
    expect(all[1].value).toBe("");
    await settle();
    for (const read of PICKER_READS) expect(asked.has(read)).toBe(false);
  });

  it("are unchanged for a user outside every tenant", async () => {
    signedIn(false);
    await open(pickers());
    await waitFor(() => {
      for (const read of PICKER_READS) expect(asked.has(read)).toBe(true);
    });
    for (const s of screen.getAllByRole("combobox").map(select)) {
      expect(s.disabled).toBe(false);
    }
  });

  it("says so instead of showing no custom fields or suggestions", async () => {
    signedIn(true);
    await open(
      <>
        {definitions()}
        <TagRows
          rows={[{ k: "env", v: "", remove: false }]}
          onChange={() => {}}
        />
        <TagFilterChips value={[]} onChange={() => {}} />
      </>,
    );
    screen.getByText("Custom fields are not available to tenant users.");
    // TagRows says it in the page; the filter's copy is the input's
    // description, shown while it has focus.
    const input = screen.getByPlaceholderText(/Filter by tag/);
    const described = document.getElementById(
      input.getAttribute("aria-describedby")!,
    )!;
    expect(described.textContent).toBe(
      "Tag suggestions are not available to tenant users.",
    );
    expect(described.hidden).toBe(true);
    fireEvent.focus(input);
    expect(described.hidden).toBe(false);
    expect(
      screen.getAllByText("Tag suggestions are not available to tenant users."),
    ).toHaveLength(2);
    await settle();
    expect(asked.has("tagsApi.listKeys")).toBe(false);
    expect(asked.has("tagsApi.listValues")).toBe(false);
  });

  it("adds no note for a user outside every tenant", async () => {
    signedIn(false);
    await open(
      <>
        {definitions()}
        <TagRows
          rows={[{ k: "env", v: "", remove: false }]}
          onChange={() => {}}
        />
        <TagFilterChips value={[]} onChange={() => {}} />
      </>,
    );
    fireEvent.focus(screen.getByPlaceholderText(/Filter by tag/));
    await waitFor(() => expect(asked.has("tagsApi.listValues")).toBe(true));
    expect(screen.queryByText(/tenant users/)).toBeNull();
  });

  it("does not report a linked VRF as not configured", async () => {
    signedIn(true);
    await open(
      <SpaceVrfBadges space={{ id: "sp-1", vrf_id: "v-1" } as never} />,
    );
    // Long enough for the grants to land: they would open the read.
    await settle();
    screen.getByText("VRF: linked, not shown");
    expect(screen.queryByText(/not configured/)).toBeNull();
  });
});

describe("the DNS, DHCP and DDNS settings tabs (#6027)", () => {
  it("say New IP Space cannot name a DNS or DHCP group", async () => {
    signedIn(true);
    await open(<CreateSpaceModal onClose={() => {}} />);
    screen.getByText("DNS groups and zones are not available to tenant users.");
    tab("DHCP");
    screen.getByText("DHCP server groups are not available to tenant users.");
    await settle();
    expect(asked.has("dnsApi.listGroups")).toBe(false);
    expect(asked.has("dhcpApi.listGroups")).toBe(false);
  });

  it("are unchanged for a user outside every tenant", async () => {
    signedIn(false);
    await open(<CreateSpaceModal onClose={() => {}} />);
    await waitFor(() => expect(asked.has("dnsApi.listGroups")).toBe(true));
    expect(screen.queryByText(/tenant users/)).toBeNull();
  });

  it("keep the Inherit from parent box, which the server takes", async () => {
    signedIn(true);
    await open(<CreateSubnetModal spaceId="sp-1" onClose={() => {}} />);
    for (const name of ["DNS", "DHCP"]) {
      tab(name);
      const box = screen.getByLabelText(
        "Inherit from parent",
      ) as HTMLInputElement;
      expect(box.checked).toBe(true);
      expect(box.disabled).toBe(false);
      fireEvent.click(box);
      expect(box.checked).toBe(false);
    }
    await settle();
    expect(asked.has("dnsApi.listGroups")).toBe(false);
  });

  it("warn that ticking it clears a group a tenant cannot set again", async () => {
    signedIn(true);
    answer("ipamApi", "getSubnet", {
      ...subnet,
      dhcp_inherit_settings: false,
      dhcp_server_group_id: "g-1",
    });
    await open(<EditSubnetModal subnet={subnet} onClose={() => {}} />);
    await screen.findByRole("tab", { name: "DHCP" });
    tab("DHCP");
    screen.getByText(/a tenant user cannot set it again/);
  });

  it("disable only the domain override on DDNS", async () => {
    signedIn(true);
    await open(<CreateSubnetModal spaceId="sp-1" onClose={() => {}} />);
    tab("DDNS");
    fireEvent.click(screen.getByLabelText("Inherit from parent"));
    fireEvent.click(screen.getByLabelText("Enabled"));
    const override = screen.getByPlaceholderText(
      "dhcp.corp.example.com",
    ) as HTMLInputElement;
    expect(override.disabled).toBe(true);
    expect(
      (screen.getByPlaceholderText("300") as HTMLInputElement).disabled,
    ).toBe(false);
  });
});

/** The scheduled-discovery checkbox on a subnet dialog's Advanced tab. */
function discoveryBox(): HTMLInputElement {
  const title = screen.getByText(/IP discovery \(scheduled/);
  return title.parentElement!.parentElement!.querySelector(
    'input[type="checkbox"]',
  )!;
}

describe("scheduled discovery (#6027)", () => {
  const create = () => <CreateSubnetModal spaceId="sp-1" onClose={() => {}} />;
  const edit = (enabled: boolean) => {
    answer("ipamApi", "getSubnet", { ...subnet, discovery_enabled: enabled });
    return <EditSubnetModal subnet={subnet} onClose={() => {}} />;
  };

  it("cannot be turned on in New or Edit Subnet", async () => {
    signedIn(true);
    for (const ui of [create(), edit(false)]) {
      await open(ui);
      await screen.findByRole("tab", { name: "Advanced" });
      tab("Advanced");
      expect(discoveryBox().disabled).toBe(true);
      expect(discoveryBox().title).toBe("Not available to tenant users.");
      cleanup();
    }
  });

  it("can be turned off, and back on before saving, where it is on", async () => {
    signedIn(true);
    await open(edit(true));
    await screen.findByRole("tab", { name: "Advanced" });
    tab("Advanced");
    expect(discoveryBox().disabled).toBe(false);
    fireEvent.click(discoveryBox());
    expect(discoveryBox().checked).toBe(false);
    expect(discoveryBox().disabled).toBe(false);
  });

  it("is unchanged for a user outside every tenant", async () => {
    signedIn(false);
    await open(create());
    tab("Advanced");
    expect(discoveryBox().disabled).toBe(false);
  });
});

describe("device profiling on a new lease (#6027)", () => {
  function profilingBox(): HTMLInputElement {
    const title = screen.getByText(/Device profiling \(auto-nmap/);
    return title.parentElement!.parentElement!.querySelector(
      'input[type="checkbox"]',
    )!;
  }
  const edit = (over: Partial<Subnet>) => {
    answer("ipamApi", "getSubnet", { ...subnet, ...over });
    return <EditSubnetModal subnet={subnet} onClose={() => {}} />;
  };

  it("cannot be turned on by a tenant user", async () => {
    signedIn(true);
    await open(edit({}));
    await screen.findByRole("tab", { name: "Advanced" });
    tab("Advanced");
    expect(profilingBox().disabled).toBe(true);
  });

  it("keeps preset and pace where it is already on", async () => {
    signedIn(true);
    await open(
      edit({
        auto_profile_on_dhcp_lease: true,
        auto_profile_refresh_days: 30,
        discovery_enabled: true,
      }),
    );
    await screen.findByRole("tab", { name: "Advanced" });
    tab("Advanced");
    expect(profilingBox().disabled).toBe(false);
    const preset = screen.getByDisplayValue(
      /service_and_os/,
    ) as HTMLSelectElement;
    expect(preset.disabled).toBe(true);
    expect((screen.getByDisplayValue("30") as HTMLInputElement).min).toBe("30");
    expect((screen.getByDisplayValue("360") as HTMLInputElement).min).toBe(
      "360",
    );
  });

  it("is unchanged for a user outside every tenant", async () => {
    signedIn(false);
    await open(edit({}));
    await screen.findByRole("tab", { name: "Advanced" });
    tab("Advanced");
    expect(profilingBox().disabled).toBe(false);
  });
});

describe("the DNS fields of Edit Address (#6027)", () => {
  const stored = { ...address, forward_zone_id: "z-1" } as IPAddress;
  const edit = () => {
    answer("ipamApi", "getAddress", stored);
    return <EditAddressModal address={stored} onClose={() => {}} />;
  };
  const reads = ["ipamApi.getEffectiveSubnetDns", "dnsApi.listGroups"];

  it("say the zone is not available, not hidden from their role", async () => {
    signedIn(true);
    await open(edit());
    await screen.findByText("DNS zones are not available to tenant users.");
    expect(screen.queryByText(/your role/)).toBeNull();
    await settle();
    for (const read of reads) expect(asked.has(read)).toBe(false);
  });

  it("are unchanged for a user outside every tenant", async () => {
    signedIn(false);
    await open(edit());
    await waitFor(() => {
      expect(asked.has("ipamApi.getEffectiveSubnetDns")).toBe(true);
    });
    expect(screen.queryByText(/tenant users/)).toBeNull();
  });
});

const TABS = ["DHCP Pools", "Aliases", "Address Sets", "NAT", "BGP"];

describe("the subnet's tabs (#6027)", () => {
  const detail = () => (
    <SubnetDetail
      subnet={subnet}
      onSelectSpace={() => {}}
      onSelectBlock={() => {}}
      onSubnetEdited={() => {}}
      onSubnetDeleted={() => {}}
    />
  );

  it("leave out the ones that only show a refusal", async () => {
    signedIn(true);
    await open(detail());
    screen.getByRole("tab", { name: "IP Addresses" });
    screen.getByRole("tab", { name: "Trend" });
    for (const name of TABS) {
      expect(screen.queryByRole("tab", { name })).toBeNull();
    }
  });

  it("are all there for a user outside every tenant", async () => {
    signedIn(false);
    await open(detail());
    for (const name of TABS) screen.getByRole("tab", { name });
  });
});

const address = {
  id: "a-1",
  subnet_id: "sn-1",
  address: "10.0.0.5",
  hostname: "host-a",
  description: "",
  mac_address: "02:00:00:00:00:01",
  status: "allocated",
  custom_fields: {},
  tags: {},
} as unknown as IPAddress;

const PANEL_NOTES = [
  "Network discovery data is not available to tenant users.",
  "TLS certificates are not available to tenant users.",
  "Blocklist status is not available to tenant users.",
  "The DHCP fingerprint is not available to tenant users.",
];
const PANEL_READS = [
  "networkApi.getAddressNetworkContext",
  "tlsCertsApi.list",
  "dnsblApi.byIp",
  "ipamApi.getDhcpFingerprint",
];

describe("an address's read panels (#6027)", () => {
  const detail = () => (
    <IPDetailModal
      address={address}
      canEdit
      onClose={() => {}}
      onEdit={() => {}}
      onScan={() => {}}
    />
  );

  it("say they are not available, and are not asked", async () => {
    signedIn(true);
    await open(detail());
    for (const note of PANEL_NOTES) await screen.findByText(note);
    await settle();
    for (const read of PANEL_READS) expect(asked.has(read)).toBe(false);
  });

  it("are asked for a user outside every tenant", async () => {
    signedIn(false);
    await open(detail());
    await waitFor(() => {
      for (const read of PANEL_READS) expect(asked.has(read)).toBe(true);
    });
    expect(screen.queryByText(/tenant users/)).toBeNull();
  });
});

describe("Populate from DNS (#6027)", () => {
  const button = () => (
    <PopulateFromDnsButton
      scope={{ subnet_id: "sn-1" }}
      label="10.0.0.0/24"
      onCommitted={() => {}}
    />
  );

  it("says the zone list is not available, and still previews", async () => {
    signedIn(true);
    await open(button());
    fireEvent.click(screen.getByRole("button", { name: /Populate from DNS/ }));
    screen.getByText("The zone list is not available to tenant users.");
    await settle();
    expect(asked.has("dnsApi.listGroups")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: /Preview/ }));
    await waitFor(() =>
      expect(asked.has("ipamIoApi.previewPopulateFromDns")).toBe(true),
    );
  });

  it("lists the zones for a user outside every tenant", async () => {
    signedIn(false);
    await open(button());
    fireEvent.click(screen.getByRole("button", { name: /Populate from DNS/ }));
    await waitFor(() => expect(asked.has("dnsApi.listGroups")).toBe(true));
    expect(screen.queryByText(/tenant users/)).toBeNull();
  });
});
