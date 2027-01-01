/**
 * @vitest-environment jsdom
 *
 * A preview-then-commit form offers its commit only while the settings are
 * the ones the preview was made with (#6913). Each form is held to the two
 * ways in: a setting changed after the preview, and a preview that answers
 * after a setting was changed. Where the commit sends the settings, it sends
 * the previewed ones.
 */
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const server = vi.hoisted(() => ({
  answers: {} as Record<string, (...args: unknown[]) => unknown>,
  calls: {} as Record<string, unknown[][]>,
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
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
                    const key = `${name}.${method}`;
                    (server.calls[key] ??= []).push(args);
                    // Anything a test does not answer stays pending.
                    return server.answers[key]
                      ? server.answers[key](...args)
                      : new Promise(() => {});
                  },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});
vi.mock("@/hooks/usePermissions", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/usePermissions")>()),
  usePermissions: () => ({
    can: () => true,
    isSuperadmin: true,
    isLoading: false,
  }),
}));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));
vi.mock("@/hooks/useModuleOn", () => ({ useModuleOn: () => true }));
vi.mock("./admin/BackupSectionsPicker", () => ({
  BackupSectionsPicker: () => null,
}));
vi.mock("./admin/FactoryResetSection", () => ({
  FactoryResetSection: () => null,
}));
vi.mock("./admin/RestoreDrillsSection", () => ({
  RestoreDrillsSection: () => null,
}));

import { BackupPage } from "./admin/BackupPage";
import { DnsCutoverCard } from "./admin/CutoverPage";
import { DHCPImportPage } from "./admin/DHCPImportPage";
import { DNSImportPage } from "./admin/DNSImportPage";
import { NetBoxImportPage } from "./admin/NetBoxImportPage";
import { CertificatesTab } from "./appliance/CertificatesTab";
import { ApplyTemplateModal } from "./dns/ApplyTemplateModal";
import { ImportZoneModal } from "./dns/DNSPage";
import { ZoneSpreadsheetImportModal } from "./dns/ZoneSpreadsheetImportModal";
import { BulkAllocateModal } from "./ipam/BulkAllocateModal";
import { AddressImportModal, ImportModal } from "./ipam/ImportExportModals";
import { PopulateFromDnsButton } from "./ipam/PopulateFromDnsModal";
import { ResizeBlockModal, ResizeSubnetModal } from "./ipam/ResizeModals";
import { MergeSubnetModal, SplitSubnetModal } from "./ipam/SubnetOpsModals";
import { ImportModal as DicomImportModal } from "./network/DICOMPage";
import { BulkAllocateModal as MulticastModal } from "./network/MulticastGroupsPage";
import { NetworkImportModal } from "./network/NetworkImportExportModal";
import { BlockSyncPage } from "./security/BlockSyncPage";

beforeEach(() => {
  server.answers = {};
  server.calls = {};
});
afterEach(cleanup);

// ── helpers ──────────────────────────────────────────────────────────

const answer = (key: string, value: unknown) => {
  server.answers[key] = () => Promise.resolve(value);
};

/** Holds a request back until the returned function is called. */
function held(key: string) {
  const waiting: ((v: unknown) => void)[] = [];
  server.answers[key] = () => new Promise((r) => waiting.push(r));
  return async (value: unknown) => {
    await waitFor(() => expect(waiting.length).toBeGreaterThan(0));
    await act(async () => waiting.shift()!(value));
  };
}

const sent = (key: string) => server.calls[key] ?? [];

/** Holds a request back until the returned function refuses it. */
function refusedLater(key: string) {
  let refuse: ((e: Error) => void) | undefined;
  server.answers[key] = () => new Promise((_, reject) => (refuse = reject));
  return async () => {
    await waitFor(() => expect(refuse).toBeDefined());
    await act(async () => refuse!(new Error("refused by the server")));
  };
}
/** Off by itself or by a disabled fieldset around it. */
const locked = (el: Element) => el.matches(":disabled");

async function show(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
  await act(async () => {});
  return view;
}

const change = async (el: Element, value: string) => {
  await act(async () => {
    fireEvent.change(el, { target: { value } });
  });
};
const click = async (el: Element) => {
  await act(async () => {
    fireEvent.click(el);
  });
};
const pick = async (el: Element, file: File) => {
  await act(async () => {
    fireEvent.change(el, { target: { files: [file] } });
  });
};
const button = (name: string | RegExp) =>
  screen.getByRole("button", { name }) as HTMLButtonElement;
/** A commit control that is absent or off is not offered. */
function offered(name: string | RegExp): boolean {
  const el = screen.queryByRole("button", { name }) as HTMLButtonElement | null;
  return !!el && !el.disabled;
}
const field = (name: string | RegExp) => screen.getByLabelText(name);

const groups = [
  { id: "g1", name: "first" },
  { id: "g2", name: "second" },
];
const file = (name = "a.zip") => new File(["x"], name);

// ── DNS import ───────────────────────────────────────────────────────

const dnsPreview = {
  source: "bind9",
  zones: [],
  conflicts: [
    {
      zone_name: "example.net.",
      action: "skip",
      existing_zone_id: "z1",
      existing_record_count: 1,
    },
  ],
  warnings: [],
  total_records: 0,
  record_type_histogram: {},
};

const dnsTabs = [
  {
    tab: "BIND9",
    preview: "dnsImportApi.bind9Preview",
    commit: "dnsImportApi.bind9Commit",
    fill: async () => pick(field("Archive"), file()),
  },
  {
    tab: "Cloud",
    preview: "dnsImportApi.cloudDNSPreview",
    commit: "dnsImportApi.cloudDNSCommit",
    fill: async () => change(field("Cloud DNS server"), "srv"),
  },
  {
    tab: "PowerDNS",
    preview: "dnsImportApi.powerDNSPreview",
    commit: "dnsImportApi.powerDNSCommit",
    fill: async () => {
      await change(field("API URL"), "http://pdns.example:8081");
      await change(field("API key"), "k");
    },
  },
  {
    tab: "Technitium",
    preview: "dnsImportApi.technitiumPreview",
    commit: "dnsImportApi.technitiumCommit",
    fill: async () => {
      await change(field("API URL"), "http://tech.example:5380");
      await change(field("API key"), "k");
    },
  },
  {
    tab: "Windows DNS",
    preview: "dnsImportApi.windowsDNSPreview",
    commit: "dnsImportApi.windowsDNSCommit",
    fill: async () => change(field("Windows DNS server"), "srv"),
  },
];

async function dnsForm(t: (typeof dnsTabs)[number]) {
  const server_ = {
    id: "srv",
    name: "srv",
    group_name: "first",
    host: "192.0.2.1",
    driver: "cloudflare",
    has_credentials: true,
  };
  answer("dnsApi.listGroups", groups);
  answer("dnsApi.listViews", [{ id: "v1", name: "inside" }]);
  answer("dnsImportApi.windowsDNSServers", [server_]);
  answer("dnsImportApi.cloudDNSServers", [server_]);
  await show(<DNSImportPage />);
  await click(screen.getByRole("tab", { name: new RegExp(`^${t.tab}`) }));
  await screen.findAllByRole("option", { name: "first" });
  await t.fill();
  await change(field("Target server group"), "g1");
}

describe.each(dnsTabs)("DNS import, $tab", (t) => {
  it("drops the preview when the target group changes", async () => {
    answer(t.preview, dnsPreview);
    await dnsForm(t);
    await click(button("Preview import"));
    expect(offered("Commit import")).toBe(true);

    await change(field("Target server group"), "g2");
    expect(offered("Commit import")).toBe(false);
    // Changing back does not bring the old rows and decisions back.
    await change(field("Target server group"), "g1");
    expect(offered("Commit import")).toBe(false);
  });

  it("does not show a preview that answers after the group changed", async () => {
    const reply = held(t.preview);
    await dnsForm(t);
    await click(button("Preview import"));
    await change(field("Target server group"), "g2");
    await reply(dnsPreview);
    expect(offered("Commit import")).toBe(false);
  });

  it("commits to the previewed group and view", async () => {
    answer(t.preview, dnsPreview);
    await dnsForm(t);
    await change(await screen.findByLabelText(/Target view/), "v1");
    await click(button("Preview import"));
    await click(button("Commit import"));
    expect(sent(t.commit)[0]).toEqual([
      expect.objectContaining({
        target_group_id: "g1",
        target_view_id: "v1",
      }),
    ]);
  });

  it("locks the settings while a commit runs, and keeps a refused preview", async () => {
    answer(t.preview, dnsPreview);
    const refuse = refusedLater(t.commit);
    await dnsForm(t);
    await click(button("Preview import"));
    expect(locked(field("Target server group"))).toBe(false);
    await click(button("Commit import"));
    expect(locked(field("Target server group"))).toBe(true);
    await refuse();
    expect(locked(field("Target server group"))).toBe(false);
    expect(screen.getByText(/refused by the server/)).toBeTruthy();
    expect(offered("Commit import")).toBe(true);
  });

  it("drops the preview when the target view changes", async () => {
    answer(t.preview, dnsPreview);
    await dnsForm(t);
    await click(button("Preview import"));
    await change(await screen.findByLabelText(/Target view/), "v1");
    expect(offered("Commit import")).toBe(false);
  });
});

// ── DHCP import ──────────────────────────────────────────────────────

const dhcpPreview = {
  source: "kea",
  scopes: [],
  conflicts: [],
  client_classes: [],
  warnings: [],
  unsupported: [],
  total_pools: 0,
  total_statics: 0,
};

const dhcpTabs = [
  { tab: "Kea", preview: "dhcpImportApi.keaPreview" },
  { tab: "ISC", preview: "dhcpImportApi.iscPreview" },
  { tab: "Windows DHCP", preview: "dhcpImportApi.windowsPreview" },
];

async function dhcpForm(tab: string) {
  answer("dhcpApi.listGroups", groups);
  answer("ipamApi.listSpaces", [
    { id: "s1", name: "space-one" },
    { id: "s2", name: "space-two" },
  ]);
  answer("ipamApi.listBlocks", [
    { id: "b1", name: "block", network: "10.0.0.0/8" },
  ]);
  answer("dhcpImportApi.runs", []);
  answer("dhcpImportApi.windowsServers", [
    { id: "srv", name: "srv", host: "192.0.2.1", has_credentials: true },
  ]);
  await show(<DHCPImportPage />);
  await click(screen.getByRole("tab", { name: new RegExp(`^${tab}`) }));
  await screen.findAllByRole("option", { name: "first" });
  if (tab === "Windows DHCP") {
    await change(field("Windows DHCP server"), "srv");
  } else {
    await pick(field("Config file"), file("kea.conf"));
  }
  await change(field("Target DHCP server group"), "g1");
}

describe.each(dhcpTabs)("DHCP import, $tab", ({ tab, preview }) => {
  it.each([
    ["the group", async () => change(field("Target DHCP server group"), "g2")],
    ["the IP space", async () => change(field("IP space"), "s1")],
    [
      "the parent block",
      async () => change(field("Parent block (for new subnets)"), "b1"),
    ],
  ])("drops the preview when %s changes", async (what, edit) => {
    answer(preview, dhcpPreview);
    await dhcpForm(tab);
    if (what === "the parent block") await change(field("IP space"), "s2");
    await click(button("Preview import"));
    expect(offered("Commit import")).toBe(true);
    await edit();
    expect(offered("Commit import")).toBe(false);
  });

  it("locks the settings while a commit runs, and keeps a refused preview", async () => {
    answer(preview, dhcpPreview);
    const refuse = refusedLater("dhcpImportApi.commit");
    await dhcpForm(tab);
    await click(button("Preview import"));
    await click(button("Commit import"));
    expect(locked(field("Target DHCP server group"))).toBe(true);
    await refuse();
    expect(locked(field("Target DHCP server group"))).toBe(false);
    expect(screen.getByText(/refused by the server/)).toBeTruthy();
    expect(offered("Commit import")).toBe(true);
  });

  it("does not show a preview that answers after the group changed", async () => {
    const reply = held(preview);
    await dhcpForm(tab);
    await click(button("Preview import"));
    await change(field("Target DHCP server group"), "g2");
    await reply(dhcpPreview);
    expect(offered("Commit import")).toBe(false);
  });
});

// ── IPAM CSV imports ─────────────────────────────────────────────────

const csvPreview = {
  creates: [],
  updates: [],
  conflicts: [],
  errors: [],
  summary: { creates: 0, updates: 0, conflicts: 1, errors: 0 },
};
const spaces = [
  { id: "s1", name: "space-one" },
  { id: "s2", name: "space-two" },
] as never;

const ipamImports = [
  {
    name: "Import subnets",
    preview: "ipamIoApi.preview",
    commit: "ipamIoApi.commit",
    modal: () => (
      <ImportModal spaces={spaces} onClose={() => {}} onCommitted={() => {}} />
    ),
    edits: [
      ["the space", async () => change(field("Target IP Space"), "s2")],
      [
        "the strategy",
        async () => change(field("Conflict strategy"), "overwrite"),
      ],
      ["the file", async () => pick(field(/^File/), file("b.csv"))],
    ],
  },
  {
    name: "Import IP addresses",
    preview: "ipamIoApi.previewAddresses",
    commit: "ipamIoApi.commitAddresses",
    modal: () => (
      <AddressImportModal
        subnet={{ id: "n1", network: "10.0.0.0/24" } as never}
        onClose={() => {}}
        onCommitted={() => {}}
      />
    ),
    edits: [
      [
        "the strategy",
        async () => change(field("Conflict strategy"), "overwrite"),
      ],
      ["the file", async () => pick(field(/^File/), file("b.csv"))],
    ],
  },
] as const;

describe.each(ipamImports)("$name", ({ modal, preview, commit, edits }) => {
  const open = async () => {
    await show(modal());
    await pick(field(/^File/), file("a.csv"));
  };

  it.each(edits)("drops the preview when %s changes", async (_what, edit) => {
    answer(preview, csvPreview);
    await open();
    await click(button("Preview"));
    expect(offered("Commit import")).toBe(true);
    await edit();
    expect(offered("Commit import")).toBe(false);
  });

  it("does not show a preview that answers after a change", async () => {
    const reply = held(preview);
    await open();
    await click(button("Preview"));
    await change(field("Conflict strategy"), "overwrite");
    await reply(csvPreview);
    expect(offered("Commit import")).toBe(false);
  });

  it("locks the settings while a commit runs, and keeps a refused preview", async () => {
    answer(preview, csvPreview);
    const refuse = refusedLater(commit);
    await open();
    await click(button("Preview"));
    await click(button("Commit import"));
    expect(locked(field("Conflict strategy"))).toBe(true);
    expect(locked(field(/^File/))).toBe(true);
    expect(locked(button("Close"))).toBe(false);
    await refuse();
    expect(locked(field("Conflict strategy"))).toBe(false);
    expect(screen.getByText(/refused by the server/)).toBeTruthy();
    expect(offered("Commit import")).toBe(true);
  });

  it("commits with the previewed strategy", async () => {
    answer(preview, csvPreview);
    await open();
    await change(field("Conflict strategy"), "skip");
    await click(button("Preview"));
    await click(button("Commit import"));
    expect(sent(commit)[0][1]).toEqual(
      expect.objectContaining({ strategy: "skip" }),
    );
  });
});

// ── DICOM, network devices ───────────────────────────────────────────

const dicomPreview = {
  rows: [],
  create_count: 0,
  update_count: 0,
  skip_count: 1,
  error_count: 0,
};

describe("DICOM AE table import", () => {
  const open = async () => {
    await show(<DicomImportModal onClose={() => {}} />);
    await change(field("CSV"), "AE Title\nCT1");
  };
  const edits = [
    ["the text", async () => change(field("CSV"), "AE Title\nCT2")],
    ["a column", async () => change(field("Vendor"), "Make")],
    ["Overwrite", async () => click(field(/Overwrite existing AE Titles/))],
  ] as const;

  it.each(edits)("drops the preview when %s changes", async (_what, edit) => {
    answer("dicomApi.importPreview", dicomPreview);
    await open();
    await click(button("Preview"));
    expect(offered("Import")).toBe(true);
    await edit();
    expect(offered("Import")).toBe(false);
    expect(screen.queryByText("1 to skip")).toBeNull();
  });

  it("locks the settings while a commit runs, and keeps a refused preview", async () => {
    answer("dicomApi.importPreview", dicomPreview);
    const refuse = refusedLater("dicomApi.importCommit");
    await open();
    await click(button("Preview"));
    await click(button("Import"));
    await waitFor(() => expect(locked(field("CSV"))).toBe(true));
    expect(locked(button("Cancel"))).toBe(false);
    await refuse();
    expect(locked(field("CSV"))).toBe(false);
    expect(screen.getByText(/refused by the server/)).toBeTruthy();
    expect(offered("Import")).toBe(true);
  });

  it("does not show a preview that answers after a change", async () => {
    const reply = held("dicomApi.importPreview");
    await open();
    await click(button("Preview"));
    await click(field(/Overwrite existing AE Titles/));
    await reply(dicomPreview);
    expect(offered("Import")).toBe(false);
  });
});

describe("Network Devices import", () => {
  const csv = "name,ip_address,ip_space_name\nsw1,192.0.2.1,space-one";
  const community = () => field("Default community (v1/v2c)");
  const open = async () => {
    answer("ipamApi.listSpaces", [{ id: "s1", name: "space-one" }]);
    answer("networkApi.createDevice", {});
    await show(<NetworkImportModal onClose={() => {}} />);
    await change(screen.getByPlaceholderText("…or paste CSV here"), csv);
    await click(button("Preview"));
  };

  it("does not send rows built with an earlier community", async () => {
    await open();
    await change(community(), "secret");
    expect(offered(/^Import \d+ device/)).toBe(false);

    await click(button("Preview"));
    await click(button("Import 1 device"));
    expect(sent("networkApi.createDevice")).toHaveLength(1);
    expect(sent("networkApi.createDevice")[0][0]).toEqual(
      expect.objectContaining({ community: "secret" }),
    );
    // What the import did stays on screen after a later change.
    await change(community(), "other");
    expect(screen.getByText("created")).toBeTruthy();
    expect(offered(/^Import \d+ device/)).toBe(false);
  });

  it("locks the settings while the import runs", async () => {
    await open();
    server.answers["networkApi.createDevice"] = () => new Promise(() => {});
    await click(button("Import 1 device"));
    await waitFor(() => expect(locked(community())).toBe(true));
    expect(locked(screen.getByPlaceholderText("…or paste CSV here"))).toBe(
      true,
    );
  });

  it("drops the rows when the CSV changes", async () => {
    await open();
    await change(
      screen.getByPlaceholderText("…or paste CSV here"),
      `${csv}\nsw2,192.0.2.2,space-one`,
    );
    expect(offered(/^Import \d+ device/)).toBe(false);
  });
});

// ── NetBox ───────────────────────────────────────────────────────────

const netboxPreview = {
  customers: [],
  sites: [],
  vrfs: [],
  spaces: [{ name: "nb" }],
  vlans: [],
  blocks: [],
  subnets: [],
  addresses: [],
  conflicts: [],
  warnings: [],
};

describe("NetBox import", () => {
  const open = async () => {
    await show(<NetBoxImportPage />);
    await change(field("Base URL"), "https://netbox.example");
    await change(field("API token"), "t");
  };

  it.each([
    ["the address", async () => change(field("Base URL"), "https://x.example")],
    ["a filter", async () => change(field("Status"), "active")],
    ["TLS checking", async () => click(field("Verify TLS certificate"))],
  ])("drops the preview when %s changes", async (_what, edit) => {
    answer("netboxImportApi.preview", netboxPreview);
    await open();
    await click(button("Preview import"));
    expect(offered("Commit import")).toBe(true);
    await edit();
    expect(offered("Commit import")).toBe(false);
  });

  it("locks the settings while a commit runs, and keeps a refused preview", async () => {
    answer("netboxImportApi.preview", netboxPreview);
    const refuse = refusedLater("netboxImportApi.commit");
    await open();
    await click(button("Preview import"));
    await click(button("Commit import"));
    const confirm = screen.getAllByRole("button", { name: "Commit import" });
    await click(confirm[confirm.length - 1]);
    expect(locked(field("Base URL"))).toBe(true);
    await refuse();
    expect(locked(field("Base URL"))).toBe(false);
    expect(screen.getByText(/refused by the server/)).toBeTruthy();
    expect(offered("Commit import")).toBe(true);
  });

  it("does not show a preview that answers after a change", async () => {
    const reply = held("netboxImportApi.preview");
    await open();
    await click(button("Preview import"));
    await change(field("Status"), "active");
    await reply(netboxPreview);
    expect(offered("Commit import")).toBe(false);
  });
});

// ── subnet and block operations ──────────────────────────────────────

const subnet = { id: "n1", network: "10.0.0.0/24" } as never;
const splitPreview = { conflicts: [], warnings: [], children: [] };

describe("Split subnet", () => {
  const prefix = () => field("New child prefix length");

  it("does not show a preview that answers after the prefix changed", async () => {
    const reply = held("ipamApi.splitSubnetPreview");
    await show(<SplitSubnetModal subnet={subnet} onClose={() => {}} />);
    await click(button("Preview"));
    await change(prefix(), "28");
    await reply(splitPreview);
    expect(screen.queryByLabelText(/Type the parent CIDR/)).toBeNull();
  });

  it("drops the preview when the prefix changes", async () => {
    answer("ipamApi.splitSubnetPreview", splitPreview);
    await show(<SplitSubnetModal subnet={subnet} onClose={() => {}} />);
    await click(button("Preview"));
    expect(screen.getByLabelText(/Type the parent CIDR/)).toBeTruthy();
    await change(prefix(), "28");
    expect(screen.queryByLabelText(/Type the parent CIDR/)).toBeNull();
  });

  it("commits the previewed prefix", async () => {
    answer("ipamApi.splitSubnetPreview", splitPreview);
    await show(<SplitSubnetModal subnet={subnet} onClose={() => {}} />);
    await click(button("Preview"));
    await change(field(/Type the parent CIDR/), "10.0.0.0/24");
    await click(button("Confirm split"));
    expect(sent("ipamApi.splitSubnetCommit")[0][1]).toEqual({
      new_prefix_length: 25,
      confirm_cidr: "10.0.0.0/24",
    });
  });
});

describe("Split subnet over the limit (#7444)", () => {
  const large = { id: "n2", network: "2001:db8::/64" } as never;
  const prefix = () => field("New child prefix length");

  it("names the number and the limit and does not offer Preview", async () => {
    await show(<SplitSubnetModal subnet={large} onClose={() => {}} />);
    await change(prefix(), "126");
    expect(screen.getByRole("alert").textContent).toContain(
      "too many subnets: 4,611,686,018,427,387,904. One split makes at most 1,024",
    );
    expect(screen.getByRole("alert").textContent).toContain("is /74.");
    expect(button("Preview")).toHaveProperty("disabled", true);
  });

  it.each(["9999999999", "1261", "", "64", "70.5"])(
    "asks for a length there is when %j is typed",
    async (typed) => {
      await show(<SplitSubnetModal subnet={large} onClose={() => {}} />);
      await change(prefix(), typed);
      expect((prefix() as HTMLInputElement).value).toBe(typed);
      expect(screen.getByRole("alert").textContent).toBe(
        "Enter a prefix length from /65 to /74.",
      );
      expect(button("Preview")).toHaveProperty("disabled", true);
    },
  );

  it("offers Preview at the limit", async () => {
    await show(<SplitSubnetModal subnet={large} onClose={() => {}} />);
    await change(prefix(), "74");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(button("Preview")).toHaveProperty("disabled", false);
  });
});

describe("Merge subnet", () => {
  const merged = {
    merged_cidr: "10.0.0.0/23",
    source_subnets: [],
    conflicts: [],
    warnings: [],
  };
  const open = async () => {
    await show(
      <MergeSubnetModal
        subnet={subnet}
        candidateSiblings={[
          { id: "n2", network: "10.0.1.0/24" } as never,
          { id: "n3", network: "10.0.2.0/24" } as never,
        ]}
        onClose={() => {}}
      />,
    );
    await click(field("Merge with 10.0.1.0/24"));
    await click(button("Preview merge"));
  };

  it("does not show a preview that answers after the siblings changed", async () => {
    const reply = held("ipamApi.mergeSubnetPreview");
    await open();
    await click(field("Merge with 10.0.2.0/24"));
    await reply(merged);
    expect(offered("Confirm merge")).toBe(false);
    expect(screen.queryByLabelText(/Type the merged CIDR/)).toBeNull();
  });

  it("keeps the preview while confirming, and drops it on a new sibling", async () => {
    answer("ipamApi.mergeSubnetPreview", merged);
    await open();
    await change(field(/Type the merged CIDR/), "10.0.0.0/23");
    expect(offered("Confirm merge")).toBe(true);
    await click(field("Merge with 10.0.2.0/24"));
    expect(screen.queryByLabelText(/Type the merged CIDR/)).toBeNull();
  });
});

const resizePreview = {
  reverse_zones_existing: [],
  reverse_zones_will_be_created: [],
  child_blocks: [],
  child_subnets: [],
  new_cidr: "10.0.0.0/23",
  old_cidr: "10.0.0.0/24",
  conflicts: [],
  warnings: [],
  placeholders_default_named: [],
  placeholders_renamed: [],
};

describe.each([
  [
    "Resize subnet",
    "ipamApi.resizeSubnetPreview",
    () => <ResizeSubnetModal subnet={subnet} onClose={() => {}} />,
  ],
  [
    "Resize block",
    "ipamApi.resizeBlockPreview",
    () => <ResizeBlockModal block={subnet} onClose={() => {}} />,
  ],
])("%s", (_name, preview, modal) => {
  it("keeps the preview while confirming, and drops it on a new CIDR", async () => {
    answer(preview, {
      ...resizePreview,
      affected_dhcp_scopes: 0,
      total_ips_before: 256,
      total_ips_after: 512,
    });
    await show(modal());
    await change(field("New CIDR"), "10.0.0.0/23");
    await click(button("Preview"));
    await change(field(/to confirm/i), "10.0.0.0/23");
    expect(offered(/^Resize (subnet|block)$/)).toBe(true);
    await change(field("New CIDR"), "10.0.0.0/16");
    expect(screen.queryByText("Blast radius")).toBeNull();
    expect(offered(/^Resize (subnet|block)$/)).toBe(false);
  });

  it("does not show a preview that answers after the CIDR changed", async () => {
    const reply = held(preview);
    await show(modal());
    await change(field("New CIDR"), "10.0.0.0/23");
    await click(button("Preview"));
    await change(field("New CIDR"), "10.0.0.0/16");
    await reply(resizePreview);
    expect(screen.queryByText("Blast radius")).toBeNull();
  });
});

describe("Bulk allocate addresses", () => {
  it("stays on the form when the answer is for an earlier range", async () => {
    const reply = held("ipamApi.bulkAllocatePreview");
    answer("ipamApi.getEffectiveSubnetDns", { dns_group_ids: [] });
    await show(
      <BulkAllocateModal
        subnet={{ id: "n1", network: "10.0.0.0/24", name: "" } as never}
        onClose={() => {}}
      />,
    );
    // No DNS zone here, so no records are asked for.
    await click(screen.getByRole("checkbox", { name: /DNS/ }));
    await click(button("Preview"));
    await change(field("Range end"), "10.0.0.40");
    await reply({
      total: 11,
      will_create: 11,
      sample: [],
      conflicts_in_use: 0,
      conflicts_in_pool: 0,
      conflicts_fqdn: 0,
      warnings: [],
    });
    expect(screen.queryByRole("button", { name: /^Allocate/ })).toBeNull();
    expect(field("Range end")).toBeTruthy();
  });
});

describe("Bulk allocate multicast groups", () => {
  const preview = { items: [], conflict_count: 0 };
  const open = async () =>
    show(
      <MulticastModal
        spaces={[{ id: "s1", name: "one" } as never]}
        onClose={() => {}}
      />,
    );

  it("does not show a preview that answers after the count changed", async () => {
    const reply = held("multicastApi.bulkAllocatePreview");
    await open();
    await click(button("Preview"));
    await change(field("Count (max 256)"), "200");
    await reply(preview);
    expect(offered("Commit")).toBe(false);
  });

  it("drops the preview when the count changes", async () => {
    answer("multicastApi.bulkAllocatePreview", preview);
    await open();
    await click(button("Preview"));
    expect(offered("Commit")).toBe(true);
    await change(field("Count (max 256)"), "200");
    expect(offered("Commit")).toBe(false);
  });

  it("asks for a new preview when the application changes", async () => {
    answer("multicastApi.bulkAllocatePreview", preview);
    await open();
    await click(button("Preview"));
    expect(offered("Commit")).toBe(true);
    await change(field("Application"), "video");
    expect(offered("Commit")).toBe(false);
  });
});

describe("Populate from DNS", () => {
  it("does not show a preview that answers after the status changed", async () => {
    const reply = held("ipamIoApi.previewPopulateFromDns");
    answer("dnsApi.listGroups", []);
    await show(
      <PopulateFromDnsButton
        scope={{ subnet_id: "n1" }}
        label="x"
        onCommitted={() => {}}
      />,
    );
    await click(screen.getByRole("button", { name: /DNS/ }));
    await click(button("Preview"));
    await change(field("Status"), "reserved");
    await reply({
      counts: { new: 2 },
      rows: [],
      items: [],
      total_items: 0,
      outside: [],
      outside_total: 0,
      dynamic_unknown: 0,
    });
    expect(offered("Populate IPAM")).toBe(false);
  });
});

// ── zone file, spreadsheet, template ─────────────────────────────────

const zone = { id: "z1", name: "example.net." } as never;

describe("Zone file import", () => {
  const preview = {
    record_count: 1,
    soa_detected: false,
    to_create: [],
    to_update: [],
    to_delete: [],
    unchanged: 0,
    skipped: [],
  };
  const paste = () => screen.getByPlaceholderText(/\$ORIGIN/);
  const open = async () => {
    await show(<ImportZoneModal groupId="g1" zone={zone} onClose={() => {}} />);
    await change(paste(), "a 60 IN A 192.0.2.1");
  };

  it.each([
    ["the text", async () => change(paste(), "b 60 IN A 192.0.2.2")],
    ["the strategy", async () => change(field("Conflict strategy"), "replace")],
  ])("drops the preview when %s changes", async (_what, edit) => {
    answer("dnsApi.importZonePreview", preview);
    await open();
    await click(button("Preview"));
    expect(offered(/^Commit|^Import/)).toBe(true);
    await edit();
    expect(offered(/^Commit|^Import/)).toBe(false);
  });

  it("does not show a preview that answers after the text changed", async () => {
    const reply = held("dnsApi.importZonePreview");
    await open();
    await click(button("Preview"));
    await change(paste(), "b 60 IN A 192.0.2.2");
    await reply(preview);
    expect(offered(/^Commit|^Import/)).toBe(false);
  });
});

describe("Zone spreadsheet import", () => {
  const preview = {
    format: "csv",
    row_count: 1,
    examples_ignored: 0,
    errors: [],
    to_create: [],
    to_update: [],
    to_delete: [],
    unchanged: [],
    skipped: [],
  };
  const open = async () => {
    await show(
      <ZoneSpreadsheetImportModal
        groupId="g1"
        zone={zone}
        onClose={() => {}}
      />,
    );
    await pick(field("File"), file("a.csv"));
    await click(button("Preview"));
  };

  it("does not show a preview that answers after the mode changed", async () => {
    const reply = held("dnsApi.importZoneSheetPreview");
    await open();
    await change(field("Mode"), "replace");
    await reply(preview);
    expect(screen.queryByText(/Read 1 row/)).toBeNull();
  });

  it("drops the preview when the mode changes", async () => {
    answer("dnsApi.importZoneSheetPreview", preview);
    await open();
    expect(screen.getByText(/Read 1 row/)).toBeTruthy();
    await change(field("Mode"), "replace");
    expect(screen.queryByText(/Read 1 row/)).toBeNull();
  });
});

describe("Apply template", () => {
  const result = { items: [], add: 1, conflict: 0, unsupported: 0 };
  const open = async () => {
    answer("dnsApi.listZoneTemplates", {
      templates: [
        {
          id: "t",
          name: "Mail",
          category: "mail",
          description: "",
          record_count: 1,
          parameters: [{ key: "host", label: "Host", required: true }],
        },
      ],
    });
    await show(
      <ApplyTemplateModal groupId="g1" zone={zone} onClose={() => {}} />,
    );
    await click(await screen.findByRole("button", { name: /Mail/ }));
    await change(field("Host *"), "one.example");
    await click(button("Preview"));
  };

  it("does not show a preview that answers after a value changed", async () => {
    const reply = held("dnsApi.previewApplyTemplate");
    await open();
    await change(field("Host *"), "two.example");
    await reply(result);
    expect(offered(/^Apply \d/)).toBe(false);
  });

  it("drops the preview when a value changes", async () => {
    answer("dnsApi.previewApplyTemplate", result);
    await open();
    expect(offered(/^Apply \d/)).toBe(true);
    await change(field("Host *"), "two.example");
    expect(offered(/^Apply \d/)).toBe(false);
  });
});

// ── other previews that a button depends on ──────────────────────────

describe("Cutover TTL pre-flight", () => {
  it("drops the preview when the target TTL changes", async () => {
    answer("cutoverApi.previewTtl", {
      target_ttl: 300,
      changed: 1,
      unchanged: 0,
      zone_current: {},
      zone_after: {},
      warnings: [],
      records: [],
    });
    await show(
      <DnsCutoverCard
        planId="p"
        item={
          {
            id: "i",
            source_ref: "example.net",
            stage: "planned",
            blockers: [],
          } as never
        }
      />,
    );
    await click(button("Preview"));
    expect(screen.getByText("preview")).toBeTruthy();
    await change(field("Target TTL (s)"), "60");
    expect(screen.queryByText("preview")).toBeNull();
  });
});

describe("New network block", () => {
  const open = async () => {
    answer("blockSyncApi.listTargets", []);
    answer("blockSyncApi.listBlocks", []);
    await show(<BlockSyncPage />);
    await click(button(/New block/));
    await change(field("Value"), "192.0.2.10");
    await click(button("Preview"));
  };

  it("keeps the preview for a new reason, and drops it for a new value", async () => {
    answer("blockSyncApi.previewBlock", []);
    await open();
    await change(field("Reason"), "other");
    expect(screen.getByText(/No armed targets/)).toBeTruthy();
    await change(field("Value"), "192.0.2.11");
    expect(screen.queryByText(/No armed targets/)).toBeNull();
  });

  it("does not show a preview that answers after the value changed", async () => {
    const reply = held("blockSyncApi.previewBlock");
    await open();
    await change(field("Value"), "192.0.2.11");
    await reply([]);
    expect(screen.queryByText(/No armed targets/)).toBeNull();
  });
});

describe("ACME domain check", () => {
  const checked = [{ domain: "a.example.com", managed: true }];
  const open = async () => {
    answer("applianceTlsApi.list", []);
    answer("applianceAcmeApi.listOrders", []);
    answer("applianceAcmeApi.getAccount", null);
    await show(<CertificatesTab />);
    await click(await screen.findByText("Issue via Let's Encrypt"));
    await click(screen.getByRole("tab", { name: /Domains/ }));
    const domains = screen.getByRole("textbox", { name: /domain/i });
    await change(domains, "a.example.com");
    await click(button(/Check which domains/));
    return domains;
  };

  it("does not show a check that answers after the domains changed", async () => {
    const reply = held("applianceAcmeApi.preview");
    const domains = await open();
    await change(domains, "b.example.com");
    await reply(checked);
    expect(screen.queryByText(/solvable automatically/)).toBeNull();
  });

  it("drops the check when the domains change", async () => {
    answer("applianceAcmeApi.preview", checked);
    const domains = await open();
    expect(screen.getByText(/solvable automatically/)).toBeTruthy();
    // A new line adds no domain.
    await change(domains, "a.example.com\n");
    expect(screen.getByText(/solvable automatically/)).toBeTruthy();
    await change(domains, "b.example.com");
    expect(screen.queryByText(/solvable automatically/)).toBeNull();
  });
});

describe("Restore from backup", () => {
  it("does not take a slow manifest for a file picked before this one", async () => {
    const reply = held("backupApi.previewManifest");
    const { container } = await show(<BackupPage />);
    const input = container.querySelector('input[type="file"]')!;
    await pick(input, file("old.zip"));
    await pick(input, file("new.zip"));
    await reply({
      manifest: { format: "spatiumddi-backup", format_version: 2 },
      archive_bytes: 4242,
      format_recognised: false,
      restorable: false,
      restore_refusal: "the old archive's refusal",
      dump_format: "custom",
    });
    expect(screen.queryByText(/the old archive's refusal/)).toBeNull();
  });
});
