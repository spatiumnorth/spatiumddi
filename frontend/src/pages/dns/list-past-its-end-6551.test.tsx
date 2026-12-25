/**
 * @vitest-environment jsdom
 *
 * A list whose page is past its end goes to its last page (#6551): deleting
 * the only row of page 2 used to leave the list on a page that no longer
 * exists, reading that there is nothing, with no page button to leave it by.
 * The rule waits for the page's own answer.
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
import { useState, type ReactNode } from "react";

import { Pager } from "@/components/ui/pager";
import type {
  DHCPServer,
  DNSBlockList,
  DNSServerGroup,
  DNSZone,
} from "@/lib/api";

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

const { BlocklistDetail, RecordsTab, ZoneDetailView } =
  await import("./DNSPage");
const { LeasesTab } = await import("@/pages/dhcp/DHCPPage");
const { StaleIPReportPage } = await import("@/pages/ipam/StaleIPReportPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

vi.setConfig({ testTimeout: 30_000 });

const STAMP = "2026-10-31T00:00:00Z";

function client() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } });
}

function show(ui: ReactNode, qc = client()) {
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

function signIn() {
  answers.authApi = {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  };
}

const GROUP = {
  id: "grp-1",
  name: "sheet-walk",
  description: "",
  group_type: "internal",
  default_view: null,
  is_recursive: false,
  catalog_zones_enabled: false,
  catalog_zone_name: "",
  server_drivers: ["bind9"],
  created_at: STAMP,
  modified_at: STAMP,
};

const ZONE = {
  id: "zone-1",
  group_id: "grp-1",
  view_id: null,
  name: "sheet.test.",
  zone_type: "primary",
  kind: "forward",
  ttl: 3600,
  refresh: 86400,
  retry: 7200,
  expire: 3600000,
  minimum: 3600,
  primary_ns: "ns1.sheet.test.",
  admin_email: "admin.sheet.test.",
  is_auto_generated: false,
  linked_subnet_id: null,
  dnssec_enabled: false,
  dnssec_ds_records: null,
  dnssec_synced_at: null,
  color: null,
  last_serial: 1,
  last_pushed_at: null,
  allow_query: null,
  allow_transfer: null,
  also_notify: null,
  notify_enabled: null,
  forwarders: [],
  forward_only: false,
  masters: [],
  tailscale_tenant_id: null,
  customer_id: null,
  name_scope: "private",
  created_at: STAMP,
  modified_at: STAMP,
};

const REC = {
  id: "rec-1",
  zone_id: "zone-1",
  view_id: null,
  name: "www",
  fqdn: "www.sheet.test.",
  record_type: "A",
  value: "192.0.2.1",
  ttl: null,
  priority: null,
  weight: null,
  port: null,
  auto_generated: false,
  tailscale_tenant_id: null,
  pool_member_id: null,
  created_at: STAMP,
  modified_at: STAMP,
};

/** A paged read of `count()` rows, one row per page shown. */
function paged(count: () => number, size: number, row: (p: number) => unknown) {
  return (page: number) => {
    const total = count();
    const items = (page - 1) * size < total ? [row(page)] : [];
    return Promise.resolve({ items, total, page, page_size: size });
  };
}

const record = (p: number) => ({
  ...REC,
  id: `rec-${p}`,
  name: `host-p${p}`,
  value: `192.0.2.${p}`,
});

const page2 = () => screen.getAllByRole("button", { name: "2" })[0];

describe("a zone's record list (#6551)", () => {
  it("goes to page 1 when page 2 is emptied", async () => {
    signIn();
    let total = 101;
    const read = paged(() => total, 100, record);
    answers.dnsApi = {
      listRecords: (_g, _z, p) => read((p as { page: number }).page),
    };
    show(
      <ZoneDetailView
        group={GROUP as unknown as DNSServerGroup}
        zone={ZONE as unknown as DNSZone}
        onDeleted={() => {}}
      />,
    );
    await screen.findByText("192.0.2.1");
    fireEvent.click(page2());
    await screen.findByText("192.0.2.2");
    total = 100;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await screen.findByText("192.0.2.1");
    expect(screen.queryByText(/No records yet/)).toBeNull();
  });
});

describe("a group's Records tab (#6551)", () => {
  it("goes to page 1 when page 2 is emptied", async () => {
    signIn();
    let total = 101;
    const read = paged(
      () => total,
      100,
      (p) => ({ ...record(p), zone_name: ZONE.name }),
    );
    answers.dnsApi = {
      listGroupRecords: (_g, p) => read((p as { page: number }).page),
      listZones: async () => [ZONE],
      listViews: async () => [],
    };
    const qc = client();
    show(
      <RecordsTab
        group={GROUP as unknown as DNSServerGroup}
        onSelectZone={() => {}}
      />,
      qc,
    );
    await screen.findByText("192.0.2.1");
    fireEvent.click(page2());
    await screen.findByText("192.0.2.2");
    total = 100;
    await qc.invalidateQueries({ queryKey: ["dns-group-records"] });
    await screen.findByText("192.0.2.1");
    expect(screen.queryByText(/No records/)).toBeNull();
  });
});

describe("a blocking list's entries (#6551)", () => {
  it("goes to the last page when its only entry is removed", async () => {
    signIn();
    let total = 51;
    answers.dnsBlocklistApi = {
      listEntries: (_id, p) => {
        const { offset } = p as { offset: number };
        const items =
          offset < total
            ? [
                {
                  id: `e-${offset}`,
                  domain: `ads-${offset}.example`,
                  entry_type: "block",
                  is_wildcard: false,
                  reason: "",
                  source: "manual",
                },
              ]
            : [];
        return Promise.resolve({ items, total });
      },
      listExceptions: async () => [],
      deleteEntry: async () => {
        total = 50;
      },
    };
    show(
      <BlocklistDetail
        list={
          {
            id: "bl-1",
            name: "walk",
            feed_url: null,
            block_mode: "nxdomain",
          } as unknown as DNSBlockList
        }
        onBack={() => {}}
      />,
    );
    await screen.findByText("ads-0.example");
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByText("ads-50.example");
    const remove = screen.getByRole("button", { name: "Remove entry" });
    await waitFor(() =>
      expect((remove as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.click(remove);
    await screen.findByText("ads-0.example");
    expect(screen.queryByText("No entries")).toBeNull();
  });
});

describe("a DHCP server's Leases tab (#6551)", () => {
  it("reaches page 2, and leaves it when its leases are gone", async () => {
    signIn();
    let total = 101;
    const read = paged(
      () => total,
      100,
      (p) => ({
        id: `lease-${p}`,
        ip_address: `198.51.100.${p}`,
        mac_address: null,
        state: "active",
      }),
    );
    // Each answer is late: the tab counts 0 while a page is loading.
    answers.dhcpApi = {
      getLeases: (_s, p) =>
        new Promise((res) =>
          setTimeout(() => res(read((p as { page: number }).page)), 30),
        ),
    };
    answers.ipamApi = { listSubnets: async () => [] };
    show(<LeasesTab server={{ id: "srv-1" } as DHCPServer} />);
    await screen.findByText("198.51.100.1");
    fireEvent.click(page2());
    await screen.findByText("198.51.100.2");
    expect(page2().getAttribute("aria-current")).toBe("page");
    total = 100;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await screen.findByText("198.51.100.1");
  });
});

describe("the Stale IP report (#6551)", () => {
  it("goes to the last page when the rows of page 2 are gone", async () => {
    signIn();
    let total = 201;
    answers.ipamApi = {
      listSpaces: async () => [],
      getStaleIPs: (p) => {
        const { offset } = p as { offset: number };
        const entries =
          offset < total
            ? [
                {
                  id: `ip-${offset}`,
                  address: `203.0.113.${offset}`,
                  status: "allocated",
                },
              ]
            : [];
        return Promise.resolve({ entries, total });
      },
    };
    const qc = client();
    show(<StaleIPReportPage />, qc);
    await screen.findByText("203.0.113.0");
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByText("203.0.113.200");
    total = 200;
    await qc.invalidateQueries();
    await screen.findByText("203.0.113.0");
  });
});

describe("Pager (#6551)", () => {
  function Harness({ answered }: { answered: boolean }) {
    const [page, setPage] = useState(3);
    return (
      <>
        <span>on page {page}</span>
        <Pager
          page={page}
          total={0}
          pageSize={10}
          onChange={setPage}
          answered={answered}
        />
      </>
    );
  }

  it("leaves the page alone until the read is answered", () => {
    render(<Harness answered={false} />);
    screen.getByText("on page 3");
  });

  it("goes to page 1 of an answered, empty list", async () => {
    render(<Harness answered />);
    await screen.findByText("on page 1");
  });
});
