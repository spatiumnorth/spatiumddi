/**
 * @vitest-environment jsdom
 *
 * A read the server refused (403) is not asked again on a timer, since every
 * refusal writes a `denied` audit row (#6125): the DNS server window's Zones
 * and Sync tabs, and the other timed reads a restricted role can open. Any
 * other failure keeps polling.
 */
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DNSServer, DNSServerGroup, DNSZone } from "@/lib/api";

const calls = new Map<string, number>();
let status = 403;
/** Once true the read is answered, as after the permission is granted. */
let granted = false;

/** The timed reads, and how many times one opening asks each. */
const READS: Record<string, number> = {
  "dnsApi.getServerZoneState": 1,
  "dnsApi.getServerPendingOps": 1,
  "dnsApi.listPools": 1,
  "dnsApi.listAllPools": 1,
  // The pending rows and the recent ones.
  "dnsApi.listScheduledChanges": 2,
  "metricsApi.dnsTimeseries": 1,
  "metricsApi.dhcpTimeseries": 1,
  "alertsApi.listEventsPage": 1,
  "newDeviceApi.summary": 1,
  "unifiApi.getDashboard": 1,
  "containersApi.stats": 1,
  "applianceApprovalApi.list": 1,
};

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
            get: (_t, method) => {
              if (typeof method === "symbol") return undefined;
              const k = `${name}.${String(method)}`;
              return () => {
                calls.set(k, (calls.get(k) ?? 0) + 1);
                if (k === "authApi.myPermissions")
                  return Promise.resolve({
                    is_superadmin: false,
                    grants: [
                      { action: "read", resource_type: "*", resource_id: null },
                    ],
                  });
                if (k === "versionApi.get")
                  return Promise.resolve({ appliance_mode: false });
                if (granted && k === "dnsApi.getServerZoneState")
                  return Promise.resolve({
                    summary: {
                      total: 0,
                      in_sync: 0,
                      drift: 0,
                      not_reported: 0,
                    },
                    zones: [],
                  });
                return k in READS
                  ? Promise.reject({ response: { status, data: {} } })
                  : pending();
              };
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

const { ServerDetailModal } = await import("@/pages/dns/ServerDetailModal");
const { PoolsView } = await import("@/pages/dns/PoolsView");
const { DNSPoolsPage } = await import("@/pages/dns/DNSPoolsPage");
const { ScheduledChangesPanel } = await import("@/pages/dns/ScheduledChanges");
const { DNSQueryRateCard, DHCPTrafficCard } =
  await import("@/components/MetricsCharts");
const { AlertsPage } = await import("@/pages/admin/AlertsPage");
const { NewDevicesPage } = await import("@/pages/security/NewDevicesPage");
const { UnifiControllerDetailPage } =
  await import("@/pages/unifi/UnifiControllerDetailPage");
const { PlatformInsightsPage } =
  await import("@/pages/admin/PlatformInsightsPage");
const { WolScheduleModal } = await import("@/pages/tools/WakeSchedulesPage");

const SERVER = {
  id: "s1",
  group_id: "g1",
  name: "ns1",
  driver: "powerdns",
  roles: [],
  host: "192.0.2.53",
  port: 53,
  is_primary: true,
  is_enabled: true,
  status: "active",
} as unknown as DNSServer;
const GROUP = { id: "g1", name: "g" } as unknown as DNSServerGroup;
const ZONE = { id: "z1", name: "example.com." } as unknown as DNSZone;

const tab = (name: RegExp) => () =>
  fireEvent.click(screen.getByRole("tab", { name }));
const server = <ServerDetailModal server={SERVER} onClose={() => {}} />;

const CASES: {
  what: string;
  read: string;
  ui: React.ReactElement;
  open?: () => void;
}[] = [
  {
    what: "DNS server window, Zones tab",
    read: "dnsApi.getServerZoneState",
    ui: server,
    open: tab(/^Zones/),
  },
  {
    what: "DNS server window, Sync tab",
    read: "dnsApi.getServerPendingOps",
    ui: server,
    open: tab(/^Sync/),
  },
  {
    what: "a zone's Pools tab",
    read: "dnsApi.listPools",
    ui: <PoolsView group={GROUP} zone={ZONE} />,
  },
  {
    what: "DNS Pools page",
    read: "dnsApi.listAllPools",
    ui: <DNSPoolsPage />,
  },
  {
    what: "a zone's scheduled changes",
    read: "dnsApi.listScheduledChanges",
    ui: (
      <ScheduledChangesPanel
        groupId="g1"
        zoneId="z1"
        canWrite={false}
        onSchedule={() => {}}
      />
    ),
  },
  {
    what: "DNS query rate card",
    read: "metricsApi.dnsTimeseries",
    ui: <DNSQueryRateCard />,
  },
  {
    what: "DHCP traffic card",
    read: "metricsApi.dhcpTimeseries",
    ui: <DHCPTrafficCard />,
  },
  { what: "Alerts page", read: "alertsApi.listEventsPage", ui: <AlertsPage /> },
  {
    what: "New devices page",
    read: "newDeviceApi.summary",
    ui: <NewDevicesPage />,
  },
  {
    what: "UniFi controller page",
    read: "unifiApi.getDashboard",
    ui: <UnifiControllerDetailPage />,
  },
  {
    what: "Platform Insights, Containers tab",
    read: "containersApi.stats",
    ui: <PlatformInsightsPage />,
    open: tab(/Containers/),
  },
  {
    what: "Wake schedule window, Send tab",
    read: "applianceApprovalApi.list",
    ui: (
      <WolScheduleModal existing={null} onClose={() => {}} onSaved={() => {}} />
    ),
    open: tab(/Send/),
  },
];

beforeEach(() => {
  calls.clear();
  granted = false;
  localStorage.clear();
  sessionStorage.clear();
  vi.useFakeTimers();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

async function held(ui: React.ReactElement, open?: () => void) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/unifi/c1"]}>
        <Routes>
          <Route path="/unifi/:id" element={ui} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  // The permissions answer first, then the reads it allows (#6365).
  await act(async () => {
    await vi.advanceTimersByTimeAsync(10);
  });
  await act(async () => {
    await vi.advanceTimersByTimeAsync(50);
  });
  if (open) {
    await act(async () => open());
  }
  await act(async () => {
    await vi.advanceTimersByTimeAsync(125_000);
  });
}

describe("timed reads and a refusal (#6125)", () => {
  it.each(CASES)("$what: a 403 is asked once", async ({ read, ui, open }) => {
    status = 403;
    await held(ui, open);
    expect(calls.get(read)).toBe(READS[read]);
  });

  it.each(CASES)("$what: a 500 is asked again", async ({ read, ui, open }) => {
    status = 500;
    await held(ui, open);
    expect(calls.get(read)).toBeGreaterThan(READS[read]!);
  });

  it("asks and polls again once reopened with the permission", async () => {
    status = 403;
    const read = "dnsApi.getServerZoneState";
    await held(server, tab(/^Zones/));
    expect(calls.get(read)).toBe(1);

    granted = true;
    await act(async () => tab(/^Sync/)());
    await act(async () => tab(/^Zones/)());
    await act(async () => {
      await vi.advanceTimersByTimeAsync(65_000);
    });
    // The reopen, then two ticks of the 30 s timer.
    expect(calls.get(read)).toBe(4);
  });
});
