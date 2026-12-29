/**
 * @vitest-environment jsdom
 *
 * The customer, site, provider and BGP chips and the ownership pickers ask for
 * nothing the API would refuse: nothing as a tenant user, whom it refuses
 * whatever their roles grant, and no list the role has no read on (#6365).
 */
import { act, cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { BgpAdvertisedChip } from "@/components/network/bgp-lg-chips";

import {
  CustomerChip,
  CustomerPicker,
  ProviderChip,
  ProviderPicker,
  SiteChip,
  SitePicker,
} from "./pickers";

let grants: unknown[] = [];
let tenant = false;
const customers = vi.fn();
const sites = vi.fn();
const providers = vi.fn();
const routes = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: false, grants }),
      me: () => Promise.resolve({ is_tenant_user: tenant }),
    },
    customersApi: { ...actual.customersApi, list: () => customers() },
    sitesApi: { ...actual.sitesApi, list: () => sites() },
    providersApi: { ...actual.providersApi, list: () => providers() },
    lookingGlassApi: {
      ...actual.lookingGlassApi,
      searchRoutes: () => routes(),
    },
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

beforeEach(() => {
  tenant = false;
  for (const f of [customers, sites, providers, routes])
    f.mockReset().mockResolvedValue({ items: [], total: 0 });
});
afterEach(cleanup);

const read = (resource_type: string, resource_id: string | null = null) => ({
  action: "read",
  resource_type,
  resource_id,
});

const chips = (
  <>
    <CustomerChip customerId="c1" />
    <SiteChip siteId="s1" />
    <ProviderChip providerId="p1" />
    <BgpAdvertisedChip spaceId="sp" subnetId="n" />
  </>
);

async function show(ui: React.ReactElement = chips) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  // The app has the caller's identity before it draws a page.
  const { authApi } = await import("@/lib/api");
  qc.setQueryData(["auth-me"], await authApi.me());
  render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
  await act(async () => {
    await new Promise((r) => setTimeout(r, 100));
  });
}

const all = [
  read("customer"),
  read("site"),
  read("provider"),
  read("bgp_lg_peer"),
];

describe("chips", () => {
  it("ask for nothing as a tenant user whose roles grant the reads", async () => {
    tenant = true;
    grants = all;
    await show();
    for (const f of [customers, sites, providers, routes])
      expect(f).not.toHaveBeenCalled();
  });

  it("ask for nothing as a role with no read on them", async () => {
    grants = [read("dns_zone"), read("subnet")];
    await show();
    for (const f of [customers, sites, providers, routes])
      expect(f).not.toHaveBeenCalled();
  });

  it("ask with the grants", async () => {
    grants = all;
    await show();
    for (const f of [customers, sites, providers, routes])
      expect(f).toHaveBeenCalled();
  });

  it("ask with a grant on a single row, which the list answers", async () => {
    grants = [
      read("customer", "c1"),
      read("site", "s1"),
      read("provider", "p1"),
    ];
    await show();
    for (const f of [customers, sites, providers]) expect(f).toHaveBeenCalled();
  });
});

describe("pickers", () => {
  const pickers = (
    <>
      <CustomerPicker value="c1" onChange={() => {}} />
      <SitePicker value="s1" onChange={() => {}} />
      <ProviderPicker value={null} onChange={() => {}} />
    </>
  );

  it("name a stored row they may not ask about, not None", async () => {
    grants = [read("dns_zone")];
    await show(pickers);
    for (const f of [customers, sites, providers])
      expect(f).not.toHaveBeenCalled();
    const [customer, site] = screen.getAllByRole(
      "combobox",
    ) as HTMLSelectElement[];
    expect(customer.value).toBe("c1");
    expect(customer.selectedOptions[0].textContent).toBe("(current customer)");
    expect(site.value).toBe("s1");
    expect(site.selectedOptions[0].textContent).toBe("(current site)");
  });
});
