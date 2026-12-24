/**
 * @vitest-environment jsdom
 *
 * The customer, site and BGP chips ask for nothing as a tenant user, whom the
 * API refuses whatever their roles grant (#6365).
 */
import { act, cleanup, render } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { BgpAdvertisedChip } from "@/components/network/bgp-lg-chips";

import { CustomerChip, SiteChip } from "./pickers";

let grants: unknown[] = [];
let tenant = false;
const customers = vi.fn();
const sites = vi.fn();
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
  for (const f of [customers, sites, routes])
    f.mockReset().mockResolvedValue({ items: [], total: 0 });
});
afterEach(cleanup);

const read = (resource_type: string, resource_id: string | null = null) => ({
  action: "read",
  resource_type,
  resource_id,
});

async function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  // The app has the caller's identity before it draws a page.
  const { authApi } = await import("@/lib/api");
  qc.setQueryData(["auth-me"], await authApi.me());
  render(
    <QueryClientProvider client={qc}>
      <CustomerChip customerId="c1" />
      <SiteChip siteId="s1" />
      <BgpAdvertisedChip spaceId="sp" subnetId="n" />
    </QueryClientProvider>,
  );
  await act(async () => {
    await new Promise((r) => setTimeout(r, 100));
  });
}

const all = [read("customer"), read("site"), read("bgp_lg_peer")];

describe("chips", () => {
  it("ask for nothing as a tenant user whose roles grant the reads", async () => {
    tenant = true;
    grants = all;
    await show();
    expect(customers).not.toHaveBeenCalled();
    expect(sites).not.toHaveBeenCalled();
    expect(routes).not.toHaveBeenCalled();
  });

  it("the BGP chip asks for nothing without the grant", async () => {
    grants = [read("subnet")];
    await show();
    expect(routes).not.toHaveBeenCalled();
  });

  it("ask with the grants", async () => {
    grants = all;
    await show();
    expect(customers).toHaveBeenCalled();
    expect(sites).toHaveBeenCalled();
    expect(routes).toHaveBeenCalled();
  });
});
