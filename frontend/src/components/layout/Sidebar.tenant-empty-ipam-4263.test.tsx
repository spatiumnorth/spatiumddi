/**
 * @vitest-environment jsdom
 *
 * A tenant user whose roles can read none of the tenant IPAM pages (a
 * DNS-only editor) gets no IPAM heading at all, the way the Network, Tools
 * and Reports sections already hide when nothing in them is visible (#4263).
 */

import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

let grants: {
  action: string;
  resource_type: string;
  resource_id: string | null;
}[] = [];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    versionApi: {
      ...actual.versionApi,
      get: () => Promise.resolve({ version: "1.1.0", appliance_mode: false }),
    },
    changeRequestsApi: {
      ...actual.changeRequestsApi,
      countPending: () => Promise.resolve({ count: 0 }),
    },
    authApi: {
      ...actual.authApi,
      me: () => Promise.resolve({ is_tenant_user: true }),
      myPermissions: () => Promise.resolve({ is_superadmin: false, grants }),
    },
    publicSettingsApi: {
      ...actual.publicSettingsApi,
      get: () => new Promise(() => {}),
    },
  };
});

vi.mock("@/hooks/useFeatureModules", async () => {
  const actual = await vi.importActual<
    typeof import("@/hooks/useFeatureModules")
  >("@/hooks/useFeatureModules");
  return {
    ...actual,
    useFeatureModules: () => ({ ready: true, enabled: () => true }),
  };
});

import { Sidebar } from "./Sidebar";

function mount() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Sidebar />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
});

describe("tenant sidebar with no readable IPAM page (#4263)", () => {
  it("draws no IPAM heading for a DNS-only tenant user", async () => {
    grants = [
      { action: "admin", resource_type: "dns_zone", resource_id: null },
    ];
    mount();
    // The tenant branch is drawn once auth/me resolves: the non-tenant
    // "Core" section goes away.
    await waitFor(() => expect(screen.queryByText("Core")).toBeNull());
    expect(screen.queryAllByText("IPAM")).toHaveLength(0);
    // The footer is still there.
    expect(screen.getByRole("link", { name: "Settings" })).toBeTruthy();
  });

  it("keeps the IPAM heading for a tenant user who can read IP spaces", async () => {
    grants = [{ action: "read", resource_type: "ip_space", resource_id: null }];
    mount();
    await waitFor(() => expect(screen.queryByText("Core")).toBeNull());
    await waitFor(() =>
      expect(screen.getAllByText("IPAM").length).toBeGreaterThan(0),
    );
  });
});
