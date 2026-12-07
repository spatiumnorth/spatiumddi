/**
 * @vitest-environment jsdom
 *
 * #5071 — the old Appliance → Fleet → TLS certificates link lands on the
 * Certificates page, and the Fleet entry that stays is the served-cert card.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    applianceApi: {
      ...actual.applianceApi,
      getInfo: () => Promise.resolve({ appliance_mode: true }),
    },
    versionApi: {
      ...actual.versionApi,
      get: () => Promise.resolve({ version: "t", appliance_mode: true }),
    },
    applianceTlsApi: {
      ...actual.applianceTlsApi,
      list: () =>
        Promise.resolve([
          {
            id: "1",
            name: "served-cert",
            is_active: true,
            subject_cn: "ui.example.test",
            fingerprint_sha256: "ab:cd",
            valid_to: "2099-01-01T00:00:00Z",
          },
        ]),
    },
  };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));
vi.mock("@/hooks/usePermissions", async (orig) => ({
  ...(await orig<typeof import("@/hooks/usePermissions")>()),
  usePermissions: () => ({
    can: () => true,
    isSuperadmin: true,
    isLoading: false,
  }),
}));
vi.mock("./FleetTab", () => ({ FleetTab: () => <div>fleet-tab</div> }));
import { AppliancePage } from "./AppliancePage";
import { WebUiCertificateCard } from "./WebUiCertificateCard";

afterEach(cleanup);

function client() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } });
}

describe("legacy ?tab=tls link", () => {
  it("redirects to /admin/certificates", async () => {
    render(
      <QueryClientProvider client={client()}>
        <MemoryRouter initialEntries={["/appliance?tab=tls"]}>
          <Routes>
            <Route path="/appliance" element={<AppliancePage />} />
            <Route
              path="/admin/certificates"
              element={<div>certificates-page</div>}
            />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("certificates-page")).toBeTruthy();
  });
});

describe("Fleet Web UI certificate card", () => {
  it("shows the served certificate and links to the Certificates page", async () => {
    render(
      <QueryClientProvider client={client()}>
        <MemoryRouter>
          <WebUiCertificateCard />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await screen.findByText(/served-cert/);
    expect(screen.getByText("ab:cd")).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "Certificates" }).getAttribute("href"),
    ).toBe("/admin/certificates");
  });
});
