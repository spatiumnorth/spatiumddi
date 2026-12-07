/**
 * @vitest-environment jsdom
 *
 * The Encrypted transports card names where the certificate lives (#3045).
 * Since #5071 that is the top-level Certificates page, on every install type,
 * so the card links to it whether or not this is an appliance.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const deployment = vi.hoisted(() => ({ applianceMode: true }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      getOptions: () =>
        Promise.resolve({
          forwarders: [],
          allow_query: [],
          allow_recursion: [],
          allow_transfer: [],
          rrl_exempt_clients: [],
          forward_policy: "first",
          forward_transport: "do53",
          dnssec_validation: "auto",
          recursion_enabled: true,
          dot_port: 853,
          doh_port: 443,
          doq_port: 853,
          doh_path: "/dns-query",
          tls_certificate_id: null,
        }),
      listServers: () => Promise.resolve([]),
      // The Forwarders card on the same tab; mocked so no request leaves.
      forwarderPresets: () => Promise.resolve({ version: "test", presets: [] }),
    },
    applianceTlsApi: {
      ...actual.applianceTlsApi,
      list: () => Promise.resolve([]),
    },
    versionApi: {
      get: () =>
        Promise.resolve({
          version: "test",
          appliance_mode: deployment.applianceMode,
        }),
    },
  };
});

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

const modules = vi.hoisted(() => ({ acme: true }));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    ready: true,
    enabled: (id: string) =>
      id === "security.certificates" ? modules.acme : true,
  }),
}));

const { OptionsTab } = await import("@/pages/dns/DNSPage");

afterEach(() => {
  cleanup();
  modules.acme = true;
});

function renderCard() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <OptionsTab groupId="grp-1" />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Encrypted transports certificate pointer (#5071)", () => {
  it.each([true, false])(
    "links to the Certificates page, appliance mode %s",
    async (applianceMode) => {
      deployment.applianceMode = applianceMode;
      renderCard();
      const link = await screen.findByRole("link", {
        name: "Manage certificates",
      });
      expect(link.getAttribute("href")).toBe("/admin/certificates");
      expect(document.body.textContent).not.toContain("Appliance → Fleet");
    },
  );

  // #5070 — the pointer offers Let's Encrypt only while the module is on.
  it.each([true, false])(
    "offers Let's Encrypt only with security.certificates on (%s)",
    async (on) => {
      modules.acme = on;
      renderCard();
      await screen.findByRole("link", { name: "Manage certificates" });
      expect(screen.queryByText(/issue it from Let's Encrypt/) !== null).toBe(
        on,
      );
      expect(document.body.textContent?.includes("Let's Encrypt")).toBe(on);
    },
  );
});
