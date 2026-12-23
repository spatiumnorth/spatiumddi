/**
 * @vitest-environment jsdom
 *
 * An ACME order that ends while the status block polls it lands a new
 * certificate: the list below has to be read again (#6106).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const list = vi.fn();
const listOrders = vi.fn();

vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  applianceTlsApi: { list },
  applianceAcmeApi: {
    listOrders,
    getAccount: vi.fn().mockResolvedValue(null),
  },
  applianceApi: { getInfo: vi.fn().mockResolvedValue({}) },
  applianceSystemApi: { info: vi.fn().mockResolvedValue({}) },
  versionApi: { get: vi.fn().mockResolvedValue({ appliance_mode: false }) },
}));
vi.mock("@/hooks/usePermissions", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/usePermissions")>()),
  usePermissions: () => ({ can: () => true, isSuperadmin: true }),
}));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true }),
}));

const { CertificatesTab } = await import("./CertificatesTab");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const order = (status: string) => ({
  id: "o1",
  status,
  domains: ["dns.example.com"],
  manual_challenges: [],
  last_error: null,
});

describe(
  "certificate list after an ACME order ends (#6106)",
  { timeout: 30000 },
  () => {
    it("reads the certificates again", async () => {
      list.mockResolvedValueOnce([]).mockResolvedValue([
        {
          id: "1",
          name: "issued-cert",
          source: "letsencrypt",
          is_active: false,
          pending: false,
          subject_cn: "dns.example.com",
          sans: [],
          issuer_cn: "R11",
          fingerprint_sha256: "ab",
          valid_from: "2026-01-01T00:00:00Z",
          valid_to: "2099-01-01T00:00:00Z",
          notes: null,
        },
      ]);
      listOrders
        .mockResolvedValueOnce([order("processing")])
        .mockResolvedValue([order("valid")]);
      render(
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <CertificatesTab />
        </QueryClientProvider>,
      );
      await waitFor(() => expect(listOrders).toHaveBeenCalled(), {
        timeout: 10000,
      });

      // The order poll runs every 2 s.
      await screen.findByText("issued-cert", {}, { timeout: 15000 });
      expect(list).toHaveBeenCalledTimes(2);
    });
  },
);
