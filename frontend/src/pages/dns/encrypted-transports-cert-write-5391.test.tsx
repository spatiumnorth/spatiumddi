/**
 * @vitest-environment jsdom
 *
 * #5391 — the Encrypted transports card tells a reader to upload a
 * certificate only when the TLS certificate store lets the reader (write on
 * certificate_store, or admin on appliance).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const who = vi.hoisted(() => ({ certWrite: false }));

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
      forwarderPresets: () => Promise.resolve({ version: "test", presets: [] }),
    },
    applianceTlsApi: {
      ...actual.applianceTlsApi,
      list: () => Promise.resolve([]),
    },
    versionApi: {
      get: () => Promise.resolve({ version: "test", appliance_mode: true }),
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
      can: (action: string, resource: string) =>
        action === "read" ||
        (who.certWrite &&
          action === "write" &&
          resource === "certificate_store"),
      hasAnyGrantFor: () => false,
      isSuperadmin: false,
      isLoading: false,
    }),
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { OptionsTab } = await import("@/pages/dns/DNSPage");

afterEach(() => {
  cleanup();
  who.certWrite = false;
});

async function pointer(certWrite: boolean) {
  who.certWrite = certWrite;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <OptionsTab groupId="grp-1" />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const link = await screen.findByRole("link", {
    name: "Manage certificates",
  });
  return link.parentElement?.textContent ?? "";
}

describe("Encrypted transports certificate pointer wording (#5391)", () => {
  it("names who may upload to a user without write on the store", async () => {
    const text = await pointer(false);
    expect(text).toContain(
      "a user with write permission on the TLS certificate store can upload one",
    );
    expect(text).not.toContain("— upload one");
  });

  it("keeps the instruction for a user with write on the store", async () => {
    const text = await pointer(true);
    expect(text).toContain("— upload one, or issue it from Let's Encrypt");
    expect(text).not.toContain("a user with write permission");
  });

  it.each([
    [
      false,
      "The certificate store is empty. A user with write permission on the TLS certificate store can add one.",
    ],
    [
      true,
      "The certificate store is empty. Add a certificate on the Certificates page: upload one, generate a CSR, or issue one from Let's Encrypt.",
    ],
  ])(
    "words the empty-store line by the write gate (#5609), write=%s",
    async (w, want) => {
      await pointer(w);
      await screen.findByText(/The certificate store is empty\./);
      expect(document.body.textContent).toContain(want);
      if (!w)
        expect(document.body.textContent).not.toContain(
          "Add a certificate on the",
        );
    },
  );
});
