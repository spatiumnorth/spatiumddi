/**
 * @vitest-environment jsdom
 *
 * A domain's page and list say where registration data came from (RDAP or
 * WHOIS), what the registry does not publish, and why a WHOIS lookup produced
 * nothing (#6190).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { Domain } from "@/lib/api";
import { lookupErrorText, whoisNaText } from "@/lib/domainWhois";

let current: Partial<Domain> = {};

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
                : () => {
                    if (name === "domainsApi" && method === "get")
                      return Promise.resolve(current);
                    if (name === "domainsApi" && method === "list")
                      return Promise.resolve({
                        items: [current],
                        total: 1,
                        page: 1,
                        page_size: 50,
                      });
                    return pending();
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

const { DomainDetailPage } = await import("./DomainDetailPage");
const { DomainsPage } = await import("./DomainsPage");

afterEach(cleanup);

const DE: Partial<Domain> = {
  id: "dom-1",
  name: "example.de",
  registrar: null,
  registrant_org: null,
  registered_at: null,
  expires_at: null,
  whois_state: "ok",
  dnssec_signed: true,
  data_source: "whois",
  data_fetched_at: "2026-12-23T08:00:00Z",
  lookup_error: null,
  unpublished_fields: [
    "registrar",
    "registrant_org",
    "registered_at",
    "expires_at",
  ],
  expected_nameservers: [],
  actual_nameservers: ["ns1.example.de"],
  whois_data: null,
  tags: {},
  custom_fields: {},
};

function mount(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/admin/domains" element={<DomainsPage />} />
          <Route path="/admin/domains/:id" element={<DomainDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const value = (label: string) =>
  screen.getByText(label, { selector: "dt" }).nextElementSibling?.textContent;

describe("registration data from WHOIS (#6190)", () => {
  it("says the source and what the registry does not publish", async () => {
    current = DE;
    mount("/admin/domains/dom-1");
    await screen.findByText("Data Source");
    expect(value("Data Source")).toMatch(/^WHOIS, fetched /);
    expect(value("Expires")).toBe("Not published by the registry");
    expect(value("Registrar")).toBe("Not published by the registry");
  });

  it("says a blocked port is not a registry fault and keeps the data", async () => {
    current = {
      ...DE,
      name: "nic.io",
      registrar: "Kept Registrar",
      unpublished_fields: [],
      whois_state: "unreachable",
      lookup_error: "connect_timeout",
      lookup_server: "whois.iana.org",
    };
    mount("/admin/domains/dom-1");
    await screen.findByText("Data Source");
    expect(value("WHOIS State")).toContain(
      "Could not connect to whois.iana.org on TCP 43: timed out",
    );
    expect(value("WHOIS State")).toContain("not a fault at the registry");
    expect(value("Registrar")).toBe("Kept Registrar");
  });

  it("marks an unpublished expiry in the list", async () => {
    current = DE;
    mount("/admin/domains");
    expect(
      await screen.findByText("not published by the registry"),
    ).toBeTruthy();
  });

  it("has a sentence for each n/a reason and no error text on n/a rows", () => {
    const row = {
      ...DE,
      name: "example.eu",
      whois_state: "n/a",
      whois_na_reason: "whois_unsupported_format",
      lookup_error: "unsupported_format",
    } as Domain;
    expect(whoisNaText(row)).toBe(
      "The registry for .eu answers WHOIS in a format SpatiumDDI does not read.",
    );
    expect(lookupErrorText(row)).toBeNull();
    expect(whoisNaText({ ...row, whois_na_reason: "no_rdap_service" })).toMatch(
      /neither an RDAP nor a WHOIS service/,
    );
  });
});
