/**
 * @vitest-environment jsdom
 *
 * A domain's page and list say where registration data came from (RDAP or
 * WHOIS), what the registry does not publish, and why a WHOIS lookup produced
 * nothing (#6190).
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
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { Domain } from "@/lib/api";
import {
  formatRegistryDate,
  isManualOnlyName,
  lookupErrorText,
  whoisNaText,
} from "@/lib/domainWhois";

let current: Partial<Domain> = {};
const refreshed: unknown[][] = [];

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
                : (...args: unknown[]) => {
                    if (name === "authApi" && method === "myPermissions")
                      return Promise.resolve({
                        is_superadmin: true,
                        grants: [],
                      });
                    if (name === "domainsApi" && method === "refreshWhois") {
                      refreshed.push(args);
                      return Promise.resolve(current);
                    }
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

afterEach(() => {
  cleanup();
  refreshed.length = 0;
});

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

  // UTC-5 is west of the registry's midnight, UTC+13 east of its noon.
  it.each(["America/Toronto", "Pacific/Auckland", "UTC"])(
    "prints a date-only WHOIS expiry as the registry does in %s",
    async (zone) => {
      const before = process.env.TZ;
      process.env.TZ = zone;
      try {
        current = { ...DE, expires_at: "2027-07-31T00:00:00.000Z" };
        mount("/admin/domains/dom-1");
        await screen.findByText("Data Source");
        expect(value("Expires")).toBe(
          new Date(2027, 6, 31).toLocaleDateString(),
        );
      } finally {
        process.env.TZ = before;
      }
    },
  );

  it.each(["America/Toronto", "Pacific/Auckland"])(
    "prints the same day in the list in %s",
    async (zone) => {
      const before = process.env.TZ;
      process.env.TZ = zone;
      try {
        current = {
          ...DE,
          expires_at: "2027-07-31T00:00:00.000Z",
          unpublished_fields: [],
        };
        mount("/admin/domains");
        expect(
          await screen.findByText(new Date(2027, 6, 31).toLocaleDateString()),
        ).toBeTruthy();
      } finally {
        process.env.TZ = before;
      }
    },
  );

  it("knows the stored-answer shape of a date too", () => {
    expect(formatRegistryDate("2027-07-31T00:00:00+00:00", "whois")).toBe(
      new Date(2027, 6, 31).toLocaleDateString(),
    );
  });

  it("leaves a value that has a time in local time", () => {
    for (const [iso, source] of [
      ["2034-06-01T04:00:00Z", "rdap"],
      ["2027-02-24T23:59:59Z", "whois"],
      ["2027-07-31T00:00:00.000Z", "rdap"],
      ["2027-07-31T00:00:00.500Z", "whois"],
    ]) {
      expect(formatRegistryDate(iso, source)).toBe(
        new Date(iso).toLocaleString(),
      );
    }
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

const daysAgo = (n: number) =>
  new Date(Date.now() - n * 24 * 3600 * 1000 - 60_000).toISOString();

const EDU: Partial<Domain> = {
  ...DE,
  name: "example.edu",
  expires_at: "2027-07-31T00:00:00Z",
  unpublished_fields: ["registrar", "dnssec_signed"],
  manual_refresh_only: true,
  data_fetched_at: daysAgo(40),
  whois_last_checked_at: daysAgo(40),
  next_check_at: null,
};

describe("a registry that forbids automated lookups (#6190)", () => {
  it("says on the page that only Refresh updates it, and how old it is", async () => {
    current = EDU;
    mount("/admin/domains/dom-1");
    await screen.findByText("Data Source");
    expect(
      screen.getByText(/updated only when you press Refresh WHOIS/).textContent,
    ).toContain("was read 40 days ago");
    expect(value("Data Source")).toContain("(40 days ago)");
    expect(value("Next Check")).toBe("Only when you press Refresh WHOIS");
  });

  it("says nothing has been read before the first Refresh", async () => {
    current = {
      ...EDU,
      data_source: null,
      data_fetched_at: null,
      expires_at: null,
      whois_state: "unknown",
      unpublished_fields: [],
    };
    mount("/admin/domains/dom-1");
    await screen.findByText("Data Source");
    expect(
      screen.getByText(/No registration data has been read yet/),
    ).toBeTruthy();
  });

  it("shows the age in the list", async () => {
    current = EDU;
    mount("/admin/domains");
    expect(
      await screen.findByText("read 40 days ago, Refresh only"),
    ).toBeTruthy();
  });

  it("marks a batch refresh as one and says what it skipped", async () => {
    current = EDU;
    mount("/admin/domains");
    fireEvent.click(
      await screen.findByRole("checkbox", { name: "Select example.edu" }),
    );
    const button = await screen.findByRole("button", {
      name: /bulk refresh whois/i,
    });
    await waitFor(() =>
      expect((button as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.click(button);
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toBe(
        "1 domain skipped: the .edu registry does not allow batch lookups. Use Refresh WHOIS on each one.",
      ),
    );
    expect(refreshed).toEqual([["dom-1", { bulk: true }]]);
  });

  it("warns in the new-domain form that saving looks nothing up", async () => {
    current = DE;
    mount("/admin/domains");
    const add = await screen.findByRole("button", { name: /new domain/i });
    await waitFor(() =>
      expect((add as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.click(add);
    const input = screen.getByLabelText("Apex domain");
    fireEvent.change(input, { target: { value: "example.io" } });
    expect(screen.queryByText(/Nothing is looked up when you save/)).toBeNull();
    fireEvent.change(input, { target: { value: "Example.EDU." } });
    expect(screen.getByText(/Nothing is looked up when you save/)).toBeTruthy();
    expect(isManualOnlyName("edu.example.io")).toBe(false);
  });

  it("does not promise a scheduled retry", () => {
    const row = {
      ...EDU,
      whois_state: "unreachable",
      lookup_error: "deferred",
      lookup_server: "whois.example",
    } as Domain;
    expect(lookupErrorText(row)).toContain("Press Refresh WHOIS again");
    expect(lookupErrorText(row)).not.toContain("scheduled");
  });

  it("says why .co is not available", () => {
    const row = {
      ...DE,
      name: "example.co",
      whois_state: "n/a",
      whois_na_reason: "whois_terms_forbid",
      lookup_error: null,
    } as Domain;
    expect(whoisNaText(row)).toMatch(
      /^Not available for \.co: the registry's terms do not allow/,
    );
    expect(lookupErrorText(row)).toBeNull();
  });

  it("claims nothing about DNSSEC before a registry has answered", async () => {
    current = {
      ...DE,
      name: "second.edu",
      dnssec_signed: false,
      data_source: null,
      data_fetched_at: null,
      unpublished_fields: [],
      manual_refresh_only: true,
    };
    mount("/admin/domains/dom-1");
    await screen.findByText("Data Source");
    expect(value("DNSSEC")).toBe("Not checked");
  });

  it("announces no next check for a domain that is never looked up", async () => {
    current = {
      ...DE,
      name: "example.co",
      whois_state: "n/a",
      whois_na_reason: "whois_terms_forbid",
      data_source: null,
      unpublished_fields: [],
      next_check_at: "2026-12-24T08:00:00Z",
    };
    mount("/admin/domains/dom-1");
    await screen.findByText("Data Source");
    expect(value("Next Check")).toBe("—");
  });

  it("does not call a parsed RDAP record the registry's raw answer", async () => {
    current = {
      ...DE,
      data_source: "rdap",
      whois_data: { source: "rdap", ldhName: "example.de" },
    };
    mount("/admin/domains/dom-1");
    expect(
      await screen.findByRole("button", { name: /parsed RDAP data/ }),
    ).toBeTruthy();
    expect(value("Data Source")).toMatch(/^RDAP, fetched/);
  });
});
