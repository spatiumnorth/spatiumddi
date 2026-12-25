/**
 * @vitest-environment jsdom
 *
 * A domain no registry has answered for says "Not checked" on its page, in the
 * list and on the dashboard card, instead of "Unsigned" or "healthy" (#6255).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { ReactElement } from "react";

let rows: Record<string, unknown>[] = [];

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
              if (name === "authApi" && method === "myPermissions")
                return () =>
                  Promise.resolve({ is_superadmin: true, grants: [] });
              if (name !== "domainsApi") return pending;
              if (method === "get") return () => Promise.resolve(rows[0]);
              if (method === "list")
                return () =>
                  Promise.resolve({
                    items: rows,
                    total: rows.length,
                    page: 1,
                    page_size: 200,
                  });
              return pending;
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
vi.mock("@/hooks/useOwnershipModules", () => ({
  useOwnershipModules: () => ({
    customer: false,
    site: false,
    provider: false,
  }),
}));

const { DomainDetailPage } = await import("./DomainDetailPage");
const { DomainsPage } = await import("./DomainsPage");
const { DomainsSummaryCard } = await import("../DashboardPage");

afterEach(cleanup);

function row(name: string, extra: Record<string, unknown> = {}) {
  return {
    id: name,
    name,
    name_scope: "public",
    registrar: null,
    registrant_org: null,
    registered_at: null,
    expires_at: null,
    expected_nameservers: ["ns1.example.net"],
    actual_nameservers: [],
    nameserver_drift: false,
    dnssec_signed: false,
    dnssec_status: "unknown",
    whois_state: "unreachable",
    whois_data: null,
    whois_last_checked_at: null,
    tags: {},
    ...extra,
  };
}

function mount(ui: ReactElement, path = "/") {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

async function openPage(extra: Record<string, unknown> = {}) {
  rows = [row("acme.example.org", extra)];
  mount(
    <Routes>
      <Route path="/admin/domains/:id" element={<DomainDetailPage />} />
    </Routes>,
    "/admin/domains/x",
  );
  await screen.findByText("Registration Details");
}

const value = (label: string) =>
  screen.getByText(label, { selector: "dt" }).nextElementSibling?.textContent;

describe("a domain that was never looked up (#6255)", () => {
  it("page says Not checked, not Unsigned or In sync", async () => {
    await openPage();
    for (const label of ["DNSSEC", "Registrar", "Registered", "Expires"])
      expect(value(label)).toBe("Not checked");
    expect(screen.queryByText("Unsigned")).toBeNull();
    expect(screen.queryByText("In sync")).toBeNull();
    screen.getByText(/Not yet observed/);
  });

  it("page says Unsigned and a dash once a registry has answered", async () => {
    await openPage({
      dnssec_status: "unsigned",
      whois_state: "ok",
      whois_data: { a: 1 },
    });
    expect(value("DNSSEC")).toBe("Unsigned");
    expect(value("Registrar")).toBe("—");
    screen.getByText("In sync");
  });

  it("list tells signed, unsigned and not checked apart", async () => {
    rows = [
      row("never.org"),
      row("unsigned.org", { dnssec_status: "unsigned" }),
      row("signed.org", { dnssec_signed: true, dnssec_status: "signed" }),
    ];
    mount(<DomainsPage />);
    const tr = async (name: string) =>
      within((await screen.findByText(name)).closest("tr")!);
    (await tr("never.org")).getByText("Not checked");
    (await tr("unsigned.org")).getByText("Unsigned");
    (await tr("signed.org")).getByLabelText("Signed");
  });

  it("dashboard does not count it as healthy", async () => {
    rows = [
      row("never.org"),
      row("fine.org", { dnssec_status: "unsigned", whois_data: { a: 1 } }),
    ];
    mount(<DomainsSummaryCard />);
    await screen.findByText("1 healthy");
    screen.getByText("1 not checked");
  });
});
