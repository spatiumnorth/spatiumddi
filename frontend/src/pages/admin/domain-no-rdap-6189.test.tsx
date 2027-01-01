/**
 * @vitest-environment jsdom
 *
 * A domain whose registry runs no RDAP service sits at "n/a", and its page
 * says so instead of blaming an undelegated name or offering a refresh that
 * can never work (#6189).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";

let domain: Record<string, unknown>;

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
                : name === "domainsApi" && method === "get"
                  ? () => Promise.resolve(domain)
                  : pending,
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

afterEach(cleanup);

async function open(extra: Record<string, unknown>) {
  domain = {
    id: "dom-1",
    name: "educause.edu",
    name_scope: "public",
    registrar: null,
    expires_at: null,
    whois_state: "n/a",
    whois_na_reason: "no_rdap_service",
    whois_data: null,
    dnssec_status: "unknown",
    expected_nameservers: ["ns1.example.net"],
    actual_nameservers: [],
    nameserver_drift: false,
    tags: {},
    ...extra,
  };
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={["/admin/domains/dom-1"]}>
        <Routes>
          <Route path="/admin/domains/:id" element={<DomainDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await screen.findAllByText(domain.name as string);
}

describe("a domain whose registry has no RDAP service (#6189)", () => {
  it("says why, and claims neither sync nor an undelegated name", async () => {
    await open({});
    const why =
      "The registry for .edu offers no RDAP service, so expiry and registrar are not available.";
    // The state row and the WHOIS tab.
    expect(screen.getAllByText(why)).toHaveLength(2);
    expect(screen.queryByText(/not in SpatiumDDI's list/)).toBeNull();
    expect(screen.queryByText("In sync")).toBeNull();
    const panel = screen.getByText("Nameserver Configuration").parentElement!;
    expect(within(panel).getByText("Not checked")).toBeTruthy();
  });

  it("says kept registration data is no longer updated", async () => {
    await open({ registrar: "Old Registrar" });
    expect(
      screen.getAllByText(/from an earlier lookup and are no longer updated/)
        .length,
    ).toBeGreaterThan(0);
    expect(screen.getAllByText("Old Registrar").length).toBeGreaterThan(0);
  });

  it("does not call a TLD undelegated on the word of its own list", async () => {
    await open({
      name: "example.newtld",
      name_scope: "undelegated",
      whois_na_reason: "undelegated",
    });
    expect(
      screen.getAllByText(/^\.newtld is not in SpatiumDDI's list/),
    ).toHaveLength(2);
    expect(screen.queryByText(/Not under a delegated/)).toBeNull();
  });
});
