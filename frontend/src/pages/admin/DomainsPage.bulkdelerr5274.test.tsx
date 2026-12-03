/**
 * @vitest-environment jsdom
 *
 * A refused Bulk delete says why on the page (#5274); before, the mutation
 * had no error handler and the page looked as if the confirm did nothing.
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
import { MemoryRouter } from "react-router-dom";

const base = {
  id: "d1",
  name: "example.com",
  registrar: null,
  registrant_org: null,
  registered_at: null,
  expires_at: null,
  last_renewed_at: null,
  expected_nameservers: ["old.example.com"],
  actual_nameservers: [],
  nameserver_drift: false,
  dnssec_signed: false,
  whois_last_checked_at: "2026-10-01T00:00:00Z",
  whois_state: "ok",
  whois_data: null,
  next_check_at: null,
  tags: {},
  custom_fields: {},
  customer_id: null,
  registrar_provider_id: null,
  created_at: "2026-10-01T00:00:00Z",
  modified_at: "2026-10-01T00:00:00Z",
};
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    domainsApi: {
      ...actual.domainsApi,
      list: async () => ({ items: [base], total: 1, page: 1, page_size: 200 }),
      bulkDelete: () =>
        Promise.reject({
          response: { status: 409, data: { detail: "Domain is in use" } },
        }),
    },
  };
});
vi.mock("@/hooks/useOwnershipModules", () => ({
  useOwnershipModules: () => ({
    customer: false,
    site: false,
    provider: false,
  }),
}));

const { DomainsPage } = await import("./DomainsPage");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Domains Bulk delete refusal (#5274)", { timeout: 30000 }, () => {
  it("shows the server's reason in an alert", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <DomainsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const row = await screen.findByText("example.com", {}, { timeout: 10000 });
    fireEvent.click(row.closest("tr")!.querySelector("input[type=checkbox]")!);
    fireEvent.click(
      await screen.findByRole("button", { name: /bulk delete/i }),
    );
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain(
        "Domain is in use",
      ),
    );
  });
});
