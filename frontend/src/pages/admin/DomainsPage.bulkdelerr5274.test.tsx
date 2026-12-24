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

const h = vi.hoisted(() => ({
  bulkDelete: (() => Promise.resolve()) as (ids: string[]) => Promise<unknown>,
  refreshWhois: (() => Promise.resolve()) as (id: string) => Promise<unknown>,
}));
const refused = {
  response: { status: 409, data: { detail: "Domain is in use" } },
};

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
  dnssec_status: "unknown",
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
      list: async () => ({
        items: [base, { ...base, id: "d2", name: "example.org" }],
        total: 2,
        page: 1,
        page_size: 200,
      }),
      bulkDelete: (ids: string[]) => h.bulkDelete(ids),
      refreshWhois: (id: string) => h.refreshWhois(id),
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

function renderPage() {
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
}

async function tick(name: string) {
  const row = await screen.findByText(name, {}, { timeout: 10000 });
  fireEvent.click(row.closest("tr")!.querySelector("input[type=checkbox]")!);
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Domains Bulk delete refusal (#5274)", { timeout: 30000 }, () => {
  it("shows the server's reason in an alert", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    h.bulkDelete = vi.fn().mockRejectedValue(refused);
    renderPage();
    await tick("example.com");
    fireEvent.click(
      await screen.findByRole("button", { name: /bulk delete/i }),
    );
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain(
        "Domain is in use",
      ),
    );
  });

  it("clears the message when the selection changes", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    h.bulkDelete = vi.fn().mockRejectedValue(refused);
    renderPage();
    await tick("example.com");
    fireEvent.click(
      await screen.findByRole("button", { name: /bulk delete/i }),
    );
    await screen.findByRole("alert");
    await tick("example.org");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("clears the message when a retry succeeds", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    h.bulkDelete = vi
      .fn()
      .mockRejectedValueOnce(refused)
      .mockResolvedValueOnce({ deleted: 1 });
    renderPage();
    await tick("example.com");
    const button = await screen.findByRole("button", { name: /bulk delete/i });
    fireEvent.click(button);
    await screen.findByRole("alert");
    fireEvent.click(button);
    await waitFor(() => expect(h.bulkDelete).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  });

  it("Bulk refresh WHOIS says how many were refused and why", async () => {
    h.refreshWhois = vi
      .fn()
      .mockResolvedValueOnce(base)
      .mockRejectedValueOnce({
        response: { status: 403, data: { detail: "Permission denied" } },
      });
    renderPage();
    await tick("example.com");
    await tick("example.org");
    fireEvent.click(
      await screen.findByRole("button", { name: /bulk refresh whois/i }),
    );
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toBe(
        "1 of 2 domains not refreshed: Permission denied",
      ),
    );
    expect(h.refreshWhois).toHaveBeenCalledTimes(2);
  });
});
