/**
 * @vitest-environment jsdom
 *
 * Bulk delete stays focusable while its request runs (#5208): a disabled
 * button drops keyboard focus to the page body until the answer. And the
 * hand-off to Select all still happens when that answer is slow.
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
  gate: { promise: null as unknown as Promise<unknown> },
}));
let release: (v: unknown) => void = () => {};
h.gate.promise = new Promise((r) => {
  release = r;
});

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
      list: async () => ({ items: [base], total: 1, page: 1, page_size: 200 }),
      bulkDelete: () => h.gate.promise,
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

describe(
  "Domains Bulk delete keeps focus while pending",
  { timeout: 30000 },
  () => {
    it("is aria-disabled, not disabled, and holds focus", async () => {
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
      const row = await screen.findByText(
        "example.com",
        {},
        { timeout: 10000 },
      );
      const box = row.closest("tr")!.querySelector("input[type=checkbox]")!;
      fireEvent.click(box);
      const btn = (await screen.findByRole("button", {
        name: /bulk delete/i,
      })) as HTMLButtonElement;
      btn.focus();
      fireEvent.click(btn);
      await waitFor(() =>
        expect(btn.getAttribute("aria-disabled")).toBe("true"),
      );
      expect(btn.disabled).toBe(false);
      expect(document.activeElement).toBe(btn);
      // A second press while pending does not ask again.
      fireEvent.click(btn);
      expect(window.confirm).toHaveBeenCalledTimes(1);
      release({ deleted: 1 });
    });

    it("hands focus to Select all when the answer takes over 5 s", async () => {
      h.gate.promise = new Promise((r) => {
        release = r;
      });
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
      const row = await screen.findByText(
        "example.com",
        {},
        { timeout: 10000 },
      );
      const box = row.closest("tr")!.querySelector("input[type=checkbox]")!;
      fireEvent.click(box);
      const btn = await screen.findByRole("button", { name: /bulk delete/i });
      btn.focus();
      fireEvent.click(btn);
      // Longer than the hand-off's 5-second watch (#5208).
      await new Promise((r) => setTimeout(r, 5500));
      expect(document.activeElement).toBe(btn);
      release({ deleted: 1 });
      await waitFor(() =>
        expect(
          screen.queryByRole("button", { name: /bulk delete/i }),
        ).toBeNull(),
      );
      await waitFor(() =>
        expect(document.activeElement).toBe(
          screen.getByRole("checkbox", { name: /select all/i }),
        ),
      );
    });
  },
);
