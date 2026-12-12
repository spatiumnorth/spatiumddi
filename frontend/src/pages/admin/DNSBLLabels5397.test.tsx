/**
 * @vitest-environment jsdom
 *
 * The sweep interval field is named by its own label only, and the master
 * switch keeps its own name (#5397).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@/lib/api", () => ({
  authApi: {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  },
  dnsblApi: {
    listLists: () => Promise.resolve([]),
    listPinned: () => Promise.resolve([]),
    getSettings: () =>
      Promise.resolve({
        dnsbl_monitoring_enabled: true,
        dnsbl_check_interval_hours: 24,
        dnsbl_last_sweep_at: null,
      }),
    listListings: () => Promise.resolve({ items: [], total: 0 }),
  },
}));

const { DNSBLPage } = await import("./DNSBLPage");

afterEach(() => cleanup());

describe("DNSBL sweep settings labels (#5397)", () => {
  it("names each control by its own label", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <DNSBLPage />
      </QueryClientProvider>,
    );
    const field = await screen.findByRole("spinbutton", {
      name: "Sweep interval (hours)",
    });
    expect(screen.getByLabelText("Sweep interval (hours)")).toBe(field);
    const sw = screen.getByRole("switch", {
      name: "Enable daily DNSBL sweep",
    });
    await waitFor(() => expect(sw.getAttribute("aria-checked")).toBe("true"));
    expect(screen.getAllByRole("spinbutton")).toHaveLength(1);
  });
});
