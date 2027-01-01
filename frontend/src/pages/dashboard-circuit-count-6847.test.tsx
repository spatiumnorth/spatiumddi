/**
 * @vitest-environment jsdom
 *
 * "Circuit alerts" does not add up two counts that share circuits (#6847).
 */

import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

// Anything a test does not answer stays pending.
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
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

const { DashboardPage } = await import("@/pages/DashboardPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  localStorage.clear();
});

describe("Circuit alerts tile (#6847)", () => {
  it("gives the two counts apart, never their sum", async () => {
    localStorage.setItem("dashboard-tab", "network");
    answers.authApi = {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    };
    answers.dashboardsApi = {
      // Two suspended circuits, one of which is also past its term.
      networkSummary: () =>
        Promise.resolve({
          generated_at: "2026-11-03T00:00:00Z",
          withheld: {},
          asn_drift_count: 0,
          rpki_expiring_count: 0,
          rpki_expired_count: 0,
          rpki_total_count: 0,
          rpki_last_checked_at: null,
          rpki_expiry_known_count: 0,
          circuit_term_expiring_count: 1,
          circuit_status_changed_count: 2,
          service_orphan_count: 0,
          overlay_impacted_count: 0,
          asn_drift: [],
          rpki_expiring: [],
          circuit_alerts: [],
          orphan_services: [],
          overlay_impact: [],
        }),
    };
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DashboardPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const tile = () =>
      screen
        .getAllByText("Circuit alerts")
        .map((e) => e.closest("a"))
        .find(Boolean)!;
    await waitFor(() => expect(tile()).toBeTruthy());
    await waitFor(() => expect(tile().textContent).toContain("1 · 2"));
    expect(tile().textContent).toContain("past term · suspended or decom");
    expect(tile().textContent).not.toContain("3");
  });
});
