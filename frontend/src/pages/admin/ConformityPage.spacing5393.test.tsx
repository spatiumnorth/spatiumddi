/**
 * @vitest-environment jsdom
 *
 * A framework card keeps its policy count apart from the word after it:
 * "0/6 policies enabled", not "0/6 policiesenabled" (#5393).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

function fw(name: string, total: number) {
  return {
    framework: name,
    policies_total: total,
    policies_enabled: 0,
    pass_count: 0,
    warn_count: 0,
    fail_count: 0,
    not_applicable_count: 0,
  };
}

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    conformityApi: {
      ...actual.conformityApi,
      listPolicies: async () => [],
      summary: async () => ({
        overall_pass: 0,
        overall_warn: 0,
        overall_fail: 0,
        overall_not_applicable: 0,
        last_evaluated_at: null,
        frameworks: [fw("PCI-DSS 4.0", 6), fw("SOC2", 1)],
      }),
      listCheckKinds: async () => [],
      listResults: async () => ({ items: [], total: 0 }),
    },
  };
});

const { ConformityPage } = await import("./ConformityPage");

afterEach(cleanup);

describe("Conformity framework cards", () => {
  it("keeps the count's noun apart from 'enabled'", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <ConformityPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const plural = await screen.findByText(/0\/6 policies/);
    expect(plural.textContent).toContain("0/6 policies enabled");
    const single = await screen.findByText(/0\/1 policy/);
    expect(single.textContent).toContain("0/1 policy enabled");
  });
});
