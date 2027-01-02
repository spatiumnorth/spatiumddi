/**
 * @vitest-environment jsdom
 *
 * The built-in "default" DNSSEC policy is BIND's own: one combined signing key
 * with an unlimited lifetime. The row must not show a 90-day ZSK (#5636).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      listDnssecPolicies: () =>
        Promise.resolve([
          {
            id: "p1",
            name: "default",
            is_builtin: true,
            algorithm: "ecdsap256sha256",
            nsec3: false,
            nsec3_iterations: 0,
            ksk_lifetime_days: 0,
            zsk_lifetime_days: 90,
          },
        ]),
    },
  };
});

import { DNSSECPoliciesPage } from "./DNSSECPoliciesPage";

afterEach(cleanup);

describe("built-in DNSSEC policy row (#5636)", () => {
  it("reads as one CSK, not a 90-day ZSK", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <DNSSECPoliciesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const cell = await screen.findByRole("cell", { name: /^default/ });
    const row = cell.closest("tr")!;
    expect(row.textContent).toMatch(/CSK, unlimited/);
    expect(row.textContent).not.toMatch(/90d/);
  });
});
