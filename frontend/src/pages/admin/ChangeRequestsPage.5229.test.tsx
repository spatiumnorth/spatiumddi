/**
 * @vitest-environment jsdom
 *
 * The header names the superadmin step that permanent deletes, DHCP server
 * group deletes and Trash purges wait for (#5229).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "me" }) },
    changeRequestsApi: {
      ...actual.changeRequestsApi,
      list: async () => [],
      listPolicies: async () => [],
      gateablePairs: async () => [],
    },
    featureModulesApi: {
      ...actual.featureModulesApi,
      getApprovalsLock: async () => ({ approvals_protect_controls: false }),
    },
  };
});
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true, isSuperadmin: false }),
}));

const { ChangeRequestsPage } = await import("./ChangeRequestsPage");

afterEach(cleanup);

describe("Change Requests header", { timeout: 30000 }, () => {
  it("names the superadmin approver step", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <ChangeRequestsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const p = await screen.findByText(/can't approve their own/);
    expect(p.textContent).toMatch(
      /permanent delete.*DHCP server group delete.*Trash purge needs an approver who is a superadmin/s,
    );
    expect(p.textContent).toMatch(
      /superadmin, as does a change to the approval workflow itself/,
    );
  });
});
