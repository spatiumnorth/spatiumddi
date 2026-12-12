/**
 * @vitest-environment jsdom
 *
 * The Threshold hint and the Policies list say what a threshold above 1 does
 * today: nothing, because every gated operation is counted one row at a time
 * (#5192).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const h = vi.hoisted(() => ({ create: vi.fn(), failGateable: false }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "me" }) },
    changeRequestsApi: {
      ...actual.changeRequestsApi,
      list: async () => [],
      listPolicies: async () => [
        {
          id: "a",
          name: "hi",
          resource_type: "dns_zone",
          action: "delete",
          min_count: 2,
          ttl_hours: 168,
          enabled: true,
          is_builtin: false,
        },
        {
          id: "b",
          name: "one",
          resource_type: "dns_zone",
          action: "delete",
          min_count: 1,
          ttl_hours: 168,
          enabled: true,
          is_builtin: false,
        },
      ],
      gateablePairs: async () => {
        if (h.failGateable) throw new Error("boom");
        return [
          { action: "admin", resource_type: "manage_block_sync" },
          { action: "delete", resource_type: "subnet" },
        ];
      },
      createPolicy: (...a: unknown[]) => {
        h.create(...a);
        return Promise.resolve({});
      },
    },
    featureModulesApi: {
      ...actual.featureModulesApi,
      getApprovalsLock: async () => ({ approvals_protect_controls: false }),
    },
  };
});
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true, isSuperadmin: true }),
}));

const { ChangeRequestsPage } = await import("./ChangeRequestsPage");

afterEach(() => {
  h.failGateable = false;
  cleanup();
  vi.clearAllMocks();
});

async function openNew(
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } }),
) {
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <ChangeRequestsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByText("policies", {}, { timeout: 10000 }));
  fireEvent.click(
    await screen.findByRole(
      "button",
      { name: /New policy/ },
      { timeout: 10000 },
    ),
  );
  await screen.findByText("New approval policy", {}, { timeout: 10000 });
}

describe("Threshold above 1 (#5192)", { timeout: 30000 }, () => {
  it("hint no longer promises bulk gating", async () => {
    await openNew();
    expect(screen.queryByText(/only applies to bulk/)).toBeNull();
    expect(screen.getByText(/holds nothing yet/)).toBeTruthy();
  });

  it("marks only the policy above 1 as matching nothing", async () => {
    await openNew();
    expect(screen.getAllByText("matches nothing").length).toBe(1);
  });
});
