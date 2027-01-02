/**
 * @vitest-environment jsdom
 *
 * A policy's "enabled" / "disabled" is the only thing on its row that says
 * whether it is on, so it keeps full colour for who may not press it (#7299).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    applianceApprovalApi: {
      ...actual.applianceApprovalApi,
      list: () => Promise.resolve([]),
    },
    firewallApi: {
      ...actual.firewallApi,
      getEnforcement: () =>
        Promise.resolve({ enabled: false, logging_enabled: false, nodes: [] }),
      listPolicies: () =>
        Promise.resolve([
          {
            id: "p1",
            name: "lab",
            scope_kind: "fleet",
            scope_role: null,
            scope_appliance_id: null,
            enabled: true,
            is_builtin: false,
            rules: [],
          },
        ]),
    },
  };
});
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => false,
      isSuperadmin: false,
      isLoading: false,
    }),
  };
});

const { FirewallTab } = await import("./FirewallTab");

afterEach(cleanup);

describe("#7299 a policy's on/off button", () => {
  it("is not dimmed while it is off", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <FirewallTab />
      </QueryClientProvider>,
    );
    const toggle = (await screen.findByRole("button", {
      name: "enabled",
    })) as HTMLButtonElement;
    expect(toggle.disabled).toBe(true);
    expect(toggle.classList.contains("disabled:opacity-100")).toBe(true);
  });
});
