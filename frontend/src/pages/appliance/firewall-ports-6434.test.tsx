/**
 * @vitest-environment jsdom
 *
 * #6434: a port that is no number used to be dropped from a firewall rule, and
 * a rule with no ports matches all of them. It is refused instead.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const replaceRules = vi.fn();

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
      replaceRules,
      getEnforcement: () =>
        Promise.resolve({
          enabled: false,
          logging_enabled: false,
          nodes: [],
        }),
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
            rules: [
              {
                seq: 10,
                action: "accept",
                protocol: "tcp",
                ports: [8080],
                source_kind: "any",
                source_cidrs: [],
                source_alias: null,
                family: "both",
                comment: null,
                enabled: true,
              },
            ],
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
      can: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

const { FirewallTab } = await import("./FirewallTab");

afterEach(cleanup);

describe("#6434 firewall rule ports", () => {
  it.each(["80 443", "9k"])("refuses %s instead of dropping it", async (v) => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <FirewallTab />
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Edit rules" }));
    fireEvent.change(screen.getByDisplayValue("8080"), {
      target: { value: v },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save rules" }));
    expect(
      await screen.findByText(
        "Each port must be a whole number from 0 to 65535.",
      ),
    ).toBeTruthy();
    expect(replaceRules).not.toHaveBeenCalled();
  });
});
