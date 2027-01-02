/**
 * @vitest-environment jsdom
 *
 * A rule whose source has no address on a node renders no line there; the
 * Effective view says which rule and why.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const DETAIL = "fleet seq 10: alias 'nope' resolves to no addresses";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    applianceApprovalApi: {
      ...actual.applianceApprovalApi,
      list: () => Promise.resolve([{ id: "a1", hostname: "node-1" }]),
    },
    firewallApi: {
      ...actual.firewallApi,
      getEnforcement: () =>
        Promise.resolve({ enabled: true, logging_enabled: false, nodes: [] }),
      listPolicies: () => Promise.resolve([]),
      effective: () =>
        Promise.resolve({
          appliance_id: "a1",
          hostname: "node-1",
          firewall_enabled: true,
          config_hash: "x",
          firewall_conf: "",
          layers: {},
          rendered_hash: null,
          applied_hash: null,
          applied_status: null,
          base_conf_marker: null,
          drift: false,
          warnings: [{ kind: "unresolved_source", detail: DETAIL, seqs: [10] }],
        }),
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

describe("firewall effective view", () => {
  it("shows the rules that are not rendered", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <FirewallTab />
      </QueryClientProvider>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: /Effective render/ }),
    );
    await screen.findByRole("option", { name: "node-1" });
    fireEvent.change(screen.getByRole("combobox"), {
      target: { value: "a1" },
    });
    expect(await screen.findByText(new RegExp(DETAIL))).toBeTruthy();
  });
});
