/**
 * @vitest-environment jsdom
 *
 * #6052: the Fleet role form says, before Save, that the appliance's DNS
 * server would not apply the picked group's blocklists.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ApplianceRow } from "@/lib/api";

const blocklistCoverage = vi.fn();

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
              typeof method === "symbol" ? undefined : pending,
          },
        ),
      ]),
  );
  return {
    ...actual,
    ...stubs,
    dnsApi: {
      listGroups: () =>
        Promise.resolve([
          { id: "g1", name: "Plain" },
          { id: "g2", name: "Filtered" },
        ]),
      blocklistCoverage: (...a: unknown[]) => blocklistCoverage(...a),
    },
  };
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

const { ApplianceRoleAssignmentSection } = await import("./FleetTab");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const row = {
  id: "ap-1",
  hostname: "node1",
  state: "approved",
  assigned_roles: ["dns-powerdns"],
  assigned_dns_group_id: "g1",
  assigned_dhcp_group_id: null,
  capabilities: { can_run_dns_powerdns: true },
} as unknown as ApplianceRow;

describe("Fleet role form: blocklists the engine does not apply (#6052)", () => {
  it("asks only once the save would move the server, then warns", async () => {
    blocklistCoverage.mockResolvedValue({
      warning: "Group 'Filtered' has blocklists (ads).",
    });
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <ApplianceRoleAssignmentSection row={row} onSaved={() => {}} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await screen.findByRole("option", { name: "Filtered" });
    expect(blocklistCoverage).not.toHaveBeenCalled();
    await userEvent.selectOptions(
      screen.getByRole("combobox", { name: "DNS group" }),
      "g2",
    );
    await screen.findByText("Group 'Filtered' has blocklists (ads).");
    expect(blocklistCoverage).toHaveBeenCalledWith("g2", "powerdns");
  });
});
