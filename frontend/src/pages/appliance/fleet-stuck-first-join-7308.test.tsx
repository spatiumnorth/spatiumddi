/**
 * @vitest-environment jsdom
 *
 * #7308: See details sends the reader to "Clear stuck state" on the row of a
 * node whose join token cannot be read. Such a node has no cluster_role yet,
 * so its row is in the Service agents table, which did not offer the button.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

type Answer = (...args: unknown[]) => unknown;
let joiningSince = "";
const answers: Record<string, Record<string, Answer>> = {
  authApi: { me: () => Promise.resolve({ is_superadmin: true }) },
  applianceApprovalApi: {
    listFleet: () =>
      Promise.resolve({
        appliances: [
          {
            id: "a-1",
            hostname: "node-a",
            state: "approved",
            appliance_variant: "appliance",
            capabilities: {},
            assigned_roles: [],
            tags: {},
            port_conflicts: {},
            firewall_state: {},
            role_health: {},
            host_config_health: {},
            host_migration_health: {},
            cluster_health: {},
            storage_findings: [],
            cluster_role: null,
            desired_cluster_role: "member",
            cluster_join_state: "joining",
            cluster_join_state_at: joiningSince,
          },
        ],
      }),
    getMetalLBConfig: () =>
      Promise.resolve({ enabled: false, control_plane_vip: null }),
  },
};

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

const { FleetTab } = await import("./FleetTab");

afterEach(cleanup);

function openFleet(minutes: number) {
  joiningSince = new Date(Date.now() - minutes * 60_000).toISOString();
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <FleetTab />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Fleet: a first join that is stuck (#7308)", () => {
  it("offers Clear stuck state after ten minutes, and asks first", async () => {
    openFleet(11);
    fireEvent.click(await screen.findByText("Clear stuck state…"));
    expect(await screen.findByText("Clear stuck cluster state?")).toBeTruthy();
  });

  it("does not offer it before that", async () => {
    openFleet(9);
    await screen.findByText("node-a");
    expect(screen.queryByText("Clear stuck state…")).toBeNull();
  });
});
