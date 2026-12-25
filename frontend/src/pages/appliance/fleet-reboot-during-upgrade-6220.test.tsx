/**
 * @vitest-environment jsdom
 *
 * #6220: Fleet's "Reboot host" question says that an OS upgrade is running.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ApplianceRow } from "@/lib/api";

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

const { ApplianceDrilldownModal } = await import("./FleetTab");

afterEach(cleanup);

function askToReboot(extra: Partial<ApplianceRow>) {
  const row = {
    id: "ap-1",
    hostname: "node1",
    state: "approved",
    deployment_kind: "appliance",
    assigned_roles: [],
    capabilities: {},
    current_slot: "slot_a",
    durable_default: "slot_a",
    is_trial_boot: false,
    cluster_health: {},
    kubeapi_expose_cidrs: [],
    paired_at: "2026-12-01T00:00:00Z",
    ...extra,
  } as unknown as ApplianceRow;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ApplianceDrilldownModal
          row={row}
          onClose={() => {}}
          onApprove={() => {}}
          approving={false}
          onReject={() => {}}
          onRekey={() => {}}
          onDelete={() => {}}
          onRowUpdated={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Reboot host" }));
  expect(screen.getByText("Reboot appliance host?")).toBeTruthy();
}

describe("Fleet: rebooting a node while it upgrades (#6220)", () => {
  it("says the upgrade is running and will be stopped", () => {
    askToReboot({ last_upgrade_state: "in-flight" });
    expect(screen.getByText(/An OS upgrade is running/)).toBeTruthy();
  });

  it.each(["done", "failed", null])("says nothing after state %s", (state) => {
    askToReboot({ last_upgrade_state: state });
    expect(screen.queryByText(/An OS upgrade is running/)).toBeNull();
  });
});
