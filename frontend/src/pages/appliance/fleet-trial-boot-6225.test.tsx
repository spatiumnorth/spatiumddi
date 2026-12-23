/**
 * @vitest-environment jsdom
 *
 * #6225: a node that runs the new slot on an uncommitted trial boot is not
 * asked to reboot to finish the upgrade; that reboot would undo it.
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

function open(extra: Partial<ApplianceRow>) {
  const row = {
    id: "ap-1",
    hostname: "node1",
    state: "approved",
    deployment_kind: "appliance",
    assigned_roles: [],
    capabilities: {},
    current_slot: "slot_b",
    durable_default: "slot_a",
    is_trial_boot: true,
    desired_appliance_version: "1.1.2",
    last_upgrade_state: "done",
    last_upgrade_progress: {
      step: "reboot-pending",
      staged_slot: "slot_b",
      staged_boot_id: "old-boot",
    },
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
}

const button = (name: string) => screen.queryByRole("button", { name });
const reboot = () =>
  fireEvent.click(screen.getByRole("button", { name: "Reboot host" }));

describe("Fleet: a trial boot that is not committed (#6225)", () => {
  it("offers no reboot to finish the upgrade", () => {
    open({});
    expect(screen.getByText("New slot booted, not committed yet")).toBeTruthy();
    expect(screen.queryByText(/reboot to finish/)).toBeNull();
    expect(button("Reboot to boot new slot")).toBeNull();
    expect(button("Cancel pending upgrade")).toBeNull();
    expect(screen.getByText("Booted the new slot")).toBeTruthy();
  });

  it("says where Reboot host would bring the node", () => {
    open({});
    reboot();
    expect(screen.getByText(/brings the node back on slot\s*A/)).toBeTruthy();
  });

  it("still asks for the reboot while the upgrade is only staged", () => {
    open({ current_slot: "slot_a", is_trial_boot: false });
    expect(screen.getByText("Upgrade staged — reboot to finish")).toBeTruthy();
    expect(button("Reboot to boot new slot")).toBeTruthy();
    reboot();
    expect(screen.queryByText(/brings the node back/)).toBeNull();
  });

  it("keeps the reboot for a staged slot the node does not run", () => {
    // A stale trial flag must not hide the button on its own.
    open({ current_slot: "slot_a", durable_default: "slot_b" });
    expect(button("Reboot to boot new slot")).toBeTruthy();
  });

  it("shows a rollback as the failure it is", () => {
    open({
      current_slot: "slot_a",
      is_trial_boot: false,
      last_upgrade_state: "failed",
      last_upgrade_progress: { step: "failed", detail: "rolled back" },
    } as Partial<ApplianceRow>);
    expect(screen.getByText("Upgrade failed")).toBeTruthy();
    expect(button("Reboot to boot new slot")).toBeNull();
  });
});
