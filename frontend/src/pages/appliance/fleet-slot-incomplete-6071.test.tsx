/**
 * @vitest-environment jsdom
 *
 * #6071 / #6074: a slot whose image write did not finish is shown as such and
 * cannot be booted, and a slot switch the node could not carry out is shown
 * with its reason, the approval still pending.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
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
    current_slot: "slot_a",
    durable_default: "slot_a",
    slot_a_version: "1.1.0",
    slot_b_version: "1.1.2",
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
}

const button = (name: string) =>
  screen.getByRole("button", { name }) as HTMLButtonElement;

describe("Fleet: a slot whose write did not finish (#6071)", () => {
  it("says so and offers neither Boot once nor Set as default", () => {
    open({ slot_b_version: "incomplete" });
    expect(screen.getByText("incomplete write")).toBeTruthy();
    expect(screen.queryByText(/candidate for upgrades/)).toBeNull();
    expect(screen.getByText(/write to this slot is not complete/)).toBeTruthy();
    expect(button("Boot once").disabled).toBe(true);
    expect(button("Set as default").disabled).toBe(true);
  });

  it("keeps both for a complete slot (control)", () => {
    open({});
    expect(button("Boot once").disabled).toBe(false);
    expect(button("Set as default").disabled).toBe(false);
  });
});

describe("Fleet: a commit the node could not do (#6074)", () => {
  it("shows the pending approval and why the node's last try failed", () => {
    open({
      current_slot: "slot_b",
      is_trial_boot: true,
      desired_default_slot: "slot_b",
      cluster_health: {
        slot_action_failure: {
          action: "set-default",
          slot: "slot_b",
          at: "2026-12-22T10:00:00Z",
          reason: "grubenv saved_entry is slot_a after the write",
        },
      },
    });
    expect(
      screen.getByText("Approval pending until the node commits it."),
    ).toBeTruthy();
    const alert = screen.getByText(/The node could not run/).parentElement!;
    expect(alert.textContent).toContain("set-default");
    expect(alert.textContent).toContain("grubenv saved_entry is slot_a");
    expect(alert.textContent).toContain("until the node commits it");
  });

  it("shows no failure when the node reports none (control)", () => {
    open({});
    expect(screen.queryByText(/The node could not run/)).toBeNull();
  });
});
