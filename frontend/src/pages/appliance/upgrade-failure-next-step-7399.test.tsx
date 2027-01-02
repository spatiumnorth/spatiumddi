/**
 * @vitest-environment jsdom
 *
 * #7399: the Rolling Upgrade page says what to do after a failed run.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  applianceUpgradeImagesApi,
  clusterUpgradesApi,
  type SystemUpgradeRun,
} from "@/lib/api";
import { ClusterUpgradeTab } from "./ClusterUpgradeTab";

vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ isSuperadmin: true }),
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function run(over: Partial<SystemUpgradeRun>): SystemUpgradeRun {
  return {
    id: "11111111-1111-1111-1111-111111111111",
    kind: "cluster_rolling",
    state: "failed",
    target_version: "9.9.9",
    source_versions: {},
    plan: {
      node_order: ["node-a", "node-b"],
      slot_image_url: "",
      cnpg_cluster_name: "",
      cnpg_namespace: null,
    },
    progress: { events: [], per_node: {} },
    lease_holder: null,
    lease_acquired_at: null,
    last_error: "boom",
    started_by_user_id: null,
    started_at: "2026-12-01T10:00:00Z",
    finished_at: "2026-12-01T11:00:00Z",
    ...over,
  };
}

function mount(runs: SystemUpgradeRun[]) {
  vi.spyOn(clusterUpgradesApi, "runs").mockResolvedValue(runs);
  vi.spyOn(clusterUpgradesApi, "lease").mockResolvedValue({
    held: false,
  } as never);
  vi.spyOn(applianceUpgradeImagesApi, "list").mockResolvedValue([]);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <ClusterUpgradeTab />
    </QueryClientProvider>,
  );
}

const drained = run({
  progress: {
    events: [{ event: "node_failed", at: "", failure_category: "drain_stuck" }],
    per_node: {
      "node-b": {
        ok: false,
        failed_at: "drain",
        error: "eviction refused",
        steps: [],
        failure_category: "drain_stuck",
      },
    },
  },
});

describe("failed rolling upgrade", () => {
  it("shows the next step for the node that failed", async () => {
    mount([drained]);
    const step = await screen.findByText("Next step:");
    expect(step.parentElement?.textContent).toContain("plan a fresh run");
    expect(step.parentElement?.textContent).not.toMatch(/abort/i);
  });

  it("shows the next step for a failure that names no node", async () => {
    mount([
      run({
        progress: {
          events: [
            {
              event: "chart_bump_failed",
              at: "",
              failure_category: "chart_bump_failed",
            },
          ],
          per_node: {},
        },
      }),
    ]);
    const step = await screen.findByText("Next step:");
    expect(step.parentElement?.textContent).toContain(
      "delete job helm-install-spatium-control",
    );
  });

  it("says nothing once a later run has ended otherwise", async () => {
    // Never started, so the API lists it first; it ended after the failure.
    mount([
      drained,
      run({
        id: "22222222-2222-2222-2222-222222222222",
        state: "aborted",
        started_at: null,
        finished_at: "2026-12-02T10:00:00Z",
        last_error: null,
      }),
    ]);
    await screen.findByText("History");
    expect(screen.queryByText("Next step:")).toBeNull();
  });
});
