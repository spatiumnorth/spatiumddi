/**
 * @vitest-environment jsdom
 *
 * A drill the page did not start (the schedule's) ends while the history
 * poll is running: the readiness card above it has to follow (#6106).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type {
  BackupTarget,
  RestoreDrill,
  RestoreDrillReadiness,
} from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();
const listDrills = vi.fn<() => Promise<RestoreDrill[]>>();
const drillReadiness = vi.fn<() => Promise<RestoreDrillReadiness>>();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: {
      list,
      listDrills,
      drillReadiness,
      update: vi.fn(),
      runDrill: vi.fn(),
    },
  };
});

const { RestoreDrillsSection } = await import("./RestoreDrillsSection");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const target = (id: string, status: string): BackupTarget =>
  ({
    id,
    name: `dest-${id}`,
    kind: "local_volume",
    enabled: true,
    drill_enabled: true,
    drill_cron: "0 4 1 1 *",
    drill_last_status: status,
  }) as BackupTarget;

const drill = (id: string, state: string): RestoreDrill =>
  ({
    id: `drill-${id}`,
    target_id: id,
    state,
    started_at: "2026-12-22T04:00:00Z",
    assertions: [],
  }) as unknown as RestoreDrill;

const readiness = (passedAt: string | null) =>
  ({
    targets: [
      { target_id: "t1", last_passed_at: passedAt, verified: !!passedAt },
    ],
  }) as unknown as RestoreDrillReadiness;

function open() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <RestoreDrillsSection />
    </QueryClientProvider>,
  );
}

const runButtons = () =>
  screen.getAllByRole("button", { name: /run drill/i }) as HTMLButtonElement[];

describe(
  "Restore Drills after a scheduled drill ends (#6106)",
  { timeout: 40000 },
  () => {
    it("reads the verdict and last proven again", async () => {
      list
        .mockResolvedValueOnce([target("t1", "in_progress")])
        .mockResolvedValue([target("t1", "passed")]);
      listDrills
        .mockResolvedValueOnce([drill("t1", "running")])
        .mockResolvedValue([drill("t1", "passed")]);
      drillReadiness
        .mockResolvedValueOnce(readiness(null))
        .mockResolvedValue(readiness(new Date().toISOString()));
      open();
      await screen.findByText("never", {}, { timeout: 10000 });
      expect(runButtons()[0].disabled).toBe(true);

      // The history poll runs every 5 s.
      await screen.findByText("under an hour ago", {}, { timeout: 15000 });
      await waitFor(() => expect(runButtons()[0].disabled).toBe(false));
      expect(screen.queryByText("Running")).toBeNull();
    });

    it("follows one drill that ends while another still runs", async () => {
      list
        .mockResolvedValueOnce([
          target("t1", "in_progress"),
          target("t2", "in_progress"),
        ])
        .mockResolvedValue([
          target("t1", "passed"),
          target("t2", "in_progress"),
        ]);
      listDrills
        .mockResolvedValueOnce([drill("t1", "running"), drill("t2", "running")])
        .mockResolvedValue([drill("t1", "passed"), drill("t2", "running")]);
      drillReadiness.mockResolvedValue(readiness(null));
      open();
      await screen.findByText("dest-t2", {}, { timeout: 10000 });

      await waitFor(() => expect(runButtons()[0].disabled).toBe(false), {
        timeout: 15000,
      });
      expect(runButtons()[1].disabled).toBe(true);
    });
  },
);
