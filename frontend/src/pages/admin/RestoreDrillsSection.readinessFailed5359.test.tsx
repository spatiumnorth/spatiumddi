/**
 * @vitest-environment jsdom
 *
 * A failed readiness read is not "never proven" (#5359).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupTarget } from "@/lib/api";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: {
      list: async () =>
        [
          {
            id: "t1",
            name: "dest-1",
            kind: "azure_blob",
            enabled: true,
            drill_enabled: true,
            drill_cron: "0 4 1 1 *",
            drill_last_status: "never",
          },
        ] as BackupTarget[],
      update: vi.fn(),
      drillReadiness: () => Promise.reject(new Error("Network Error")),
      listDrills: async () => [],
      runDrill: vi.fn(),
    },
  };
});

const { RestoreDrillsSection } = await import("./RestoreDrillsSection");

afterEach(cleanup);

describe("Restore Drills readiness failed read (#5359)", () => {
  it("says the readiness could not be read, not 'never'", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <RestoreDrillsSection />
      </QueryClientProvider>,
    );
    expect(
      await screen.findByText(/Couldn't load the restore-drill readiness/),
      // the retry policy may delay the failure
    ).toBeTruthy();
    expect(screen.queryByText("never")).toBeNull();
  }, 30000);
});
