/**
 * @vitest-environment jsdom
 *
 * A passing Test connection on a destination row, warning included, is a
 * polite role="status" box: a screen reader hears the pass and the warning's
 * words, and nothing raises an alert (#5358).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupTarget } from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();
const test = vi.fn();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: { list, test },
  };
});
vi.mock("./BackupSectionsPicker", () => ({ BackupSectionsPicker: () => null }));

const { BackupTargetsSection } = await import("./BackupTargetsSection");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const row = (): BackupTarget =>
  ({
    id: "t-1",
    name: "refused-row-1",
    description: "",
    kind: "azure_blob",
    enabled: true,
    config: {},
    passphrase_set: true,
    passphrase_hint: "",
    schedule_cron: null,
    retention_keep_last_n: null,
    retention_keep_days: null,
    last_run_status: "never",
    last_run_at: null,
    last_run_filename: null,
    last_run_node: null,
    last_run_bytes: null,
    last_run_duration_ms: null,
    last_run_error: null,
    next_run_at: null,
    drill_enabled: false,
    drill_cron: null,
    drill_next_run_at: null,
    drill_last_status: "never",
    drill_last_at: null,
    created_at: "2026-10-13T00:00:00Z",
    modified_at: "2026-10-13T00:00:00Z",
  }) as BackupTarget;

function open() {
  list.mockResolvedValue([row()]);
  render(
    <QueryClientProvider
      client={
        new QueryClient({
          defaultOptions: {
            queries: { retry: false },
            mutations: { retry: false },
          },
        })
      }
    >
      <BackupTargetsSection />
    </QueryClientProvider>,
  );
}

describe("a passing destination Test is announced (#5358)", () => {
  it("puts the warning inside a status box and raises no alert", async () => {
    test.mockResolvedValueOnce({
      ok: true,
      detail: "reachable",
      warning: "bucket has no lifecycle rule",
    });
    open();
    fireEvent.click(await screen.findByLabelText("Test connection"));
    const status = await screen.findByRole("status", {}, { timeout: 10000 });
    expect(status.textContent).toContain("reachable");
    expect(status.textContent).toContain("Warning:");
    expect(status.textContent).toContain("bucket has no lifecycle rule");
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
