/**
 * @vitest-environment jsdom
 *
 * Retention only deletes what the destination itself made (#6578): the archive
 * list marks the others, and Run now says how many were left.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import type { ReactElement } from "react";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type {
  BackupArchiveList,
  BackupRunNowOutcome,
  BackupTarget,
} from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();
const listArchives = vi.fn<() => Promise<BackupArchiveList>>();
const runNow = vi.fn<() => Promise<BackupRunNowOutcome>>();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: { list, listArchives, runNow },
  };
});
vi.mock("./BackupSectionsPicker", () => ({ BackupSectionsPicker: () => null }));

const { BackupTargetsSection } = await import("./BackupTargetsSection");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const target = (keep: number | null) =>
  ({
    id: "t-1",
    name: "daily",
    description: "",
    kind: "local_volume",
    enabled: true,
    config: {},
    write_only: false,
    retention_keep_last_n: keep,
    retention_keep_days: null,
    last_run_status: "never",
  }) as unknown as BackupTarget;

const archive = (filename: string, retention_owned: boolean) => ({
  filename,
  retention_owned,
  size_bytes: 1024,
  created_at: "2026-10-13T06:51:26Z",
});

const mount = () =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      {(<BackupTargetsSection />) as ReactElement}
    </QueryClientProvider>,
  );

describe("archives a destination did not make (#6578)", () => {
  it("marks them, and only them, when retention is set", async () => {
    list.mockResolvedValue([target(2)]);
    listArchives.mockResolvedValue({
      archives: [archive("mine.zip", true), archive("theirs.zip", false)],
      note: null,
    });
    mount();
    fireEvent.click(await screen.findByTitle("Expand archives"));
    await screen.findByText("theirs.zip");
    const marks = screen.getAllByText("kept by retention");
    expect(marks).toHaveLength(1);
    expect(marks[0].closest("li")?.textContent).toContain("theirs.zip");
  });

  it("marks nothing when the destination keeps everything", async () => {
    list.mockResolvedValue([target(null)]);
    listArchives.mockResolvedValue({
      archives: [archive("theirs.zip", false)],
      note: null,
    });
    mount();
    fireEvent.click(await screen.findByTitle("Expand archives"));
    await screen.findByText("theirs.zip");
    expect(screen.queryByText("kept by retention")).toBeNull();
  });

  it("says after Run now how many retention left alone", async () => {
    list.mockResolvedValue([target(2)]);
    runNow.mockResolvedValue({
      success: true,
      filename: "new.zip",
      bytes: 1,
      duration_ms: 1,
      deleted: 0,
      kept_unowned: 3,
      error: null,
    });
    mount();
    fireEvent.click(await screen.findByLabelText("Run now"));
    expect(await screen.findByText(/Retention left 3 archives/)).toBeTruthy();
  });
});
