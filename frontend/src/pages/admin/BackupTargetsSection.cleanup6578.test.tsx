/**
 * @vitest-environment jsdom
 *
 * Backups with no owner tag are deleted only by an admin who was shown their
 * names (#6578).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import type { ReactElement } from "react";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type {
  BackupArchiveList,
  BackupCleanupResult,
  BackupTarget,
} from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();
const listArchives = vi.fn<() => Promise<BackupArchiveList>>();
const deleteUnmarked =
  vi.fn<(id: string, names: string[]) => Promise<BackupCleanupResult[]>>();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: { list, listArchives, deleteUnmarked },
  };
});
vi.mock("./BackupSectionsPicker", () => ({ BackupSectionsPicker: () => null }));

const { BackupTargetsSection } = await import("./BackupTargetsSection");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const target = (writeOnly = false) =>
  ({
    id: "t-1",
    name: "daily",
    description: "",
    kind: "local_volume",
    enabled: true,
    config: {},
    write_only: writeOnly,
    retention_keep_last_n: 2,
    retention_keep_days: null,
    last_run_status: "never",
  }) as unknown as BackupTarget;

const archive = (filename: string, owner: "own" | "other" | "none") => ({
  filename: `spatiumddi-backup-${filename}.zip`,
  retention_owned: owner === "own",
  unmarked: owner === "none",
  size_bytes: 1024 * 1024,
  created_at: "2026-10-13T06:51:26Z",
});

async function open(archives: ReturnType<typeof archive>[], writeOnly = false) {
  list.mockResolvedValue([target(writeOnly)]);
  listArchives.mockResolvedValue({ archives, note: null });
  render(
    <QueryClientProvider client={new QueryClient()}>
      {(<BackupTargetsSection />) as ReactElement}
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByTitle("Expand archives"));
  await screen.findByText(archives[0].filename);
}

const button = () =>
  screen.queryByRole("button", { name: "Delete old backups…" });

describe("cleaning up old backups (#6578)", () => {
  it("lists every name and sends exactly those, only after confirming", async () => {
    deleteUnmarked.mockImplementation(async (_id, names) =>
      names.map((filename, i) => ({
        filename,
        outcome: i === 0 ? "failed" : "deleted",
        detail: i === 0 ? "share said no" : null,
      })),
    );
    await open([
      archive("mine", "own"),
      archive("theirs", "other"),
      archive("old1", "none"),
      archive("old2", "none"),
    ]);
    expect(document.body.textContent).toContain(
      "2 backups with no owner tag, such as those from before the upgrade (2.0 MB) are not deleted automatically",
    );
    fireEvent.click(button()!);
    const listed = screen.getByRole("list", { name: "Backups to delete" });
    expect(
      within(listed)
        .getAllByRole("listitem")
        .map((li) => li.textContent),
    ).toEqual(["spatiumddi-backup-old1.zip", "spatiumddi-backup-old2.zip"]);
    expect(document.body.textContent).toContain("may belong to another");
    expect(document.body.textContent).toContain("1 backup here marked");
    expect(deleteUnmarked).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Delete 2 backups" }));
    await screen.findByText(/share said no/);
    expect(deleteUnmarked.mock.calls).toEqual([
      ["t-1", ["spatiumddi-backup-old1.zip", "spatiumddi-backup-old2.zip"]],
    ]);
    expect(screen.getByRole("status").textContent).toContain(
      "Deleted 1 backup.",
    );
  });

  it("sends a long list in requests of 100", async () => {
    deleteUnmarked.mockImplementation(async (_id, names) =>
      names.map((filename) => ({ filename, outcome: "deleted" })),
    );
    await open([
      archive("mine", "own"),
      ...Array.from({ length: 200 }, (_, i) => archive(`old${i}`, "none")),
    ]);
    fireEvent.click(button()!);
    fireEvent.click(screen.getByRole("button", { name: "Delete 200 backups" }));
    await waitFor(() => expect(deleteUnmarked).toHaveBeenCalledTimes(2));
    expect(deleteUnmarked.mock.calls.map((c) => c[1].length)).toEqual([
      100, 100,
    ]);
  });

  it("is disabled, and says why, with no backup of its own", async () => {
    await open([archive("old1", "none")]);
    expect((button() as HTMLButtonElement).disabled).toBe(true);
    expect(button()!.parentElement!.title).toContain("Run a backup first");
  });

  it("is not offered with nothing old, or on a write-only destination", async () => {
    await open([archive("mine", "own"), archive("theirs", "other")]);
    expect(button()).toBeNull();
    cleanup();
    await open([archive("mine", "own"), archive("old1", "none")], true);
    expect(button()).toBeNull();
  });
});
