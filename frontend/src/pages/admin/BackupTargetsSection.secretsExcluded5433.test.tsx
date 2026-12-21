/**
 * @vitest-environment jsdom
 *
 * A destination's Restore-from-archive modal warns that an Exclude-secrets
 * archive leaves nobody able to sign in and holds Apply until acknowledged
 * (#5433).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import type { ReactElement } from "react";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type {
  BackupArchiveList,
  BackupManifestPreviewResponse,
  BackupTarget,
} from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();
const listArchives = vi.fn<() => Promise<BackupArchiveList>>();
const previewArchiveManifest =
  vi.fn<(id: string, f: string) => Promise<BackupManifestPreviewResponse>>();
const restoreFromArchive = vi.fn();
const listSections = vi.fn(() => Promise.resolve([]));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: {
      list,
      listArchives,
      previewArchiveManifest,
      restoreFromArchive,
    },
    backupApi: { listSections },
  };
});

const { BackupTargetsSection } = await import("./BackupTargetsSection");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const NAME = "spatiumddi-backup-x-20261031-120000-a1a455.zip";

function preview(excluded: boolean): BackupManifestPreviewResponse {
  return {
    manifest: { format: "spatiumddi-backup", format_version: 2 },
    archive_bytes: 10,
    format_recognised: true,
    dump_format: "plain",
    selective_restore_supported: false,
    restorable: true,
    secrets_excluded: excluded,
  };
}

async function openAndFill(p: BackupManifestPreviewResponse) {
  list.mockResolvedValue([
    {
      id: "t-1",
      name: "local",
      kind: "local_volume",
      enabled: true,
      config: {},
      write_only: false,
      last_run_status: "never",
    } as unknown as BackupTarget,
  ]);
  listArchives.mockResolvedValue({
    archives: [
      {
        filename: NAME,
        size_bytes: 10,
        created_at: "2026-10-31T12:00:00Z",
        node_name: null,
      },
    ],
    note: null,
  });
  if (p instanceof Error || !(p as { manifest?: unknown })?.manifest)
    previewArchiveManifest.mockRejectedValue(p);
  else
    previewArchiveManifest.mockResolvedValue(
      p as BackupManifestPreviewResponse,
    );
  render(
    (
      <QueryClientProvider client={new QueryClient()}>
        <BackupTargetsSection />
      </QueryClientProvider>
    ) as ReactElement,
  );
  fireEvent.click(await screen.findByTitle("Expand archives"));
  fireEvent.click(await screen.findByLabelText("Restore from this archive"));
  await vi.waitFor(() =>
    expect(previewArchiveManifest).toHaveBeenCalledWith("t-1", NAME),
  );
  const dialog = await screen.findByRole("dialog");
  fireEvent.change(dialog.querySelector('input[type="password"]')!, {
    target: { value: "correct-horse-battery" },
  });
  fireEvent.change(
    dialog.querySelector('input[placeholder="RESTORE-FROM-BACKUP"]')!,
    {
      target: { value: "RESTORE-FROM-BACKUP" },
    },
  );
}

function applyButton(): HTMLButtonElement {
  return screen.getByRole("button", {
    name: "Apply restore",
  }) as HTMLButtonElement;
}

describe("Restore from archive: an Exclude-secrets archive (#5433)", () => {
  it("warns that nobody can sign in and holds Apply until acknowledged", async () => {
    await openAndFill(preview(true));
    expect(
      await screen.findByText(/nobody can sign in after it is/),
    ).toBeTruthy();
    expect(applyButton().disabled).toBe(true);
    fireEvent.click(screen.getByRole("checkbox"));
    await vi.waitFor(() => expect(applyButton().disabled).toBe(false));
  });

  it("shows no such warning for a regular archive", async () => {
    await openAndFill(preview(false));
    await vi.waitFor(() => expect(applyButton().disabled).toBe(false));
    expect(screen.queryByText(/nobody can sign in/)).toBeNull();
  });
});
