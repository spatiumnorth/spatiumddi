/**
 * @vitest-environment jsdom
 *
 * Under a failed restore the card of an earlier one is not shown: the safety
 * dump it names is not the one to go back to (#7476).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const previewManifest = vi.fn();
const restore = vi.fn();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ is_superadmin: true }) },
    backupApi: {
      ...actual.backupApi,
      previewManifest,
      restore,
      restorePreflight: () => Promise.resolve(),
      lastRestore: () =>
        Promise.resolve({
          success: true,
          pre_restore_safety_path: "/backups/pre-restore-older.zip",
          duration_ms: 5,
          manifest: {},
          secrets_payload_keys: [],
          note: "Restore complete.",
          performed_at: "2027-01-01T00:00:00Z",
          performed_by: "admin",
        }),
    },
  };
});
vi.mock("./BackupSectionsPicker", () => ({ BackupSectionsPicker: () => null }));
vi.mock("./BackupTargetsSection", () => ({ BackupTargetsSection: () => null }));
vi.mock("./FactoryResetSection", () => ({ FactoryResetSection: () => null }));
vi.mock("./RestoreDrillsSection", () => ({
  RestoreDrillsSection: () => null,
}));

const { BackupPage } = await import("./BackupPage");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("the last restore card under a failed restore (#7476)", () => {
  it("goes while the error stands", async () => {
    previewManifest.mockResolvedValue({
      manifest: { format: "spatiumddi-backup", format_version: 2 },
      archive_bytes: 1,
      format_recognised: true,
      dump_format: "custom",
      selective_restore_supported: true,
    });
    restore.mockRejectedValue(new Error("the restore failed"));
    const { container } = render(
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
        <BackupPage />
      </QueryClientProvider>,
    );
    expect(
      await screen.findByText("/backups/pre-restore-older.zip"),
    ).toBeTruthy();
    fireEvent.change(container.querySelector('input[type="file"]')!, {
      target: {
        files: [new File(["zip"], "a.zip", { type: "application/zip" })],
      },
    });
    fireEvent.change(
      await screen.findByPlaceholderText("The passphrase used at backup time"),
      { target: { value: "passphrase-123" } },
    );
    fireEvent.change(screen.getByPlaceholderText("RESTORE-FROM-BACKUP"), {
      target: { value: "RESTORE-FROM-BACKUP" },
    });
    fireEvent.click(screen.getByText("Apply restore"));
    await screen.findByText(/the restore failed|Restore failed/);
    expect(screen.queryByText("/backups/pre-restore-older.zip")).toBeNull();
  });
});
