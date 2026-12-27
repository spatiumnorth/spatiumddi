/**
 * @vitest-environment jsdom
 *
 * A restore that answers has still ended the session: the sign-in note has to
 * survive the answer (#6620), unless no session was touched. After an
 * Exclude-secrets archive it says that no password is left (#6695).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  hasRestoreInFlight,
  markRestoreInFlight,
  restoreClearedPasswords,
  settleRestoreNote,
} from "@/lib/restoreInFlight";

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
      // #6702's step-up check ahead of the upload; unused until it is in.
      restorePreflight: () => Promise.resolve(),
      lastRestore: () => Promise.resolve(null),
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

beforeEach(() => sessionStorage.clear());
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function pressApply(secretsExcluded = false) {
  previewManifest.mockResolvedValue({
    secrets_excluded: secretsExcluded,
    manifest: { format: "spatiumddi-backup", format_version: 2 },
    archive_bytes: 1,
    format_recognised: true,
    dump_format: "custom",
    selective_restore_supported: true,
  });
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
  if (secretsExcluded)
    fireEvent.click(screen.getByLabelText(/I understand nobody can sign in/));
  fireEvent.click(screen.getByText("Apply restore"));
  await vi.waitFor(() => expect(restore).toHaveBeenCalled());
}

async function restoreAnswering(sessionsEnded: number | null) {
  restore.mockResolvedValue({
    success: true,
    pre_restore_safety_path: null,
    duration_ms: 5,
    manifest: {},
    secrets_payload_keys: [],
    note: "Restore complete.",
    sessions_ended: sessionsEnded,
  });
  await pressApply();
  await screen.findByText("Restore complete.");
}

describe("restore sign-in note after the answer (#6620)", () => {
  it("is kept when the restore ended the sessions", async () => {
    await restoreAnswering(1);
    expect(hasRestoreInFlight()).toBe(true);
    expect(restoreClearedPasswords()).toBe(false);
  });

  it("is cleared when the restore left the sessions alone", async () => {
    await restoreAnswering(null);
    expect(hasRestoreInFlight()).toBe(false);
  });
});

describe("restore sign-in note of an Exclude-secrets archive (#6695)", () => {
  it("says so from the press on, for a page that leaves before the answer", async () => {
    restore.mockReturnValue(new Promise(() => {}));
    await pressApply(true);
    expect(restoreClearedPasswords()).toBe(true);
  });

  it("records that the passwords are gone, until the next restore", () => {
    settleRestoreNote({
      sessions_ended: 1,
      manifest: { secrets_excluded: true },
    });
    expect(restoreClearedPasswords()).toBe(true);
    markRestoreInFlight();
    expect(restoreClearedPasswords()).toBe(false);
  });
});
