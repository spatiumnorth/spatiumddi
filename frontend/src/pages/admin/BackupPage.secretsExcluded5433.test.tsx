/**
 * @vitest-environment jsdom
 *
 * The Restore-from-file card tells the operator, before Apply, that an
 * Exclude-secrets archive leaves nobody able to sign in, and makes them
 * acknowledge it (#5433).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupManifestPreviewResponse } from "@/lib/api";

const previewManifest =
  vi.fn<(f: File) => Promise<BackupManifestPreviewResponse>>();
const restore = vi.fn();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    backupApi: { ...actual.backupApi, previewManifest, restore },
  };
});
// The section picker's own catalog query is not under test: a stub that
// switches to Selective with one section ticked.
vi.mock("./BackupSectionsPicker", () => ({
  BackupSectionsPicker: ({
    onModeChange,
    onChange,
  }: {
    onModeChange: (m: "full" | "selective") => void;
    onChange: (s: string[]) => void;
  }) => (
    <div>
      <button type="button" onClick={() => onModeChange("full")}>
        stub-full
      </button>
      <button
        type="button"
        onClick={() => {
          onModeChange("selective");
          onChange(["ipam"]);
        }}
      >
        stub-selective
      </button>
    </div>
  ),
}));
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

async function pickAndFill(preview: BackupManifestPreviewResponse) {
  previewManifest.mockResolvedValue(preview);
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
  const file = new File(["zip"], "a.zip", { type: "application/zip" });
  fireEvent.change(container.querySelector('input[type="file"]')!, {
    target: { files: [file] },
  });
  await screen.findByText("stub-selective");
  fireEvent.change(
    screen.getByPlaceholderText("The passphrase used at backup time"),
    { target: { value: "passphrase-123" } },
  );
  fireEvent.change(screen.getByPlaceholderText("RESTORE-FROM-BACKUP"), {
    target: { value: "RESTORE-FROM-BACKUP" },
  });
  return container;
}

function applyButton(): HTMLButtonElement {
  return screen.getByText("Apply restore").closest("button")!;
}

const base: BackupManifestPreviewResponse = {
  manifest: { format: "spatiumddi-backup", format_version: 2 },
  archive_bytes: 100,
  format_recognised: true,
  dump_format: "plain",
  selective_restore_supported: false,
  restorable: true,
};

describe("restore card warns about an Exclude-secrets archive (#5433)", () => {
  it("names the sign-in consequence and holds Apply until acknowledged", async () => {
    await pickAndFill({ ...base, secrets_excluded: true });
    expect(screen.getByText(/nobody can sign in after it is/)).toBeTruthy();
    expect(applyButton().disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(/I understand nobody can sign in/));
    expect(applyButton().disabled).toBe(false);
  });

  it("says nothing of the kind for a regular archive", async () => {
    await pickAndFill(base);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(applyButton().disabled).toBe(false);
  });
});
