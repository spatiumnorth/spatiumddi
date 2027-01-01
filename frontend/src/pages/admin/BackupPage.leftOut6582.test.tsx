/**
 * @vitest-environment jsdom
 *
 * A backup leaves out the logs, metric samples and scan history unless the
 * Manual tab's box is ticked, and both restore dialogs say what an archive
 * leaves out (#6582).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ReactElement } from "react";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupManifestPreviewResponse, BackupSection } from "@/lib/api";

const createAndDownload = vi.fn();
const previewManifest = vi.fn();
const previewArchiveManifest = vi.fn();
const section = (key: string, label: string): BackupSection => ({
  key,
  label,
  description: "",
  table_count: 1,
  volatile: true,
  selectable: true,
});

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: { me: () => Promise.resolve({ is_superadmin: true }) },
    backupApi: {
      createAndDownload,
      previewManifest,
      lastRestore: () => Promise.resolve(null),
      listSections: () =>
        Promise.resolve([section("logs", "Logs"), section("dns", "DNS")]),
    },
    backupTargetsApi: {
      list: () =>
        Promise.resolve([
          {
            id: "t-1",
            name: "local",
            kind: "local_volume",
            enabled: true,
            config: {},
            write_only: false,
            last_run_status: "never",
          },
        ]),
      listArchives: () =>
        Promise.resolve({
          archives: [
            {
              filename: "a.zip",
              size_bytes: 10,
              created_at: "2026-12-31T06:00:00Z",
              node_name: null,
            },
          ],
          note: null,
        }),
      previewArchiveManifest,
    },
  };
});

const { api, backupApi: realApi } =
  await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
const { BackupPage } = await import("./BackupPage");
const { BackupTargetsSection } = await import("./BackupTargetsSection");

const PREVIEW: BackupManifestPreviewResponse = {
  manifest: { format: "spatiumddi-backup", format_version: 2 },
  archive_bytes: 10,
  format_recognised: true,
  dump_format: "custom",
  selective_restore_supported: true,
  restorable: true,
  left_out_sections: ["logs"],
};

function mount(ui: ReactElement) {
  return render(
    <QueryClientProvider client={new QueryClient()}>{ui}</QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.restoreAllMocks();
});

describe("Create + download", () => {
  async function build(tick: boolean) {
    mount(<BackupPage />);
    const box = screen.getByRole("checkbox", {
      name: /Include logs, metric samples and scan history/,
    }) as HTMLInputElement;
    expect(box.checked).toBe(false);
    expect(box.closest("label")!.textContent).toMatch(/start empty/);
    if (tick) fireEvent.click(box);
    for (const field of ["At least 8 characters", "Retype to catch typos"])
      fireEvent.change(screen.getByPlaceholderText(field), {
        target: { value: "passphrase-1" },
      });
    fireEvent.click(screen.getByText("Build + download"));
    await waitFor(() => expect(createAndDownload).toHaveBeenCalled());
    return createAndDownload.mock.calls[0]![4];
  }

  it("leaves them out unless the box is ticked", async () => {
    expect(await build(false)).toBe(false);
  });

  it("asks for them when it is", async () => {
    expect(await build(true)).toBe(true);
  });

  it("says what a backup without them still tells about clients", () => {
    mount(<BackupPage />);
    const box = screen.getByRole("checkbox", {
      name: /Include logs, metric samples and scan history/,
    });
    const said = box.closest("label")!.textContent;
    expect(said).toMatch(
      /Every backup still shows which device had which address and when/,
    );
    expect(said).toMatch(
      /names that clients asked for: in the blocked lookups/,
    );
  });

  it("does not call it the whole install", async () => {
    mount(<BackupPage />);
    expect(screen.getByText(/install's data and its keys/)).toBeTruthy();
    cleanup();
    mount(<BackupTargetsSection />);
    fireEvent.click(await screen.findByTitle("Expand archives"));
    fireEvent.click(await screen.findByTitle("Download to your computer"));
    expect(screen.getByText(/install's data and its keys/)).toBeTruthy();
  });
});

describe("the request", () => {
  it.each([
    [true, "true"],
    [false, null],
  ])("whole=%s sends %s", async (whole, sent) => {
    const post = vi.spyOn(api, "post").mockRejectedValue(new Error("stop"));
    await expect(
      realApi.createAndDownload("passphrase-1", "", false, undefined, whole),
    ).rejects.toThrow("stop");
    expect((post.mock.calls[0]![1] as FormData).get("whole")).toBe(sent);
  });
});

describe("the restore dialogs name what the archive leaves out", () => {
  it("Restore from file", async () => {
    previewManifest.mockResolvedValue(PREVIEW);
    const { container } = mount(<BackupPage />);
    fireEvent.change(container.querySelector('input[type="file"]')!, {
      target: { files: [new File(["zip"], "a.zip")] },
    });
    expect(
      (await screen.findByText(/not in this archive/i)).textContent,
    ).toContain("Logs");
  });

  it("Restore from a destination's archive", async () => {
    previewArchiveManifest.mockResolvedValue(PREVIEW);
    mount(<BackupTargetsSection />);
    fireEvent.click(await screen.findByTitle("Expand archives"));
    fireEvent.click(await screen.findByTitle("Restore from this archive"));
    expect(
      (await screen.findByText(/not in this archive/i)).textContent,
    ).toContain("Logs");
  });
});
