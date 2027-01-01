/**
 * @vitest-environment jsdom
 *
 * The backup dialogs ask for the operator's password (or authenticator code)
 * and send it, and show the server's answer beside the field.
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

const createAndDownload = vi.fn();
const previewManifest = vi.fn();
const restorePreflight = vi.fn();
const restore = vi.fn();
const lastRestore = vi.fn(() => Promise.resolve(null));
const list = vi.fn();
const listKinds = vi.fn();
const listArchives = vi.fn();
const previewArchiveManifest = vi.fn();
const restoreFromArchive = vi.fn();
const downloadArchive = vi.fn();
const create = vi.fn();
const update = vi.fn();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: { me: () => Promise.resolve({ is_superadmin: true }) },
    backupApi: {
      ...actual.backupApi,
      createAndDownload,
      previewManifest,
      restorePreflight,
      restore,
      lastRestore,
    },
    backupTargetsApi: {
      list,
      listKinds,
      listArchives,
      previewArchiveManifest,
      restoreFromArchive,
      downloadArchive,
      create,
      update,
    },
  };
});
vi.mock("./BackupSectionsPicker", () => ({ BackupSectionsPicker: () => null }));

const { BackupPage } = await import("./BackupPage");
const { BackupTargetsSection } = await import("./BackupTargetsSection");

function mount(ui: ReactElement) {
  return render(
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
      {ui}
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const REFUSED = "Password or authenticator code is incorrect";
const refusal = () =>
  Object.assign(new Error("Request failed with status code 403"), {
    response: { status: 403, data: { detail: REFUSED } },
  });
const ANSWER = { stepup_password: "my-password", stepup_totp_code: null };

function type(label: RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}
const answer = () => type(/^Password/, "my-password");

describe("Create + download", () => {
  function fill() {
    fireEvent.change(screen.getByPlaceholderText("At least 8 characters"), {
      target: { value: "passphrase-1" },
    });
    fireEvent.change(screen.getByPlaceholderText("Retype to catch typos"), {
      target: { value: "passphrase-1" },
    });
  }

  it("sends the answer with a full backup", async () => {
    mount(<BackupPage />);
    fill();
    // The restore card has its own fields; the create card's come first.
    fireEvent.change(screen.getAllByLabelText(/^Password/)[0]!, {
      target: { value: "my-password" },
    });
    fireEvent.click(screen.getByText("Build + download"));
    await waitFor(() =>
      expect(createAndDownload).toHaveBeenCalledWith(
        "passphrase-1",
        "",
        false,
        ANSWER,
        false,
      ),
    );
  });

  it("asks nothing when secrets are excluded", async () => {
    mount(<BackupPage />);
    fill();
    const before = screen.getAllByLabelText(/^Password/).length;
    fireEvent.click(screen.getByRole("checkbox", { name: /Exclude secrets/ }));
    expect(screen.getAllByLabelText(/^Password/).length).toBe(before - 1);
    fireEvent.click(screen.getByText("Build + download"));
    await waitFor(() =>
      expect(createAndDownload).toHaveBeenCalledWith(
        "passphrase-1",
        "",
        true,
        undefined,
        false,
      ),
    );
  });
});

describe("Restore from file", () => {
  async function fillRestore() {
    previewManifest.mockResolvedValue({
      manifest: {},
      archive_bytes: 3,
      format_recognised: true,
      selective_restore_supported: true,
      restorable: true,
    });
    const { container } = mount(<BackupPage />);
    fireEvent.change(container.querySelector('input[type="file"]')!, {
      target: { files: [new File(["zip"], "a.zip")] },
    });
    await screen.findByText("Recognised SpatiumDDI backup");
    fireEvent.change(
      screen.getByPlaceholderText("The passphrase used at backup time"),
      { target: { value: "passphrase-1" } },
    );
    fireEvent.change(screen.getByPlaceholderText("RESTORE-FROM-BACKUP"), {
      target: { value: "RESTORE-FROM-BACKUP" },
    });
    fireEvent.change(screen.getAllByLabelText(/^Password/)[1]!, {
      target: { value: "my-password" },
    });
  }

  it("does not upload the archive when the check is refused", async () => {
    restorePreflight.mockRejectedValue(refusal());
    await fillRestore();
    fireEvent.click(screen.getByText("Apply restore"));
    expect(await screen.findByText(REFUSED)).toBeTruthy();
    expect(restorePreflight).toHaveBeenCalledWith(ANSWER);
    expect(restore).not.toHaveBeenCalled();
  });

  it("uploads with the answer once the check passes", async () => {
    restorePreflight.mockResolvedValue(undefined);
    restore.mockResolvedValue({ note: "done", duration_ms: 1 });
    await fillRestore();
    fireEvent.click(screen.getByText("Apply restore"));
    await waitFor(() => expect(restore).toHaveBeenCalled());
    expect(restore.mock.calls[0]![4]).toEqual(ANSWER);
  });
});

const ARCHIVE = "spatiumddi-backup-a-20260101-000000.zip";
const TARGET = {
  id: "t-1",
  name: "local",
  kind: "local_volume",
  enabled: true,
  config: {},
  passphrase_hint: "",
  description: "",
  write_only: false,
  last_run_status: "success",
};

describe("Destinations", () => {
  async function openArchives() {
    list.mockResolvedValue([TARGET]);
    listArchives.mockResolvedValue({
      archives: [
        { filename: ARCHIVE, size_bytes: 1, created_at: "2026-01-01" },
      ],
      note: null,
    });
    mount(<BackupTargetsSection />);
    fireEvent.click(await screen.findByTitle("Expand archives"));
  }

  it("asks before downloading a stored archive", async () => {
    downloadArchive.mockRejectedValueOnce(new Error(REFUSED));
    await openArchives();
    fireEvent.click(await screen.findByTitle("Download to your computer"));
    expect(downloadArchive).not.toHaveBeenCalled();
    answer();
    fireEvent.click(screen.getByRole("button", { name: "Download" }));
    expect(await screen.findByText(REFUSED)).toBeTruthy();
    expect(downloadArchive).toHaveBeenCalledWith("t-1", ARCHIVE, ANSWER);
  });

  it("sends the answer with a restore from the destination", async () => {
    previewArchiveManifest.mockResolvedValue({
      manifest: {},
      restorable: true,
      selective_restore_supported: true,
    });
    restoreFromArchive.mockRejectedValue(refusal());
    await openArchives();
    fireEvent.click(await screen.findByTitle("Restore from this archive"));
    type(/^Passphrase/, "passphrase-1");
    fireEvent.change(screen.getByPlaceholderText("RESTORE-FROM-BACKUP"), {
      target: { value: "RESTORE-FROM-BACKUP" },
    });
    answer();
    fireEvent.click(screen.getByText("Apply restore"));
    expect(await screen.findByText(REFUSED)).toBeTruthy();
    expect(restoreFromArchive.mock.calls[0]![1]).toMatchObject(ANSWER);
  });

  it("sends the answer when adding a destination", async () => {
    list.mockResolvedValue([]);
    listKinds.mockResolvedValue([
      { kind: "local_volume", label: "Local volume", config_fields: [] },
    ]);
    create.mockRejectedValue(refusal());
    mount(<BackupTargetsSection />);
    fireEvent.click(await screen.findByText("Add target"));
    await waitFor(() => expect(listKinds).toHaveBeenCalled());
    const dialog = screen.getByRole("dialog");
    fireEvent.change(dialog.querySelector("input")!, {
      target: { value: "new" },
    });
    for (const input of dialog.querySelectorAll<HTMLInputElement>(
      'input[type="password"][autocomplete="new-password"]',
    )) {
      fireEvent.change(input, { target: { value: "passphrase-1" } });
    }
    answer();
    fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByText(REFUSED)).toBeTruthy();
    expect(create.mock.calls[0]![0]).toMatchObject(ANSWER);
  });

  async function openEdit() {
    list.mockResolvedValue([TARGET]);
    listKinds.mockResolvedValue([
      { kind: "local_volume", label: "Local volume", config_fields: [] },
    ]);
    mount(<BackupTargetsSection />);
    fireEvent.click(await screen.findByTitle("Edit"));
    await waitFor(() => expect(listKinds).toHaveBeenCalled());
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(dialog.querySelector("input")!, {
      target: { value: "renamed" },
    });
    return dialog.querySelector("form")!;
  }

  it("saves a small edit without showing a password field", async () => {
    update.mockResolvedValue(TARGET);
    const form = await openEdit();
    expect(screen.queryByLabelText(/^Password/)).toBeNull();
    fireEvent.submit(form);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(update).toHaveBeenCalledWith("t-1", { name: "renamed" });
  });

  it("shows the password field once the server asks for it", async () => {
    update.mockRejectedValueOnce(
      Object.assign(new Error("403"), {
        response: {
          status: 403,
          headers: { "x-stepup-required": "true" },
          data: { detail: "This needs re-confirmation." },
        },
      }),
    );
    update.mockResolvedValue(TARGET);
    const form = await openEdit();
    fireEvent.submit(form);
    await screen.findByLabelText(/^Password/);
    expect(screen.queryByText("This needs re-confirmation.")).toBeNull();
    answer();
    fireEvent.submit(form);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(update.mock.calls[1]![1]).toMatchObject(ANSWER);
  });
});
