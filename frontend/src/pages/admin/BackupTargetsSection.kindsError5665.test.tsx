/**
 * @vitest-environment jsdom
 *
 * When the destination kinds cannot be read, Add backup target shows the
 * error and cannot be submitted, instead of an empty picker (#5665).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupTarget, BackupTargetKind } from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();
const listKinds = vi.fn<() => Promise<BackupTargetKind[]>>();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: { list, listKinds },
  };
});
vi.mock("./BackupSectionsPicker", () => ({ BackupSectionsPicker: () => null }));

const { BackupTargetsSection } = await import("./BackupTargetsSection");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Add backup target with unreadable kinds (#5665)", () => {
  it("shows the read error and disables the form", async () => {
    list.mockResolvedValue([]);
    listKinds.mockRejectedValue(new Error("kinds boom"));
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <BackupTargetsSection />
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: /add/i }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/destination kinds/i);
    expect(alert.textContent).toMatch(/kinds boom/);
    const picker = Array.from(document.querySelectorAll("select")).find((el) =>
      el.textContent?.includes("local_volume"),
    );
    expect(picker).toBeUndefined();
    const kindSelect = screen
      .getByText(/^Destination kind/)
      .closest("label")!
      .querySelector("select")!;
    expect(kindSelect.disabled).toBe(true);
    expect(screen.getByRole("button", { name: /^create/i })).toHaveProperty(
      "disabled",
      true,
    );
  });

  it("says so in Edit too, where no destination setting can be drawn", async () => {
    list.mockResolvedValue([
      {
        id: "t-1",
        name: "ftp-1",
        description: "",
        kind: "ftp",
        enabled: true,
        config: {},
        passphrase_set: true,
        passphrase_hint: "",
        schedule_cron: null,
        retention_keep_last_n: null,
        retention_keep_days: null,
        write_only: false,
        last_run_status: "never",
        last_run_at: null,
        last_run_filename: null,
      } as unknown as BackupTarget,
    ]);
    listKinds.mockRejectedValue(new Error("kinds boom"));
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <BackupTargetsSection />
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByTitle("Edit"));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/kinds boom/);
    expect(alert.textContent).toMatch(/settings cannot be shown/);
  });
});
