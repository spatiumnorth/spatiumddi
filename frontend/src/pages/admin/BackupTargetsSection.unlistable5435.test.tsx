/**
 * @vitest-environment jsdom
 *
 * A destination kind that cannot list (HTTPS PUT) is not an empty
 * destination (#5435): the listing route answers 409 and the row says so.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import type { ReactElement } from "react";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupArchiveList, BackupTarget } from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();
const listArchives = vi.fn<() => Promise<BackupArchiveList>>();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: { list, listArchives },
  };
});
vi.mock("./BackupSectionsPicker", () => ({ BackupSectionsPicker: () => null }));

const { BackupTargetsSection } = await import("./BackupTargetsSection");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const NAME = "spatiumddi-backup-x-20261013-065126-a1a455.zip";

describe("archive list of a destination that cannot list (#5435)", () => {
  it("says it cannot list, names the last archive, never says none", async () => {
    list.mockResolvedValue([
      {
        id: "t-1",
        name: "put",
        description: "",
        kind: "https_put",
        enabled: true,
        config: {},
        write_only: true,
        last_run_status: "success",
        last_run_at: "2026-10-13T06:51:26Z",
        last_run_filename: NAME,
        last_run_bytes: 1024,
      } as unknown as BackupTarget,
    ]);
    listArchives.mockRejectedValue({
      response: {
        status: 409,
        data: {
          detail:
            "SpatiumDDI cannot list the archives at a https_put destination.",
        },
      },
    });
    render(
      <QueryClientProvider client={new QueryClient()}>
        {(<BackupTargetsSection />) as ReactElement}
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByTitle("Expand archives"));
    const note = await screen.findByRole("note");
    expect(note.textContent).toContain("cannot list");
    expect(note.textContent).toContain(NAME);
    expect(screen.queryByText(/No archives at this destination/)).toBeNull();
  });
});
