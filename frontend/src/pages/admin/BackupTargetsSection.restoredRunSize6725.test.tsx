/**
 * @vitest-environment jsdom
 *
 * #6725: the run a restore settles has a file name and no size. The line says
 * nothing about the size instead of "(null B)".
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupTarget } from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: { list },
    backupApi: { listSections: () => Promise.resolve([]) },
  };
});

const { BackupTargetsSection } = await import("./BackupTargetsSection");

afterEach(cleanup);

async function line(bytes: number | null) {
  list.mockResolvedValue([
    {
      id: "t-1",
      name: "local",
      kind: "local_volume",
      enabled: true,
      config: {},
      write_only: false,
      last_run_status: "success",
      last_run_at: "2026-12-26T10:00:00Z",
      last_run_filename: "a.zip",
      last_run_bytes: bytes,
    } as unknown as BackupTarget,
  ]);
  render(
    <QueryClientProvider client={new QueryClient()}>
      <BackupTargetsSection />
    </QueryClientProvider>,
  );
  return (await screen.findByText(/^last:/)).textContent ?? "";
}

describe("size of a destination's last run (#6725)", () => {
  it("is left out when the run has none", async () => {
    const text = await line(null);
    expect(text).not.toContain("null");
    expect(text).not.toContain(" B)");
  });

  it("is shown when there is one", async () => {
    expect(await line(512)).toContain("(512 B)");
  });
});
