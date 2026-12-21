/**
 * @vitest-environment jsdom
 *
 * Both import dialogs end in an outcome box. It is a status region so a
 * screen reader hears it (#5672), and the subnet import names the rows the
 * API refused at the commit instead of ending in a clean "Import complete"
 * (#5691).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const { preview, commit, addrPreview, addrCommit } = vi.hoisted(() => ({
  preview: vi.fn(),
  commit: vi.fn(),
  addrPreview: vi.fn(),
  addrCommit: vi.fn(),
}));

vi.mock("@/lib/api", async (orig) => ({
  ...(await orig<object>()),
  ipamIoApi: {
    preview,
    commit,
    previewAddresses: addrPreview,
    commitAddresses: addrCommit,
  },
}));

import { AddressImportModal, ImportModal } from "./ImportExportModals";
import type { IPSpace, Subnet } from "@/lib/api";

afterEach(cleanup);

const okPreview = {
  summary: { creates: 1, updates: 0, conflicts: 0, errors: 0 },
  creates: [],
  updates: [],
  conflicts: [],
  errors: [],
};

async function pickPreviewCommit(container: HTMLElement) {
  const user = userEvent.setup();
  const input = container.querySelector('input[type="file"]') as HTMLElement;
  await user.upload(input, new File(["network\n"], "a.csv"));
  await user.click(screen.getByRole("button", { name: "Preview" }));
  const commitBtn = await screen.findByRole("button", {
    name: "Commit import",
  });
  await waitFor(() =>
    expect((commitBtn as HTMLButtonElement).disabled).toBe(false),
  );
  await user.click(commitBtn);
}

describe("subnet import outcome", () => {
  it("names refused rows and is a status region", async () => {
    preview.mockResolvedValue(okPreview);
    commit.mockResolvedValue({
      space_id: "sp",
      created_subnets: 1,
      updated_subnets: 0,
      skipped: 0,
      auto_created_blocks: 0,
      errors: ["10.20.8.0/22: auto-parent block would overlap existing block"],
    });
    const { container } = render(
      <ImportModal
        spaces={[{ id: "sp", name: "S" } as unknown as IPSpace]}
        onClose={() => {}}
        onCommitted={() => {}}
      />,
    );
    await pickPreviewCommit(container);
    expect((await screen.findByRole("status")).textContent).toContain(
      "Import complete",
    );
    expect((await screen.findByRole("alert")).textContent).toContain(
      "1 row refused — first: 10.20.8.0/22: auto-parent block would overlap",
    );
  });

  it("shows no alert for a clean import", async () => {
    preview.mockResolvedValue(okPreview);
    commit.mockResolvedValue({
      space_id: "sp",
      created_subnets: 2,
      updated_subnets: 0,
      skipped: 0,
      auto_created_blocks: 0,
      errors: [],
    });
    const { container } = render(
      <ImportModal
        spaces={[{ id: "sp", name: "S" } as unknown as IPSpace]}
        onClose={() => {}}
        onCommitted={() => {}}
      />,
    );
    await pickPreviewCommit(container);
    await screen.findByRole("status");
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("address import outcome", () => {
  it("is a status region", async () => {
    addrPreview.mockResolvedValue(okPreview);
    addrCommit.mockResolvedValue({
      subnet_id: "s1",
      created: 1,
      updated: 0,
      skipped: 0,
      dns_synced: 0,
      errors: [],
    });
    const { container } = render(
      <AddressImportModal
        subnet={{ id: "s1", network: "10.0.0.0/24" } as unknown as Subnet}
        onClose={() => {}}
        onCommitted={() => {}}
      />,
    );
    await pickPreviewCommit(container);
    expect((await screen.findByRole("status")).textContent).toContain(
      "Import complete",
    );
  });
});
