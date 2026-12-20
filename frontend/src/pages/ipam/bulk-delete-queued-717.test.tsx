/**
 * @vitest-environment jsdom
 *
 * A bulk address delete the two-person approval queue took says so (#717).
 *
 * With `governance.approvals` on and a `bulk_delete:ip_address` policy
 * matching, POST /ipam/addresses/bulk-delete answers 202 with a queued change
 * request and deletes nothing. The dialog said nothing of the kind: it read
 * the body as the delete counts and closed. It now stays open on a neutral
 * notice with a link to the request, and does not offer to send it again.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const bulkDelete = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: {
      ...actual.ipamApi,
      bulkDeleteAddresses: (...a: unknown[]) => bulkDelete(...a),
    },
  };
});

import { BulkDeleteAddressesModal } from "./IPAMPage";

afterEach(() => {
  cleanup();
  bulkDelete.mockReset();
});

function show(onDone: () => void) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <BulkDeleteAddressesModal
          ipIds={["a", "b"]}
          onClose={() => {}}
          onDone={onDone}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("bulk address delete queued for approval (#717)", () => {
  it("says so, links the request, stays open and cannot be sent twice", async () => {
    bulkDelete.mockResolvedValue({
      status: 202,
      data: {
        change_request_id: "cr-1",
        state: "pending",
        preview_text: "Soft-delete (orphan) 2 IP address(es)",
      },
    });
    const onDone = vi.fn();
    show(onDone);
    fireEvent.click(screen.getByRole("button", { name: "Mark as orphan" }));

    const note = await screen.findByRole("status");
    expect(note.textContent).toMatch(/Submitted for approval/);
    expect(note.textContent).toMatch(/Nothing has been deleted/);
    expect(
      screen.getByRole("link", { name: "View the change request" }),
    ).toHaveProperty(
      "href",
      expect.stringMatching(/\/admin\/change-requests$/),
    );
    expect(screen.queryByRole("alert")).toBeNull();
    expect(
      (
        screen.getByRole("button", {
          name: "Mark as orphan",
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    expect(onDone).not.toHaveBeenCalled();
    expect(bulkDelete).toHaveBeenCalledTimes(1);
  });

  it("an inline 200 still closes as before", async () => {
    bulkDelete.mockResolvedValue({
      status: 200,
      data: { deleted_count: 2, not_found: [], skipped: [] },
    });
    const onDone = vi.fn();
    show(onDone);
    fireEvent.click(screen.getByRole("button", { name: "Mark as orphan" }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(screen.queryByRole("status")).toBeNull();
  });
});
