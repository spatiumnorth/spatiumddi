/**
 * @vitest-environment jsdom
 *
 * A queued change whose target is gone reads as refused on the row's own GET
 * (#5657): the row and the Approve dialog say why, Approve & execute is off,
 * Reject stays.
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

import type { ChangeRequest } from "@/lib/api";

const GONE = "Subnet not found";

// The row's own check answers "approvable" the first time (the target is
// still there), and "gone" from then on, so the dialog's re-read is what says
// the target went away (#5657).
let calls = 0;
let firstOk = false;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "me" }) },
    changeRequestsApi: {
      ...actual.changeRequestsApi,
      listPage: async () => ({ items: [cr("gone", true, null)], total: 1 }),
      get: async (id: string) =>
        firstOk && ++calls === 1 ? cr(id, true, null) : cr(id, false, GONE),
    },
  };
});

vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true, isSuperadmin: false }),
}));

import { ChangeRequestsPage } from "./ChangeRequestsPage";

function cr(
  id: string,
  canApprove: boolean,
  reason: string | null,
): ChangeRequest {
  return {
    id,
    operation: `op-${id}`,
    resource_type: "subnet",
    resource_id: null,
    resource_display: id,
    args: {},
    preview_text: "p",
    risk_reason: "r",
    state: "pending",
    requested_by_user_id: "someone",
    requested_by_display: "someone",
    decided_by_user_id: null,
    decided_by_display: null,
    decision_note: null,
    result: null,
    error: null,
    expires_at: "2026-12-01T00:00:00Z",
    decided_at: null,
    executed_at: null,
    created_at: "2026-10-01T00:00:00Z",
    modified_at: "2026-10-01T00:00:00Z",
    can_approve: canApprove,
    approve_blocked_reason: reason,
  };
}

function button(root: HTMLElement, label: string): HTMLButtonElement {
  const b = Array.from(root.querySelectorAll("button")).find(
    (x) => x.textContent?.trim() === label,
  );
  if (!b) throw new Error(`no ${label} button`);
  return b as HTMLButtonElement;
}

afterEach(cleanup);

describe("target-gone row (#5657)", { timeout: 15000 }, () => {
  it("shows the reason on the row and holds Approve; Reject stays", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ChangeRequestsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const row = (await screen.findByText("op-gone")).closest("tr")!;
    await waitFor(() => expect(row.textContent).toMatch(GONE));
    expect(button(row, "Approve").disabled).toBe(true);
    expect(button(row, "Reject").disabled).toBe(false);
  });

  it("the Approve dialog names the refusal and disables Approve & execute", async () => {
    firstOk = true;
    calls = 0;
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { baseElement } = render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ChangeRequestsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const row = (await screen.findByText("op-gone")).closest("tr")!;
    await waitFor(() => expect(button(row, "Approve").disabled).toBe(false));
    fireEvent.click(button(row, "Approve"));
    await waitFor(() =>
      expect(baseElement.textContent).toMatch(/can no longer be approved/),
    );
    expect(baseElement.textContent).toMatch(GONE);
    fireEvent.click(screen.getByRole("checkbox"));
    const go = button(baseElement, "Approve & execute");
    expect(go.disabled).toBe(true);
  });
});
