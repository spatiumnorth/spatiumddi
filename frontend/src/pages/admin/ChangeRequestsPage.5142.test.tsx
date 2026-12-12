/**
 * @vitest-environment jsdom
 *
 * The list is cheap and carries no drift (#5142/#5283); each approvable pending
 * row asks the single GET once drawn. Approve reads "Checking…" and is off until
 * the answer arrives; a drifted row then shows the note with Approve off and
 * Reject on, a control row gets Approve back.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

import type { ChangeRequest } from "@/lib/api";

const DETAIL =
  "The change's scope changed since it was requested, so it can no longer be approved as reviewed. Reject it; the requester can cancel it and submit it again to capture the new scope.";

let release: () => void = () => {};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "me" }) },
    changeRequestsApi: {
      ...actual.changeRequestsApi,
      listPage: async () => ({
        items: [cr("drifted", true, null), cr("control", true, null)],
        total: 2,
      }),
      get: (id: string) =>
        id === "drifted"
          ? Promise.resolve(cr(id, false, DETAIL))
          : new Promise<ChangeRequest>((res) => {
              release = () => res(cr(id, true, null));
            }),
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

describe("scope drift checked lazily per row", { timeout: 15000 }, () => {
  it("draws the note with Approve off and Reject on, on first mount", async () => {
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
    const row = (await screen.findByText("op-drifted")).closest("tr")!;
    const control = screen.getByText("op-control").closest("tr")!;
    // Control row's answer is still pending: Approve is off, "Checking…".
    expect(button(control, "Checking…").disabled).toBe(true);
    await waitFor(() =>
      expect(row.textContent).toMatch(/scope changed since it was requested/),
    );
    expect(button(row, "Approve").disabled).toBe(true);
    expect(button(row, "Reject").disabled).toBe(false);
    release();
    await waitFor(() =>
      expect(button(control, "Approve").disabled).toBe(false),
    );
    expect(control.textContent).not.toMatch(/scope changed/);
  });
});
