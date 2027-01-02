/**
 * @vitest-environment jsdom
 *
 * An approved request whose change was not made is "executed" to the server.
 * The approve dialog and History have to say so (#7424).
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

const REASON = "the approval lock was lifted before the decision";

let history: ChangeRequest[] = [];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "me" }) },
    changeRequestsApi: {
      ...actual.changeRequestsApi,
      listPage: async ({ states }: { states: string[] }) => {
        const items = states.includes("pending") ? [cr("held")] : history;
        return { items, total: items.length };
      },
      get: async (id: string) => ({ ...cr(id), approve_noop_reason: REASON }),
      approve: async () => ({
        ...cr("held"),
        state: "executed",
        result: { idempotent: true },
        not_made: REASON,
      }),
    },
  };
});

vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true, isSuperadmin: false }),
}));

import { ChangeRequestsPage } from "./ChangeRequestsPage";

function cr(id: string): ChangeRequest {
  return {
    id,
    operation: `op-${id}`,
    resource_type: "approval_policy",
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
    expires_at: "2027-12-01T00:00:00Z",
    decided_at: null,
    executed_at: null,
    created_at: "2026-10-01T00:00:00Z",
    modified_at: "2026-10-01T00:00:00Z",
    can_approve: true,
    approve_blocked_reason: null,
  };
}

function button(root: HTMLElement, label: string): HTMLButtonElement {
  const b = Array.from(root.querySelectorAll("button")).find(
    (x) => x.textContent?.trim() === label,
  );
  if (!b) throw new Error(`no ${label} button`);
  return b as HTMLButtonElement;
}

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ChangeRequestsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(cleanup);

describe("a change that was not made", { timeout: 15000 }, () => {
  it("is said before the decision, and the dialog stays open after it", async () => {
    show();
    const row = (await screen.findByText("op-held")).closest("tr")!;
    await waitFor(() => button(row, "Approve"));
    fireEvent.click(button(row, "Approve"));
    await screen.findByText(/Approving will change nothing:/);
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(button(document.body, "Approve & execute"));
    await screen.findByText(
      `Approved, but the change was not made: ${REASON}.`,
    );
    expect(screen.getByText("Approve change request")).toBeTruthy();
    expect(button(document.body, "Approve & execute").disabled).toBe(true);
    expect(button(document.body, "Close")).toBeTruthy();
    expect(screen.queryByText(/Approving will change nothing/)).toBeNull();
  });

  it("does not read as executed in History", async () => {
    const done = { state: "executed" as const, can_approve: false };
    history = [
      {
        ...cr("notmade"),
        ...done,
        result: { idempotent: true },
        not_made: REASON,
      },
      { ...cr("inplace"), ...done, result: { idempotent: true } },
    ];
    show();
    fireEvent.click(await screen.findByRole("tab", { name: "history" }));
    const row = (await screen.findByText("op-notmade")).closest("tr")!;
    expect(row.textContent).toContain(`Not carried out: ${REASON}.`);
    expect(row.textContent).not.toContain("executed");
    const other = screen.getByText("op-inplace").closest("tr")!;
    expect(other.textContent).toContain("executed");
    expect(other.textContent).toContain("Nothing left to change.");
  });
});
