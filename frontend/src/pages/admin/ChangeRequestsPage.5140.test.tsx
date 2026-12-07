/**
 * @vitest-environment jsdom
 *
 * An Approve the server answers 200 with the request "failed" (#2911) must not
 * close the dialog as if it had executed (#5140): the dialog stays open with
 * the reason and Approve is off.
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

const approve = vi.fn(async () => ({
  ...cr("gone"),
  state: "failed",
  error: "Subnet not found",
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "me" }) },
    changeRequestsApi: {
      ...actual.changeRequestsApi,
      listPage: async () => ({ items: [cr("gone")], total: 1 }),
      // Approve waits on the row's own read for scope drift (#5142).
      get: async (id: string) => cr(id),
      approve: (...a: unknown[]) =>
        (approve as (...x: unknown[]) => unknown)(...a),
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
    resource_type: "dns_zone",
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

afterEach(cleanup);

describe("failed approve", { timeout: 15000 }, () => {
  it("keeps the dialog open and says why", async () => {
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
    await waitFor(() => button(row, "Approve"));
    fireEvent.click(button(row, "Approve"));
    await screen.findByText("Approve change request");
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(button(document.body, "Approve & execute"));
    await screen.findByText(
      /Approved, but it could not be executed: Subnet not found\./,
    );
    expect(screen.getByText("Approve change request")).toBeTruthy();
    expect(button(document.body, "Approve & execute").disabled).toBe(true);
    expect(button(document.body, "Close")).toBeTruthy();
  });
});
