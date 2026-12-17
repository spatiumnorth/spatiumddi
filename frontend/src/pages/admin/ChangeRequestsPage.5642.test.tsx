/**
 * @vitest-environment jsdom
 *
 * When a row's own scope check (GET /change-requests/{id}) fails, the row says
 * so and holds Approve instead of offering it as if the scope matched (#5642).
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

let failGet = true;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "me" }) },
    changeRequestsApi: {
      ...actual.changeRequestsApi,
      listPage: async () => ({ items: [cr("x")], total: 1 }),
      get: async (id: string) => {
        if (failGet) throw new Error("503");
        return cr(id);
      },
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

describe("failed scope check (#5642)", { timeout: 15000 }, () => {
  it("says so, holds Approve, and Retry recovers", async () => {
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
    const row = (await screen.findByText("op-x")).closest("tr")!;
    await waitFor(() =>
      expect(row.textContent).toMatch(/Couldn't check whether/),
    );
    expect(button(row, "Approve").disabled).toBe(true);
    failGet = false;
    fireEvent.click(button(row, "Retry"));
    await waitFor(() => expect(button(row, "Approve").disabled).toBe(false));
    expect(row.textContent).not.toMatch(/Couldn't check whether/);
  });
});
