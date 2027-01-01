/**
 * @vitest-environment jsdom
 *
 * #6493 — a request row and its Approve dialog say which zone of that name.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "u9" }) },
    requestsApi: {
      ...actual.requestsApi,
      catalog: async () => [],
      currentPreview: async () => ({
        preview_text: "Create A record",
        ok: true,
        changed: false,
      }),
      listPage: async () => ({
        total: 1,
        items: [
          {
            id: "r1",
            args: {},
            preview_text: "Create A record",
            state: "pending",
            requested_by_user_id: "u1",
            requested_by_display: "alice",
            created_at: "2026-10-01T00:00:00Z",
            result: null,
            can_approve: true,
            target_context: "server group public",
          },
        ],
      }),
    },
  };
});

vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true, isSuperadmin: false }),
}));

import RequestsPage from "./RequestsPage";

afterEach(cleanup);

describe("which zone a request is for (#6493)", () => {
  it("shows it in the row and in the Approve dialog", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <RequestsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect((await screen.findByTestId("request-target")).textContent).toContain(
      "server group public",
    );
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    expect(await screen.findAllByTestId("request-target")).toHaveLength(2);
  });
});
