/**
 * @vitest-environment jsdom
 *
 * The provider delete confirmation says what happens to the accounts'
 * sessions and API tokens, and passes the opt-in to revoke them (#5809).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const PROVIDER = {
  id: "ap1",
  name: "corp-radius",
  type: "radius",
  is_enabled: false,
  priority: 10,
  config: { host: "192.0.2.5", port: 1812 },
  has_secrets: true,
  auto_create_users: false,
  auto_update_users: false,
  mapping_count: 0,
  api_token_count: 3,
  created_at: "2026-10-23T00:00:00Z",
  modified_at: "2026-10-23T00:00:00Z",
};
const deleteSpy = vi.fn(async (_id: string, _revoke?: boolean) => ({}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ is_superadmin: true }),
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    authProvidersApi: {
      ...actual.authProvidersApi,
      list: async () => [PROVIDER],
      listMappings: async () => [],
      delete: (id: string, revoke?: boolean) => deleteSpy(id, revoke),
    },
    groupsApi: { ...actual.groupsApi, list: async () => [] },
  };
});

const { AuthProvidersPage } = await import("./AuthProvidersPage");

afterEach(() => {
  cleanup();
  deleteSpy.mockClear();
});

async function openDelete() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <AuthProvidersPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByTitle("Delete"));
  await screen.findByText(/ends the sessions/);
}

describe("deleting an auth provider (#5809)", () => {
  it("says sessions end and tokens keep working, with the count", async () => {
    await openDelete();
    expect(
      screen.getByText(/API tokens keep working unless you revoke them/)
        .textContent,
    ).toMatch(/\(3 active\)/);
  });

  it("does not revoke tokens unless the box is ticked", async () => {
    await openDelete();
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", {
        name: "Delete",
      }),
    );
    await waitFor(() => expect(deleteSpy).toHaveBeenCalledWith("ap1", false));
  });

  it("passes revoke when the box is ticked", async () => {
    await openDelete();
    fireEvent.click(
      screen.getByLabelText("Also revoke these accounts' API tokens"),
    );
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", {
        name: "Delete",
      }),
    );
    await waitFor(() => expect(deleteSpy).toHaveBeenCalledWith("ap1", true));
  });
});
