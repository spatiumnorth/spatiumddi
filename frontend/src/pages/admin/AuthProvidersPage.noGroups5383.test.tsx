/**
 * @vitest-environment jsdom
 *
 * With no internal group, the mapping editor points at the shipped Groups
 * page (only when the reader may manage groups) instead of "Wave C" (#5383).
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
  created_at: "2026-10-23T00:00:00Z",
  modified_at: "2026-10-23T00:00:00Z",
};
let superadmin = true;
let authReads = 0;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ is_superadmin: true }),
      myPermissions: async () => {
        authReads++;
        return { is_superadmin: superadmin, grants: [] };
      },
    },
    authProvidersApi: {
      ...actual.authProvidersApi,
      list: async () => [PROVIDER],
      listMappings: async () => [],
    },
    groupsApi: { ...actual.groupsApi, list: async () => [] },
  };
});

const { AuthProvidersPage } = await import("./AuthProvidersPage");

afterEach(() => {
  cleanup();
  authReads = 0;
});

async function open() {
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
  const edit = await screen.findByTitle(/Edit/);
  fireEvent.click(edit);
  return screen.findByText(/No internal groups exist yet/);
}

describe("group mappings with no internal group", () => {
  it("links a group manager to the Groups page", async () => {
    superadmin = true;
    const note = await open();
    expect(note.textContent).not.toMatch(/Wave C|insert rows/i);
    const link = await screen.findByRole("link", { name: "Groups page" });
    expect(link.getAttribute("href")).toBe("/admin/groups");
  });

  it("does not offer the Groups page to a reader who cannot manage groups", async () => {
    superadmin = false;
    const note = await open();
    await waitFor(() => expect(authReads).toBeGreaterThan(0));
    expect(note.textContent).not.toMatch(/Wave C|insert rows/i);
    expect(screen.queryByRole("link", { name: "Groups page" })).toBeNull();
    expect(note.textContent).toMatch(/Ask an administrator/);
  });
});
