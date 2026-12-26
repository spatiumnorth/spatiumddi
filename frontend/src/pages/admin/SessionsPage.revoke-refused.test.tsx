// @vitest-environment jsdom
/**
 * A refused Revoke says why, and the list is read again.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const DETAIL = "Nothing was revoked: reload the list.";
const listAll = vi.fn(async () => [
  {
    id: "11111111-1111-1111-1111-111111111111",
    user_id: "22222222-2222-2222-2222-222222222222",
    username: "pat",
    display_name: "Pat",
    auth_source: "local",
    source_ip: "192.0.2.10",
    user_agent: "curl/8",
    created_at: new Date().toISOString(),
    last_seen_at: null,
    expires_at: new Date(Date.now() + 3_600_000).toISOString(),
    revoked: false,
    is_current: false,
  },
]);
const revoke = vi.fn(async () => {
  throw { response: { status: 409, data: { detail: DETAIL } } };
});

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ is_superadmin: true }) },
    sessionsApi: { ...actual.sessionsApi, listAll, revoke },
  };
});

const { SessionsPage } = await import("./SessionsPage");

afterEach(cleanup);

describe("Sessions, Revoke refused", () => {
  it("shows the server's reason and reads the list again", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <SessionsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const button = await screen.findByTitle(/Revoke/);
    expect(screen.queryByRole("alert")).toBeNull();
    const reads = listAll.mock.calls.length;

    fireEvent.click(button);

    expect((await screen.findByRole("alert")).textContent).toBe(DETAIL);
    await vi.waitFor(() =>
      expect(listAll.mock.calls.length).toBeGreaterThan(reads),
    );
  });
});
