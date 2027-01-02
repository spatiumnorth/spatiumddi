/**
 * @vitest-environment jsdom
 *
 * "Reset second factor" on the Users page (#7260): offered for another user
 * with MFA on, behind the caller's step-up; never for your own row, and
 * disabled for a role the server refuses.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const base = {
  is_active: true,
  is_superadmin: false,
  force_password_change: false,
  auth_source: "local",
  last_login_at: null,
};
const USERS = [
  {
    ...base,
    id: "me",
    username: "myself",
    email: "me@example.com",
    display_name: "Me",
    totp_enabled: true,
  },
  {
    ...base,
    id: "u-1",
    username: "lostphone",
    email: "l@example.com",
    display_name: "L",
    totp_enabled: true,
  },
  {
    ...base,
    id: "u-2",
    username: "nofactor",
    email: "n@example.com",
    display_name: "N",
    totp_enabled: false,
  },
];

const resetMfa = vi.fn();
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: () => Promise.resolve({ id: "me" }) },
    usersApi: {
      list: () => Promise.resolve(USERS),
      resetMfa: (...a: unknown[]) => resetMfa(...a),
    },
    authProvidersApi: { list: () => Promise.resolve([]) },
  };
});

let superadmin = true;
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => superadmin,
      isSuperadmin: superadmin,
      isLoading: false,
    }),
  };
});

const { UsersPage } = await import("@/pages/admin/UsersPage");

function renderPage() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({
          defaultOptions: { queries: { retry: false } },
        })
      }
    >
      <MemoryRouter>
        <UsersPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const buttons = () =>
  screen.queryAllByRole("button", { name: "Reset second factor" });

beforeEach(() => {
  superadmin = true;
  resetMfa.mockReset().mockResolvedValue({});
});
afterEach(cleanup);

describe("Reset second factor (#7260)", () => {
  it("is offered for another user with MFA on only, and asks for a step-up", async () => {
    renderPage();
    await waitFor(() => expect(buttons()).toHaveLength(1));
    fireEvent.click(buttons()[0]);
    expect(screen.getByText("Reset second factor — lostphone")).toBeTruthy();
    const confirm = () =>
      buttons().find(
        (b) => b.getAttribute("type") === "submit",
      ) as HTMLButtonElement;
    expect(confirm().disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/^Password/), {
      target: { value: "pw" },
    });
    fireEvent.click(confirm());
    await waitFor(() =>
      expect(resetMfa).toHaveBeenCalledWith("u-1", {
        stepup_password: "pw",
        stepup_totp_code: null,
      }),
    );
    await waitFor(() =>
      expect(screen.queryByText("Reset second factor — lostphone")).toBeNull(),
    );
  });

  it("keeps the dialog open with the server's refusal", async () => {
    resetMfa.mockRejectedValue({
      response: {
        status: 403,
        data: { detail: "Password or authenticator code is incorrect" },
      },
    });
    renderPage();
    await waitFor(() => expect(buttons()).toHaveLength(1));
    fireEvent.click(buttons()[0]);
    fireEvent.change(screen.getByLabelText(/^Password/), {
      target: { value: "bad" },
    });
    fireEvent.click(
      buttons().find((b) => b.getAttribute("type") === "submit")!,
    );
    expect(
      await screen.findByText(/Password or authenticator code is incorrect/),
    ).toBeTruthy();
  });

  it("is disabled for a caller who is not a superadmin", async () => {
    superadmin = false;
    renderPage();
    await waitFor(() => expect(buttons()).toHaveLength(1));
    expect((buttons()[0] as HTMLButtonElement).disabled).toBe(true);
  });
});
