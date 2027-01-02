/**
 * @vitest-environment jsdom
 *
 * Adding or editing a provider and linking an account ask for the step-up when
 * the server says so.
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

const asks = {
  response: {
    status: 403,
    headers: { "x-stepup-required": "true" },
    data: { detail: "This needs re-confirmation" },
  },
};
const update = vi.fn();
const create = vi.fn();
const linkProvider = vi.fn();
const PROVIDER = {
  id: "ap1",
  name: "corp-radius",
  type: "radius",
  is_enabled: false,
  priority: 10,
  config: { server: "192.0.2.5", port: 1812 },
  has_secrets: true,
  auto_create_users: false,
  auto_update_users: false,
  mapping_count: 1,
  created_at: "2026-10-23T00:00:00Z",
  modified_at: "2026-10-23T00:00:00Z",
};
const USER = {
  id: "u-1",
  username: "someone",
  email: "someone@example.com",
  display_name: "Someone",
  is_active: true,
  is_superadmin: true,
  force_password_change: false,
  auth_source: "radius",
  auth_provider_id: null,
  last_login_at: null,
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ is_superadmin: true }),
    },
    authProvidersApi: {
      ...actual.authProvidersApi,
      list: async () => [PROVIDER],
      listMappings: async () => [],
      update: (...a: unknown[]) => update(...a),
      create: (...a: unknown[]) => create(...a),
    },
    groupsApi: { ...actual.groupsApi, list: async () => [] },
    usersApi: {
      ...actual.usersApi,
      list: async () => [USER],
      get: async () => USER,
      linkProvider: (...a: unknown[]) => linkProvider(...a),
    },
  };
});

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

const { AuthProvidersPage } = await import("./AuthProvidersPage");
const { UsersPage } = await import("./UsersPage");

afterEach(() => {
  cleanup();
  update.mockReset();
  create.mockReset();
  linkProvider.mockReset();
});

function show(page: React.ReactNode) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>{page}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const password = () => screen.getByLabelText(/^Password/);

describe("step-up on changes that decide who is a superadmin", () => {
  it("asks on a provider edit, then resends it with the password", async () => {
    update.mockRejectedValueOnce(asks).mockResolvedValue(PROVIDER);
    show(<AuthProvidersPage />);
    fireEvent.click(await screen.findByTitle("Edit"));
    await screen.findByDisplayValue("corp-radius");
    fireEvent.change(screen.getByDisplayValue("10"), {
      target: { value: "20" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/who signs in as a superadmin/);
    fireEvent.change(password(), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(2));
    expect(update.mock.calls[1][1]).toEqual({
      priority: 20,
      stepup_password: "pw",
      stepup_totp_code: null,
    });
  });

  it("asks on adding a provider, then resends it with the password", async () => {
    create.mockRejectedValueOnce(asks).mockResolvedValue(PROVIDER);
    show(<AuthProvidersPage />);
    fireEvent.click(
      await screen.findByRole("button", { name: /Add Provider/ }),
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "dc-new" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/handed what was typed at sign-in/);
    fireEvent.change(password(), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(create).toHaveBeenCalledTimes(2));
    expect(create.mock.calls[0][0]).not.toHaveProperty("stepup_password");
    expect(create.mock.calls[1][0]).toMatchObject({
      name: "dc-new",
      stepup_password: "pw",
      stepup_totp_code: null,
    });
  });

  it("saves a new provider without a password once it is switched off", async () => {
    create.mockRejectedValueOnce(asks).mockResolvedValue(PROVIDER);
    show(<AuthProvidersPage />);
    fireEvent.click(
      await screen.findByRole("button", { name: /Add Provider/ }),
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "dc-new" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/handed what was typed at sign-in/);
    fireEvent.click(screen.getByLabelText("Enabled"));
    expect(screen.queryByText(/handed what was typed at sign-in/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(create).toHaveBeenCalledTimes(2));
    expect(create.mock.calls[1][0]).toMatchObject({ is_enabled: false });
    expect(create.mock.calls[1][0]).not.toHaveProperty("stepup_password");
  });

  it("asks on a provider link, then resends it with the password", async () => {
    linkProvider.mockRejectedValueOnce(asks).mockResolvedValue(USER);
    show(<UsersPage />);
    fireEvent.click(await screen.findByTitle(/^Edit/));
    const select = await screen.findByRole("option", {
      name: /corp-radius/,
    });
    fireEvent.change(select.closest("select")!, { target: { value: "ap1" } });
    fireEvent.click(screen.getByRole("button", { name: "Link" }));
    await screen.findByText(/This account is a superadmin/);
    fireEvent.change(password(), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Link" }));
    await waitFor(() => expect(linkProvider).toHaveBeenCalledTimes(2));
    expect(linkProvider.mock.calls[1][3]).toEqual({
      stepup_password: "pw",
      stepup_totp_code: null,
    });
  });
});
