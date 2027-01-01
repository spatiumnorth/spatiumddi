/**
 * @vitest-environment jsdom
 *
 * The server asks before saving an edit that could leave no superadmin able to
 * sign in; the page asks the operator and repeats the request.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const updateMapping = vi.fn();
const update = vi.fn();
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
  mapping_count: 1,
  created_at: "2026-10-23T00:00:00Z",
  modified_at: "2026-10-23T00:00:00Z",
};
const mapping = (gid: string, gname: string) => ({
  id: "m1",
  provider_id: "ap1",
  external_group: "ops",
  internal_group_id: gid,
  internal_group_name: gname,
  priority: 0,
});
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ is_superadmin: true }) },
    authProvidersApi: {
      ...actual.authProvidersApi,
      list: async () => [PROVIDER],
      listMappings: async () => [mapping("g1", "Admins")],
      update: (...a: unknown[]) => update(...a),
      updateMapping: (...a: unknown[]) => updateMapping(...a),
    },
    groupsApi: {
      ...actual.groupsApi,
      list: async () => [{ id: "g1", name: "Admins" }],
    },
  };
});

const { AuthProvidersPage } = await import("./AuthProvidersPage");

afterEach(() => {
  cleanup();
  update.mockReset();
  updateMapping.mockReset();
});

const risk = {
  response: {
    status: 409,
    data: {
      detail: {
        code: "sign_in_risk",
        message: "Nobody may be able to sign in.",
      },
    },
  },
};

async function openProvider() {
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
  fireEvent.click(await screen.findByTitle(/Edit/));
  await screen.findAllByText("Admins");
}

describe("an edit that could leave no superadmin able to sign in (#7375)", () => {
  it("asks before saving a mapping, then sends the acknowledgement", async () => {
    updateMapping.mockRejectedValueOnce(risk).mockResolvedValue({});
    await openProvider();
    const rows = await screen.findAllByTitle("Edit");
    fireEvent.click(rows[rows.length - 1]);
    const input = await screen.findByDisplayValue("ops");
    fireEvent.change(input, { target: { value: "ops-team" } });
    const row = input.closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Save" }));

    await screen.findByText("Nobody may be able to sign in.");
    fireEvent.click(screen.getByRole("button", { name: "Save anyway" }));

    await waitFor(() => expect(updateMapping).toHaveBeenCalledTimes(2));
    expect(updateMapping).toHaveBeenLastCalledWith("ap1", "m1", {
      external_group: "ops-team",
      acknowledge_sign_in_risk: true,
    });
  });

  it("asks once when the step-up is needed too, and again for another edit", async () => {
    const stepUp = {
      response: {
        status: 403,
        headers: { "x-stepup-required": "true" },
        data: { detail: "Confirm it's you" },
      },
    };
    update
      .mockRejectedValueOnce(risk)
      .mockRejectedValueOnce(stepUp)
      .mockRejectedValueOnce(stepUp)
      .mockResolvedValue({});
    await openProvider();
    const name = screen.getByDisplayValue("corp-radius");
    fireEvent.change(name, { target: { value: "corp-radius-2" } });
    fireEvent.click(screen.getAllByRole("button", { name: "Save" }).at(-1)!);
    await screen.findByText("Nobody may be able to sign in.");
    fireEvent.click(screen.getByRole("button", { name: "Save anyway" }));

    const password = await waitFor(() => {
      const found = document.querySelector<HTMLInputElement>(
        'input[autocomplete="current-password"]',
      );
      expect(found).not.toBeNull();
      return found!;
    });
    fireEvent.change(password, { target: { value: "pw" } });
    fireEvent.click(screen.getAllByRole("button", { name: "Save" }).at(-1)!);
    await waitFor(() => expect(update).toHaveBeenCalledTimes(3));
    expect(update.mock.calls[2][1]).toMatchObject({
      name: "corp-radius-2",
      stepup_password: "pw",
      acknowledge_sign_in_risk: true,
    });

    fireEvent.change(name, { target: { value: "corp-radius-3" } });
    await waitFor(() =>
      expect(
        (
          screen
            .getAllByRole("button", { name: "Save" })
            .at(-1) as HTMLButtonElement
        ).disabled,
      ).toBe(false),
    );
    fireEvent.click(screen.getAllByRole("button", { name: "Save" }).at(-1)!);
    await waitFor(() => expect(update).toHaveBeenCalledTimes(4));
    expect(update.mock.calls[3][1]).not.toHaveProperty(
      "acknowledge_sign_in_risk",
    );
  });

  it("asks before saving a provider, and cancelling saves nothing", async () => {
    update.mockRejectedValue(risk);
    await openProvider();
    fireEvent.change(screen.getByDisplayValue("corp-radius"), {
      target: { value: "corp-radius-2" },
    });
    fireEvent.click(screen.getAllByRole("button", { name: "Save" }).at(-1)!);

    await screen.findByText("Nobody may be able to sign in.");
    fireEvent.click(screen.getAllByRole("button", { name: "Cancel" }).at(-1)!);

    expect(screen.queryByText("Nobody may be able to sign in.")).toBeNull();
    expect(update).toHaveBeenCalledTimes(1);
  });
});
