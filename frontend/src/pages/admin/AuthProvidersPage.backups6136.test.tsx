/**
 * @vitest-environment jsdom
 *
 * The edit dialog asks for the stored secret exactly when the API would (#6136).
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

import { destinationText } from "@/lib/secretDestination";

const update = vi.fn();
let stored: Record<string, unknown> = {};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ is_superadmin: true }) },
    authProvidersApi: {
      ...actual.authProvidersApi,
      list: async () => [
        {
          id: "ap1",
          name: "corp-ldap",
          type: "ldap",
          is_enabled: false,
          priority: 10,
          config: stored,
          has_secrets: true,
          auto_create_users: false,
          auto_update_users: false,
          mapping_count: 0,
          created_at: "2026-10-23T00:00:00Z",
          modified_at: "2026-10-23T00:00:00Z",
        },
      ],
      listMappings: async () => [],
      update: (id: string, body: unknown) => update(id, body),
    },
    groupsApi: { ...actual.groupsApi, list: async () => [] },
  };
});

const { AuthProvidersPage } = await import("./AuthProvidersPage");

afterEach(() => {
  cleanup();
  update.mockReset();
});

async function openEdit(config: Record<string, unknown>) {
  stored = config;
  update.mockResolvedValue({});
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
  await screen.findByDisplayValue("corp-ldap");
}

const backups = () => screen.getByPlaceholderText(/dc2/) as HTMLTextAreaElement;
const save = () =>
  screen.getByRole("button", { name: "Save" }) as HTMLButtonElement;

describe("Edit auth provider backup hosts (#6136)", () => {
  it.each([
    ["no key", {}, "\n"],
    ["a list", { backup_hosts: ["dc2", "dc3"] }, "dc2, dc3\n"],
  ])("%s written differently does not ask", async (_, extra, typed) => {
    await openEdit({ host: "dc1", ...extra });
    fireEvent.change(backups(), { target: { value: typed } });
    expect(save().disabled).toBe(false);
    fireEvent.click(save());
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0][1]).not.toHaveProperty("secrets");
  });

  it("a changed backup host asks", async () => {
    await openEdit({ host: "dc1", backup_hosts: ["dc2"] });
    fireEvent.change(backups(), { target: { value: "evil" } });
    await waitFor(() => expect(save().disabled).toBe(true));
  });
});

// The same pairs as backend/tests/test_auth_provider_backup_list_6136.py.
describe("destinationText", () => {
  const two = ["dc2", "dc3"];
  const read = (v: unknown) => destinationText("backup_hosts", v);

  it.each([
    [undefined, ""],
    [undefined, []],
    [null, ""],
    [two, "dc2\ndc3"],
    [two, "dc2, dc3\n"],
    [two, " dc2 \n\ndc3"],
  ])("reads %j and %j as one", (a, b) => {
    expect(read(a)).toBe(read(b));
  });

  it.each([
    [undefined, "evil"],
    [two, "dc2"],
    [two, "dc3\ndc2"],
    [two, "dc2\ndc3\ndc3"],
    [two, "DC2\ndc3"],
    [two, "dc2:1389\ndc3"],
    [two, "dc2 dc3"],
    [["dc2,dc3"], "dc2,dc3"],
    [undefined, {}],
    [undefined, 0],
    [undefined, false],
    [undefined, [null]],
    [[1], "1"],
    [{ a: "dc2" }, ""],
  ])("tells %j from %j", (a, b) => {
    expect(read(a)).not.toBe(read(b));
  });
});
