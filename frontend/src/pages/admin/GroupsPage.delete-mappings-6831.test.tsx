/**
 * @vitest-environment jsdom
 *
 * Delete Group names the sign-in mappings that go with the group (#6831).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    rolesApi: { list: () => Promise.resolve([]) },
    usersApi: { list: () => Promise.resolve([]) },
    groupsApi: {
      list: () =>
        Promise.resolve([
          {
            id: "g1",
            name: "Network Operators",
            description: "",
            auth_source: "ldap",
            role_ids: [],
            user_ids: [],
          },
        ]),
      deleteImpact: () =>
        Promise.resolve({
          sign_in_mappings: [
            {
              provider_name: "Directory",
              provider_type: "ldap",
              external_group: "cn=netops,ou=groups,dc=example,dc=com",
            },
          ],
          active_time_bound_grants: 2,
        }),
    },
    authApi: {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
  };
});

import { GroupsPage } from "./GroupsPage";

afterEach(cleanup);

describe("Delete Group (#6831)", () => {
  it("names the mapping, its provider and what follows", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <GroupsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await userEvent.click(
      await screen.findByRole("button", { name: /delete/i }),
    );
    expect(
      await screen.findByText(/cn=netops,ou=groups,dc=example,dc=com/),
    ).toBeTruthy();
    expect(screen.getByText(/refused at their next\s+sign-in/)).toBeTruthy();
    expect(screen.getByText(/time-bound grants still in force \(2\)/));
  });
});
