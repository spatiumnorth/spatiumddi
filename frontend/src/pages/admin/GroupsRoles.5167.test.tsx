/**
 * @vitest-environment jsdom
 *
 * A refused read of groups / roles says so, announced, instead of drawing an
 * empty table (#5167).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const refused = vi.hoisted(
  () => () =>
    Promise.reject(
      Object.assign(new Error("403"), {
        isAxiosError: true,
        response: { status: 403, data: { detail: "Forbidden" } },
      }),
    ),
);

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    rolesApi: { list: refused },
    groupsApi: { list: refused },
    usersApi: { list: () => Promise.resolve([]) },
    authApi: {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
  };
});

import { GroupsPage } from "./GroupsPage";
import { RolesPage } from "./RolesPage";

afterEach(cleanup);

function wrap(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("refused list reads (#5167)", () => {
  it("Groups announces the refusal", async () => {
    wrap(<GroupsPage />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/permission to see groups/);
  });
  it("Roles announces the refusal", async () => {
    wrap(<RolesPage />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/permission to see roles/);
  });
});
