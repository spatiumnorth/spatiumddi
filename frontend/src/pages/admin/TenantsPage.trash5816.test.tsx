/**
 * @vitest-environment jsdom
 *
 * A tenant's IP space in the Trash still counts in its row, so the IP spaces
 * dialog lists it as "in the Trash" with a Remove that unassigns it (#5816).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const unassignSpace = vi.fn(() => Promise.resolve());

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    tenantsApi: {
      list: () =>
        Promise.resolve([
          {
            id: "t1",
            name: "Acme",
            description: "",
            space_count: 1,
            group_count: 0,
            token_count: 0,
          },
        ]),
      spaces: () =>
        Promise.resolve([{ id: "s1", name: "gone-space", in_trash: true }]),
      unassignSpace,
    },
    ipamApi: { listSpaces: () => Promise.resolve([]) },
  };
});

const { TenantsPage } = await import("./TenantsPage");

afterEach(cleanup);

describe("Tenants IP spaces dialog (#5816)", () => {
  it("lists a space in the Trash and removes it", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <TenantsPage />
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: /1 IP space/ }));
    expect(await screen.findByText("gone-space")).toBeTruthy();
    expect(screen.getByText("in the Trash")).toBeTruthy();
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    });
    await waitFor(() => expect(unassignSpace).toHaveBeenCalledWith("t1", "s1"));
  });
});
