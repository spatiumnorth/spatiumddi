/**
 * @vitest-environment jsdom
 *
 * The header search says "No results" for what it searched and no more
 * (#6496). The server searches only the types the caller may read and names
 * them in `searched_types`; a search can also fail. Both used to read as
 * "No results for ...", the words for a name that does not exist.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const server = vi.hoisted(() => ({
  superadmin: false,
  ai: false,
  searched: [] as string[],
  fail: null as null | { status: number; detail: string },
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () =>
        Promise.resolve({ is_superadmin: server.superadmin, grants: [] }),
    },
    searchApi: {
      types: () => Promise.resolve([]),
      search: () =>
        server.fail
          ? Promise.reject({
              response: {
                status: server.fail.status,
                data: { detail: server.fail.detail },
              },
            })
          : Promise.resolve({
              query: "zqxj",
              total: 0,
              total_capped: false,
              results: [],
              searched_types: server.searched.map((label) => ({
                type: label.toLowerCase(),
                label,
                group: "ipam",
              })),
            }),
    },
  };
});
vi.mock("@/components/copilot/useAiAvailable", () => ({
  useAiAvailable: () => server.ai,
}));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));

const { GlobalSearch } = await import("@/components/GlobalSearch");

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  server.superadmin = false;
  server.ai = false;
  server.searched = [];
  server.fail = null;
});

// A query no page name matches, so no command row hides the empty state.
async function search(): Promise<HTMLElement> {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <GlobalSearch />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const user = userEvent.setup();
  await user.keyboard("{Control>}k{/Control}");
  const dialog = await screen.findByRole("dialog", { name: "Search" });
  await user.type(
    within(dialog).getByRole("combobox", { name: "Search" }),
    "zqxj",
  );
  return dialog;
}

const said = (dialog: HTMLElement, text: RegExp) =>
  within(dialog).findByText(text, {}, { timeout: 4000 });

describe.each([false, true])("with Ask AI offered: %s", (ai) => {
  it("says that a role which may search nothing searches pages only", async () => {
    server.ai = ai;
    const dialog = await search();
    await said(dialog, /Your role may search the console's pages only/);
    expect(within(dialog).queryByText(/No results for/)).toBeNull();
  });

  it("says that a failed search failed", async () => {
    server.ai = ai;
    server.fail = { status: 500, detail: "database unavailable" };
    const dialog = await search();
    await said(
      dialog,
      /Couldn't load the search results: database unavailable/,
    );
    expect(within(dialog).queryByText(/No results for/)).toBeNull();
  });
});

describe("an empty answer", () => {
  it("names the types that were searched for a limited role", async () => {
    server.searched = ["Subnet", "Block"];
    const dialog = await search();
    await said(dialog, /Searched only: Subnet, Block\./);
    expect(within(dialog).getByText(/No results for/)).toBeTruthy();
  });

  it("says the search was limited when there are too many types to name", async () => {
    server.searched = ["A", "B", "C", "D", "E", "F", "G"];
    const dialog = await search();
    await said(dialog, /Only what your role may read was searched\./);
  });

  it("is only 'No results' for a superadmin", async () => {
    server.superadmin = true;
    server.searched = ["Subnet"];
    const dialog = await search();
    await said(dialog, /No results for/);
    expect(within(dialog).queryByText(/Searched only/)).toBeNull();
  });
});
