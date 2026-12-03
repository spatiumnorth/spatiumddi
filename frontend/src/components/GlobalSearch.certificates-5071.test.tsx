/**
 * @vitest-environment jsdom
 *
 * #5071 — the command palette offers the Certificates page under the same
 * read-grant rule the sidebar applies, not to every caller.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const state = vi.hoisted(() => ({ grants: [] as string[] }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    searchApi: {
      search: () =>
        Promise.resolve({ total: 0, total_capped: false, results: [] }),
      types: () => Promise.resolve([]),
    },
  };
});
vi.mock("@/components/copilot/useAiAvailable", () => ({
  useAiAvailable: () => false,
}));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));
vi.mock("@/hooks/usePermissions", async (orig) => ({
  ...(await orig<typeof import("@/hooks/usePermissions")>()),
  usePermissions: () => ({
    can: (a: string, r: string) => state.grants.includes(`${a}:${r}`),
    isSuperadmin: false,
    isLoading: false,
    unanswered: null,
  }),
}));

const { GlobalSearch } = await import("@/components/GlobalSearch");

// The store's row, not Network → Certificates (the TLS endpoint monitor,
// a different page that is also labelled "Certificates").
const isStoreRow = (o: HTMLElement) =>
  !!o.textContent?.includes("Certificates") &&
  !!o.textContent?.includes("Administration");

afterEach(() => {
  cleanup();
  state.grants = [];
});

async function search(q: string) {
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
  await user.type(within(dialog).getByRole("combobox"), q);
  return dialog;
}

describe("palette Certificates command (#5071)", () => {
  it("is offered to a caller who can read the store", async () => {
    state.grants = ["read:certificate_store"];
    const dialog = await search("certificates");
    await vi.waitFor(() =>
      expect(within(dialog).queryAllByRole("option").some(isStoreRow)).toBe(
        true,
      ),
    );
  });

  it("is not offered to a caller who cannot", async () => {
    state.grants = ["read:dns_zone"];
    const dialog = await search("certificates");
    // Wait past the 250 ms debounce for the command list to settle.
    await new Promise((r) => setTimeout(r, 600));
    const opts = within(dialog).queryAllByRole("option");
    // The palette did answer (Network → Certificates is a match) ...
    expect(opts.some((o) => o.textContent?.includes("Certificates"))).toBe(
      true,
    );
    // ... just not with the store.
    expect(opts.some(isStoreRow)).toBe(false);
  });
});
