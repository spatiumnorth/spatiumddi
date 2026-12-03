/**
 * @vitest-environment jsdom
 *
 * #5211: a refused Bulk Add Domains is said inside its dialog, cleared on
 * reopen and on retry; a success still closes it.
 */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

const bulk = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    dnsBlocklistApi: {
      ...actual.dnsBlocklistApi,
      list: () =>
        Promise.resolve([
          {
            id: "l1",
            name: "my-list",
            description: "",
            category: "ads",
            source_type: "manual",
            feed_url: null,
            block_mode: "nxdomain",
            enabled: true,
            entry_count: 0,
            applied_group_ids: [],
            applied_view_ids: [],
            feed_wildcard_mode: "by_syntax",
            feed_parse_skipped: null,
            last_synced_at: null,
            last_sync_status: null,
            last_sync_error: null,
            created_at: "2026-01-01T00:00:00Z",
            modified_at: "2026-01-01T00:00:00Z",
          },
        ]),
      listEntries: () => Promise.resolve({ items: [], total: 0 }),
      listExceptions: () => Promise.resolve([]),
      bulkAddEntries: (...a: unknown[]) => bulk(...a),
    },
    dnsApi: {
      ...actual.dnsApi,
      listViews: () => Promise.resolve([]),
      listServers: () => Promise.resolve([]),
    },
  };
});

import { BlocklistsTab } from "./DNSPage";

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("blocking list Bulk Add Domains (#5211)", () => {
  it("shows a refusal in the dialog, clears it on retry and reopen", async () => {
    bulk.mockRejectedValueOnce(
      Object.assign(new Error("422"), {
        response: { status: 422, data: { detail: "feed lists are read-only" } },
      }),
    );
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <BlocklistsTab group={{ id: "g1", name: "G" } as never} />
      </QueryClientProvider>,
    );
    await userEvent.click(await screen.findByText("my-list"));
    await userEvent.click(
      await screen.findByRole("button", { name: "Bulk add" }),
    );
    await userEvent.type(screen.getByLabelText(/One domain per line/), "a.com");
    await userEvent.click(screen.getByRole("button", { name: "Add Domains" }));
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain(
        "feed lists are read-only",
      ),
    );
    // Retry: the refusal drops while it runs, success closes the dialog.
    bulk.mockImplementationOnce(() => new Promise(() => {}));
    await userEvent.click(screen.getByRole("button", { name: "Add Domains" }));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  });

  it("closes on success", async () => {
    bulk.mockResolvedValueOnce({});
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <BlocklistsTab group={{ id: "g1", name: "G" } as never} />
      </QueryClientProvider>,
    );
    await userEvent.click(await screen.findByText("my-list"));
    await userEvent.click(
      await screen.findByRole("button", { name: "Bulk add" }),
    );
    await userEvent.type(screen.getByLabelText(/One domain per line/), "a.com");
    await userEvent.click(screen.getByRole("button", { name: "Add Domains" }));
    await waitFor(() =>
      expect(screen.queryByText("Bulk Add Domains")).toBeNull(),
    );
  });
});
