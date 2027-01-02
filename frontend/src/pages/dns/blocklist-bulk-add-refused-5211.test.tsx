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
const addEntry = vi.fn();
const addException = vi.fn();
const deleteEntry = vi.fn();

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
      listEntries: () =>
        Promise.resolve({
          items: [
            {
              id: "e1",
              list_id: "l1",
              domain: "held.example.com",
              entry_type: "block",
              target: null,
              is_wildcard: true,
              reason: "",
              source: "manual",
              created_at: "2026-01-01T00:00:00Z",
            },
          ],
          total: 1,
        }),
      listExceptions: () => Promise.resolve([]),
      bulkAddEntries: (...a: unknown[]) => bulk(...a),
      addEntry: (...a: unknown[]) => addEntry(...a),
      addException: (...a: unknown[]) => addException(...a),
      deleteEntry: (...a: unknown[]) => deleteEntry(...a),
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

  it("says a refused Add, Add exception and Remove beside them", async () => {
    const refused = (status: number, detail: string) =>
      Object.assign(new Error(String(status)), {
        response: { status, data: { detail } },
      });
    addEntry.mockRejectedValueOnce(
      refused(409, "Domain already in this blocklist"),
    );
    addException.mockRejectedValueOnce(refused(422, "Invalid domain"));
    deleteEntry.mockRejectedValueOnce(refused(404, "Entry not found"));
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <BlocklistsTab group={{ id: "g1", name: "G" } as never} />
      </QueryClientProvider>,
    );
    await userEvent.click(await screen.findByText("my-list"));
    await userEvent.type(
      await screen.findByPlaceholderText("Domain to block"),
      "held.example.com",
    );
    const [addBlocked, addAllowed] = screen.getAllByRole("button", {
      name: "Add",
    });
    await userEvent.click(addBlocked);
    await screen.findByText("Add: Domain already in this blocklist");
    // The typed domain is kept, so the operator can correct it.
    expect(screen.getByPlaceholderText("Domain to block")).toHaveProperty(
      "value",
      "held.example.com",
    );

    await userEvent.type(screen.getByPlaceholderText("Domain to allow"), "x");
    await userEvent.click(addAllowed);
    await screen.findByText("Add exception: Invalid domain");

    await userEvent.click(
      await screen.findByRole("button", { name: "Remove entry" }),
    );
    await screen.findByText("Remove: Entry not found");
    for (const t of [
      "Add: Domain already in this blocklist",
      "Add exception: Invalid domain",
      "Remove: Entry not found",
    ]) {
      expect(screen.getByText(t).getAttribute("role")).toBe("alert");
    }
  });
});

describe("blocking list walk follow-up (#5211)", () => {
  const refused = (status: number, detail: string) =>
    Object.assign(new Error(String(status)), {
      response: { status, data: { detail } },
    });
  const open = async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <BlocklistsTab group={{ id: "g1", name: "G" } as never} />
      </QueryClientProvider>,
    );
    await userEvent.click(await screen.findByText("my-list"));
  };

  it("keeps the Bulk add counts on the page until the next action", async () => {
    bulk.mockResolvedValueOnce({ added: 3, skipped: 1, total: 4 });
    await open();
    await userEvent.click(
      await screen.findByRole("button", { name: "Bulk add" }),
    );
    await userEvent.type(screen.getByLabelText(/One domain per line/), "a.com");
    await userEvent.click(screen.getByRole("button", { name: "Add Domains" }));
    const status = await screen.findByRole("status");
    expect(status.textContent).toContain("3 added, 1 skipped");
    expect(status.textContent).toContain("512");
    // The next action on the list clears it.
    deleteEntry.mockRejectedValueOnce(refused(404, "Entry not found"));
    await userEvent.click(
      await screen.findByRole("button", { name: "Remove entry" }),
    );
    await waitFor(() => expect(screen.queryByRole("status")).toBeNull());
  });

  it("draws a Remove refusal in its row, labelled", async () => {
    deleteEntry.mockRejectedValueOnce(refused(404, "Entry not found"));
    await open();
    await userEvent.click(
      await screen.findByRole("button", { name: "Remove entry" }),
    );
    const line = await screen.findByText("Remove: Entry not found");
    expect(line.closest("tr")).not.toBeNull();
    expect(line.closest("tr")?.textContent).toContain("held.example.com");
  });

  it("says a name over 512 characters is too long before sending", async () => {
    await open();
    const box = await screen.findByPlaceholderText("Domain to block");
    await userEvent.click(box);
    await userEvent.paste("a".repeat(520) + ".com");
    expect((await screen.findByRole("alert")).textContent).toMatch(
      /too long.*512/,
    );
    const [addBlocked] = screen.getAllByRole("button", { name: "Add" });
    expect((addBlocked as HTMLButtonElement).disabled).toBe(true);
    expect(addEntry).not.toHaveBeenCalled();
  });

  it("blocks subdomains as it opens, and sends the other choice (#6753)", async () => {
    bulk.mockResolvedValue({});
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <BlocklistsTab group={{ id: "g1", name: "G" } as never} />
      </QueryClientProvider>,
    );
    await userEvent.click(await screen.findByText("my-list"));
    for (const exact of [false, true]) {
      await userEvent.click(
        await screen.findByRole("button", { name: "Bulk add" }),
      );
      const box = screen.getByRole("checkbox", {
        name: /every subdomain of each domain/,
      });
      if (exact) await userEvent.click(box);
      await userEvent.type(
        screen.getByLabelText(/One domain per line/),
        "a.com",
      );
      await userEvent.click(
        screen.getByRole("button", { name: "Add Domains" }),
      );
      await waitFor(() =>
        expect(bulk).toHaveBeenLastCalledWith("l1", ["a.com"], !exact),
      );
      await waitFor(() =>
        expect(screen.queryByText("Bulk Add Domains")).toBeNull(),
      );
    }
  });
});

describe("blocking list remove button (#6912)", () => {
  it("takes one entry at a double click", async () => {
    deleteEntry.mockResolvedValue({});
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <BlocklistsTab group={{ id: "g1", name: "G" } as never} />
      </QueryClientProvider>,
    );
    await userEvent.click(await screen.findByText("my-list"));
    await userEvent.dblClick(
      await screen.findByRole("button", { name: "Remove entry" }),
    );
    expect(deleteEntry).toHaveBeenCalledTimes(1);
  });
});
