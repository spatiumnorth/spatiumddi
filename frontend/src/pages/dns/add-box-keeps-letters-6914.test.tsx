/**
 * @vitest-environment jsdom
 *
 * A name typed while the one before it is being stored is kept whole (#6914).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const addEntry = vi.hoisted(() => vi.fn());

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
            source_type: "manual",
            enabled: true,
            category: "custom",
            block_mode: "nxdomain",
            entry_count: 0,
            applied_group_ids: ["g1"],
            applied_view_ids: [],
          },
        ]),
      listEntries: () => Promise.resolve({ items: [], total: 0 }),
      listExceptions: () => Promise.resolve([]),
      addEntry: (...a: unknown[]) => addEntry(...a),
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

async function openList() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <BlocklistsTab group={{ id: "g1", name: "G" } as never} />
    </QueryClientProvider>,
  );
  await userEvent.click(await screen.findByText("my-list"));
  return (await screen.findByPlaceholderText(
    "Domain to block",
  )) as HTMLInputElement;
}

describe("typing ahead of the answer (#6914)", () => {
  it("keeps the next name when the first add is answered", async () => {
    let answer: (v: unknown) => void = () => {};
    addEntry.mockImplementationOnce(() => new Promise((r) => (answer = r)));
    const box = await openList();
    await userEvent.type(box, "ads.example.net{Enter}");
    expect(box.value).toBe("");
    await userEvent.type(box, "metr");
    answer({});
    await userEvent.type(box, "ics.example.org");
    expect(box.value).toBe("metrics.example.org");
  });

  it("puts a refused name back into an empty box", async () => {
    addEntry.mockRejectedValueOnce(new Error("refused"));
    const box = await openList();
    await userEvent.type(box, "ads.example.net{Enter}");
    await waitFor(() => expect(box.value).toBe("ads.example.net"));
    expect(screen.getByRole("alert").textContent).toMatch(/^Add: /);
  });
});
