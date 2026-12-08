/**
 * @vitest-environment jsdom
 *
 * #5099 — a group that cannot serve views but holds stored views tells a
 * reader to remove them only when the reader may: Delete view, like
 * `DELETE /dns/groups/{id}/views/{view_id}`, takes delete on `dns_group`.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { DNSServerGroup } from "@/lib/api";

const who = vi.hoisted(() => ({ grants: new Set<string>() }));

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      isSuperadmin: false,
      can: (action: string, rtype: string) =>
        who.grants.has(`${action}:${rtype}`),
    }),
  };
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const answers: Record<string, Record<string, () => unknown>> = {
    dnsApi: {
      listViews: () =>
        Promise.resolve([
          {
            id: "v-1",
            group_id: "g-1",
            name: "guest",
            description: "",
            order: 10,
            recursion: true,
            match_clients: ["any"],
            match_destinations: ["any"],
            allow_query: null,
            allow_query_cache: null,
          },
        ]),
      listServers: () =>
        Promise.resolve([{ id: "s-1", name: "pdns", driver: "powerdns" }]),
      listZones: () => Promise.resolve([]),
    },
    dnsBlocklistApi: { list: () => Promise.resolve([]) },
  };
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method: string) => answers[name]?.[method] ?? pending,
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { ViewsTab } = await import("@/pages/dns/DNSPage");

afterEach(() => {
  cleanup();
  who.grants = new Set();
});

async function note(grants: string[]) {
  who.grants = new Set(grants);
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <ViewsTab group={{ id: "g-1" } as DNSServerGroup} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await screen.findByText("guest");
  return (await screen.findByRole("note")).textContent ?? "";
}

describe("stored views on a group that cannot serve them (#5099)", () => {
  it("a reader is not told to remove them", async () => {
    const text = await note(["read:dns_group"]);
    expect(text).toContain("The views below were stored before");
    expect(text).not.toMatch(/Remove them\./);
    expect(text).toContain(
      "A user with delete permission on DNS server groups can remove them.",
    );
  });

  it("a user who may delete views is", async () => {
    const text = await note(["read:dns_group", "delete:dns_group"]);
    expect(text).toMatch(/Remove them\.$/);
  });
});
