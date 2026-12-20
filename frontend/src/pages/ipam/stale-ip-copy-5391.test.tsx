/**
 * @vitest-environment jsdom
 *
 * #5391 — the Stale IPs intro tells a reader to delete the row only when the
 * reader may write addresses (the same gate as Deprecate).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const grants = vi.hoisted(() => ({ list: [] as [string, string][] }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({
        is_superadmin: false,
        grants: grants.list.map(([action, resource_type]) => ({
          action,
          resource_type,
          resource_id: null,
        })),
      }),
    },
    ipamApi: {
      ...actual.ipamApi,
      listSpaces: () => Promise.resolve([]),
      getStaleIPs: () => Promise.resolve({ total: 0, entries: [] }),
    },
  };
});

const { StaleIPReportPage } = await import("./StaleIPReportPage");

afterEach(() => {
  cleanup();
  grants.list = [];
});

async function intro(list: [string, string][]) {
  grants.list = list;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <StaleIPReportPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });
  return screen.getByText(/Allocated IPs nothing has seen/).textContent ?? "";
}

describe("Stale IPs intro (#5391)", () => {
  it("names who may delete the row to a read-only user", async () => {
    const text = await intro([["read", "*"]]);
    expect(text).toContain(
      "A user with write permission on the subnet can delete the row",
    );
    expect(text).not.toContain("Delete the row to free the address.");
  });

  it("keeps the instruction for a subnet writer", async () => {
    const text = await intro([
      ["read", "*"],
      ["write", "subnet"],
    ]);
    expect(text).toContain("Delete the row to free the address.");
    expect(text).not.toContain("A user with write permission");
  });
});
