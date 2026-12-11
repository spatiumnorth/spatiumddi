/**
 * @vitest-environment jsdom
 *
 * #5391 — the FortiGate page's header note tells a reader to create a
 * block-list feed only when the reader is a superadmin: New feed on the
 * Firewall feeds page, like its create route, takes a superadmin.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const who = vi.hoisted(() => ({ superadmin: false }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () =>
        who.superadmin
          ? { is_superadmin: true, grants: [] }
          : {
              is_superadmin: false,
              grants: [
                { action: "read", resource_type: "*", resource_id: null },
              ],
            },
    },
    fortinetApi: { ...actual.fortinetApi, list: () => Promise.resolve([]) },
    ipamApi: { ...actual.ipamApi, listSpaces: () => Promise.resolve([]) },
    dnsApi: { ...actual.dnsApi, listGroups: () => Promise.resolve([]) },
  };
});

const { FortinetPage } = await import("./FortinetPage");

afterEach(() => {
  cleanup();
  who.superadmin = false;
});

async function note(superadmin: boolean) {
  who.superadmin = superadmin;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <FortinetPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const el = await screen.findByText(
    /FortiGate enforcement is credential-free/,
  );
  return el.textContent ?? "";
}

describe("FortiGate feed note (#5391)", () => {
  it("names a superadmin to a read-only user", async () => {
    const text = await note(false);
    expect(text).toContain("a superadmin can create a block-list feed");
    expect(text).not.toMatch(/— create a block-list feed/);
  });

  it("keeps the instruction for a superadmin", async () => {
    await note(true);
    await vi.waitFor(() =>
      expect(
        screen.getByText(/FortiGate enforcement is credential-free/)
          .textContent,
      ).toMatch(/— create a block-list feed \(Security/),
    );
  });
});
