/**
 * @vitest-environment jsdom
 *
 * #6053: a refused network-context read says which permission is missing;
 * any other failure keeps the server's reason.
 */
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const context = vi.fn();
const me = vi.fn(() => Promise.resolve({ is_tenant_user: false }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: () => me(),
      myPermissions: () =>
        Promise.resolve({ is_superadmin: false, grants: [] }),
    },
    networkApi: {
      ...actual.networkApi,
      getAddressNetworkContext: (...a: unknown[]) => context(...a),
    },
  };
});

const { IPNetworkTab } = await import("./IPNetworkTab");

const fail = (status: number, detail: string) =>
  context.mockImplementation(() =>
    Promise.reject(
      Object.assign(new Error("x"), {
        response: { status, data: { detail } },
      }),
    ),
  );

const show = () =>
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <IPNetworkTab addressId="a1" />
      </MemoryRouter>
    </QueryClientProvider>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  me.mockImplementation(() => Promise.resolve({ is_tenant_user: false }));
});

describe("address network context errors (#6053)", () => {
  it("names the permission on a 403", async () => {
    fail(403, "Permission denied");
    show();
    const box = await screen.findByRole("alert");
    expect(box.textContent).toContain(
      "You don't have permission to see network context",
    );
    expect(box.textContent).toContain("needs read permission on IP addresses");
  });

  it("does not name a permission when the tenancy refused it", async () => {
    me.mockImplementation(() => Promise.resolve({ is_tenant_user: true }));
    fail(403, "This endpoint is not available to tenant users");
    show();
    await screen.findByText(
      "Network discovery data is not available to tenant users.",
    );
    expect(document.body.textContent).not.toContain("read permission");
  });

  it("gives the server's reason for any other failure", async () => {
    fail(500, "database is down");
    show();
    const box = await screen.findByRole("alert");
    expect(box.textContent).toBe(
      "Couldn't load network context: database is down",
    );
  });
});
