/**
 * @vitest-environment jsdom
 *
 * New Tenant is gated on superadmin like the other 1.1.0 admin pages' create
 * buttons (#5768): every tenants route takes a superadmin, so anyone else was
 * walked into a form that only its save refused.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const perms = { is_superadmin: false };

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      myPermissions: () =>
        Promise.resolve({ is_superadmin: perms.is_superadmin, grants: [] }),
    },
    tenantsApi: { list: () => Promise.resolve([]) },
    ipamApi: { listSpaces: () => Promise.resolve([]) },
  };
});

const { TenantsPage } = await import("./TenantsPage");

afterEach(cleanup);

async function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <TenantsPage />
    </QueryClientProvider>,
  );
  await act(async () => {});
  await act(async () => {});
  return screen.getByRole("button", {
    name: /New Tenant/,
  }) as HTMLButtonElement;
}

describe("Tenants page New Tenant (#5768)", () => {
  it("is disabled, with the reason, for a user who is not a superadmin", async () => {
    perms.is_superadmin = false;
    await renderPage();
    // Wait for the permissions query, not a fixed number of ticks: two acts
    // were not enough on a loaded CI runner.
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /New Tenant/ }).title).toBe(
        "Requires superadmin",
      ),
    );
    const b = screen.getByRole("button", {
      name: /New Tenant/,
    }) as HTMLButtonElement;
    expect(b.disabled).toBe(true);
  });

  it("is enabled for a superadmin", async () => {
    perms.is_superadmin = true;
    await renderPage();
    await waitFor(() =>
      expect(
        (
          screen.getByRole("button", {
            name: /New Tenant/,
          }) as HTMLButtonElement
        ).disabled,
      ).toBe(false),
    );
  });
});
