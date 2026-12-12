/**
 * @vitest-environment jsdom
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dhcpApi: {
      ...actual.dhcpApi,
      raConfigPreview: () => Promise.resolve(null),
      listObservedRARouters: () => Promise.resolve([]),
    },
  };
});
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return { ...actual, usePermissions: () => ({ can: () => true }) };
});

const { RouterAdvertisementsTab } = await import("./DHCPPage");
afterEach(cleanup);

describe("Router Adverts copy (#5107)", () => {
  it("says the alert fires only once its rule is enabled", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <RouterAdvertisementsTab groupId="g1" />
      </QueryClientProvider>,
    );
    const said =
      (await screen.findByText(/IPv6 routers seen advertising/)).textContent ??
      "";
    expect(said).toMatch(/once that rule is enabled/);
    expect(said).toMatch(/ships disabled/);
  });
});
