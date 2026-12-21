/**
 * @vitest-environment jsdom
 *
 * #5655: the Fleet sidebar marks the shown section with aria-current.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) =>
              typeof method === "symbol" ? undefined : pending,
          },
        ),
      ]),
  );
  return {
    ...actual,
    ...stubs,
    authApi: { me: async () => ({ is_superadmin: true }) },
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

const { FleetTab } = await import("./FleetTab");

afterEach(cleanup);

describe("Fleet sidebar aria-current (#5655)", () => {
  it("marks exactly the shown section", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { container } = render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <FleetTab />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const nav = (await waitFor(() => {
      const n = container.querySelector("nav");
      if (!n) throw new Error("no nav");
      return n;
    })) as HTMLElement;
    const cur = () => nav.querySelectorAll('[aria-current="page"]');
    expect(cur()).toHaveLength(1);
    const first = cur()[0];
    const other = Array.from(nav.querySelectorAll("button")).find(
      (b) => b !== first,
    )!;
    fireEvent.click(other);
    expect(cur()).toHaveLength(1);
    expect(cur()[0]).toBe(other);
  });
});
