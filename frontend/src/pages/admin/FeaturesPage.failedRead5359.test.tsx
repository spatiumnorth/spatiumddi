/**
 * @vitest-environment jsdom
 *
 * A failed module read says so (#5359): no "0 of 0 enabled" and no
 * "No modules in this tab." drawn as the install's state.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    featureModulesApi: {
      list: () => Promise.reject(new Error("Network Error")),
      toggle: vi.fn(),
      approvalsLock: async () => ({ approvals_protect_controls: false }),
    },
  };
});

const { FeaturesPage } = await import("./FeaturesPage");

afterEach(cleanup);

describe("Features & Integrations failed read (#5359)", () => {
  it("says the modules could not be read, with no count or empty tab", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <FeaturesPage />
      </QueryClientProvider>,
    );
    expect(
      await screen.findByText(/Couldn't load the feature modules/),
    ).toBeTruthy();
    expect(screen.queryByText(/of 0 enabled/)).toBeNull();
    expect(screen.queryByText(/No modules in this tab/)).toBeNull();
  });
});
