/**
 * @vitest-environment jsdom
 *
 * A failed list read says it failed (#5359). API Tokens, Sessions, Auth
 * Providers and Conformity kept no query error, so a read that failed fell
 * into the empty branch and told the reader there were no tokens, sessions,
 * providers or results (and the Conformity summary spun for good).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const boom = () => Promise.reject(new Error("Network Error"));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ is_superadmin: true }),
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    apiTokensApi: { ...actual.apiTokensApi, list: boom },
    sessionsApi: { ...actual.sessionsApi, listAll: boom, listMine: boom },
    authProvidersApi: { ...actual.authProvidersApi, list: boom },
    conformityApi: {
      ...actual.conformityApi,
      listPolicies: async () => [],
      summary: boom,
      listCheckKinds: boom,
      listResults: boom,
    },
  };
});

const { ApiTokensPage } = await import("./ApiTokensPage");
const { SessionsPage } = await import("./SessionsPage");
const { AuthProvidersPage } = await import("./AuthProvidersPage");
const { ConformityPage } = await import("./ConformityPage");

afterEach(cleanup);

function mount(ui: React.ReactNode) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("a failed read is not the install's state (#5359)", () => {
  it("API Tokens does not say 'No tokens yet'", async () => {
    mount(<ApiTokensPage />);
    expect(
      await screen.findByText(/Couldn't load the API tokens/),
    ).toBeTruthy();
    expect(screen.queryByText(/No tokens yet/)).toBeNull();
  });

  it("Sessions does not say 'No sessions match'", async () => {
    mount(<SessionsPage />);
    expect(await screen.findByText(/Couldn't load the sessions/)).toBeTruthy();
    expect(screen.queryByText(/No sessions match/)).toBeNull();
  });

  it("Auth Providers does not say 'No providers configured'", async () => {
    mount(<AuthProvidersPage />);
    expect(
      await screen.findByText(/Couldn't load the auth providers/),
    ).toBeTruthy();
    expect(screen.queryByText(/No providers configured/)).toBeNull();
  });

  it("Conformity says its results and summary could not be read", async () => {
    mount(<ConformityPage />);
    expect(
      await screen.findByText(/Couldn't load the conformity results/),
    ).toBeTruthy();
    expect(
      await screen.findByText(/Couldn't load the conformity summary/),
    ).toBeTruthy();
    expect(screen.queryByText(/No results match/)).toBeNull();
  });
});
