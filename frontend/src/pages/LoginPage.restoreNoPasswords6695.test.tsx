/**
 * @vitest-environment jsdom
 *
 * #6695: after an Exclude-secrets archive the sign-in page must not just say
 * "sign in again": no local password is left.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { settleRestoreNote } from "@/lib/restoreInFlight";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: { ...actual.authApi, publicProviders: async () => [] },
    settingsApi: { ...actual.settingsApi, getPublic: async () => ({}) },
    versionApi: { ...actual.versionApi, get: async () => ({}) },
  };
});

const { LoginPage } = await import("./LoginPage");

beforeEach(() => sessionStorage.clear());
afterEach(cleanup);

function show(secretsExcluded: boolean) {
  settleRestoreNote({
    sessions_ended: 1,
    manifest: { secrets_excluded: secretsExcluded },
  });
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <LoginPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return screen.getByRole("status").textContent ?? "";
}

describe("sign-in note after a restore (#6695)", () => {
  it("says to reset a password after an Exclude-secrets archive", () => {
    const text = show(true);
    expect(text).toContain("every local password was cleared");
    expect(text).not.toContain("sign in again");
  });

  it("says to sign in again after any other archive", () => {
    expect(show(false)).toContain("sign in again");
  });
});
