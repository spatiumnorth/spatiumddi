/**
 * @vitest-environment jsdom
 *
 * Back from an IdP that could not ask for a password, the Account page says so
 * (#6285).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const begin = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ username: "alice", auth_source: "saml" }),
      mfaStatus: async () => ({
        enabled: false,
        enrolment_pending: false,
        enrol_requires: "provider_reauth",
        enrol_provider_name: "Campus",
      }),
      mfaEnrollBegin: () => begin(),
    },
  };
});

const { AccountPage } = await import("./AccountPage");

afterEach(() => {
  cleanup();
  begin.mockReset();
});

function mount(result: string) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={[`/account?mfa_reauth=${result}`]}>
        <AccountPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("the MFA step-up result", () => {
  it("says what to do when the IdP cannot ask for a password", async () => {
    mount("no_password");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain(
      "could not sign you in again with a password",
    );
    expect(alert.textContent).toContain("Normal sign-in still works");
    expect(begin).not.toHaveBeenCalled();
  });

  it("keeps the general text for any other failure", async () => {
    mount("failed");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Re-authentication did not complete");
    expect(begin).not.toHaveBeenCalled();
  });
});
