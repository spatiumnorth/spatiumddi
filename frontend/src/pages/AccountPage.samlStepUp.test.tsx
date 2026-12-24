// @vitest-environment jsdom
// Back from a SAML re-authentication that the identity provider answered with
// an automatic sign-in: the page says what happened and starts nothing.
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

import { AccountPage } from "./AccountPage";
import { authApi } from "@/lib/api";

beforeEach(() => {
  vi.spyOn(authApi, "mfaStatus").mockResolvedValue({
    enabled: false,
    enrolment_pending: false,
    recovery_codes_remaining: 0,
    enrol_requires: "provider_reauth",
    enrol_provider_name: "Corp SSO",
    enrol_sign_in_recent: false,
    enrol_sign_in_window_minutes: 10,
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderBack(result: string) {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[`/account?mfa_reauth=${result}`]}>
        <AccountPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("MFA re-authentication that signed in automatically", () => {
  it("says so, and starts no enrolment", async () => {
    const begin = vi.spyOn(authApi, "mfaEnrollBegin");
    renderBack("automatic");
    expect((await screen.findByRole("alert")).textContent).toMatch(
      /signed you in automatically.*two-factor setup was not started/,
    );
    expect(begin).not.toHaveBeenCalled();
  });

  it("keeps the general text for other failures", async () => {
    renderBack("failed");
    expect((await screen.findByRole("alert")).textContent).toMatch(
      /did not complete/,
    );
  });
});
