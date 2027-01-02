// @vitest-environment jsdom
// The account's sign-in provider is turned off: the page says why no
// authenticator can be set up, and offers no way to start.
import { describe, expect, it, vi, afterEach } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

import { AccountPage } from "./AccountPage";
import { authApi } from "@/lib/api";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Two-factor set-up while the sign-in provider is off", () => {
  it("says why and disables the button", async () => {
    vi.spyOn(authApi, "mfaStatus").mockResolvedValue({
      enabled: false,
      enrolment_pending: false,
      recovery_codes_remaining: 0,
      enrol_requires: "provider_disabled",
      enrol_provider_name: "Corp LDAP",
      enrol_sign_in_recent: true,
      enrol_sign_in_window_minutes: 10,
    });
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/account"]}>
          <AccountPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText(/turned off\. Ask/)).toBeTruthy();
    expect(screen.getByText("(Corp LDAP)")).toBeTruthy();
    const button = screen.getByRole("button", {
      name: "Set up authenticator",
    }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
  });
});
