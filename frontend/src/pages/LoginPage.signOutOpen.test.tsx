// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { authApi } from "@/lib/api";
import { markSignOut, SIGN_OUT_RETRY_MS } from "@/lib/pendingSignOut";
import { LoginPage } from "@/pages/LoginPage";

vi.mock("@/hooks/usePublicSettings", () => ({
  DEFAULT_APP_TITLE: "SpatiumDDI",
  usePublicSettings: () => ({
    settled: true,
    settings: {
      app_title: "",
      login_banner: { enabled: false, text: "", require_ack: false },
    },
  }),
}));
vi.mock("@/components/BrandLogo", () => ({ BrandLogo: () => null }));
vi.mock("@/components/layout/EnvironmentBanner", () => ({
  EnvironmentBanner: () => null,
}));

const NOTICE = /has not confirmed your sign-out yet, so/;

beforeEach(() => {
  vi.useFakeTimers();
  vi.spyOn(authApi, "publicProviders").mockResolvedValue([
    { id: "p1", name: "Example SSO", type: "oidc" },
  ] as never);
});
afterEach(() => {
  cleanup();
  markSignOut(false);
  vi.useRealTimers();
  vi.restoreAllMocks();
});

async function page() {
  await act(async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <LoginPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
  });
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
}

it("says that the sign-out is open and goes on trying until it is not", async () => {
  markSignOut(true);
  const refresh = vi
    .spyOn(authApi, "refresh")
    .mockRejectedValue(new Error("Network Error"));
  await page();
  expect(screen.getByRole("status").textContent).toMatch(NOTICE);
  const tries = refresh.mock.calls.length;
  expect(tries).toBeGreaterThan(0);

  refresh.mockResolvedValue({ access_token: null } as never);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(SIGN_OUT_RETRY_MS);
  });
  expect(refresh.mock.calls.length).toBe(tries + 1);
  expect(screen.queryByText(NOTICE)).toBeNull();
});

it("holds a single sign-on back while the sign-out is open", async () => {
  markSignOut(true);
  vi.spyOn(authApi, "refresh").mockRejectedValue(new Error("Network Error"));
  await page();
  const link = screen.getByRole("link", { name: /Example SSO/ });
  let followed = true;
  await act(async () => {
    followed = fireEvent.click(link);
  });
  expect(followed).toBe(false);
  expect(screen.getByRole("alert").textContent).toContain("Try again");
});

it("says nothing after an ordinary sign-out", async () => {
  vi.spyOn(authApi, "refresh").mockResolvedValue({
    access_token: null,
  } as never);
  await page();
  expect(screen.queryByText(NOTICE)).toBeNull();
});
