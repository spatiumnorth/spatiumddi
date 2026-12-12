/**
 * @vitest-environment jsdom
 *
 * #5212: the sign-in refusal was a red box with no role, so a screen reader
 * said nothing. It is an alert, and a second identical refusal is announced
 * again (the box clears when the form is resubmitted).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";

const navigate = vi.fn();
vi.mock("react-router-dom", () => ({
  useNavigate: () => navigate,
  useSearchParams: () => [new URLSearchParams(), vi.fn()],
}));

const login = vi.fn();
vi.mock("@/hooks/useAuth", () => ({
  useAuth: () => ({ login, completeMfa: vi.fn() }),
}));

vi.mock("@/lib/api", () => ({
  authApi: { publicProviders: () => Promise.resolve([]) },
}));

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

const { LoginPage } = await import("./LoginPage");

function submit() {
  render(<LoginPage />);
  fireEvent.change(screen.getByLabelText(/username/i), {
    target: { value: "alice" },
  });
  fireEvent.change(screen.getByLabelText(/password/i), {
    target: { value: "pw" },
  });
  fireEvent.submit(screen.getByLabelText(/password/i).closest("form")!);
}

afterEach(() => {
  cleanup();
  login.mockReset();
});

describe("LoginPage refusal (#5212)", () => {
  it("announces a refused sign-in, again on a second identical refusal", async () => {
    login.mockRejectedValue({ response: { status: 401 } });
    submit();
    const first = await screen.findByRole("alert");
    expect(first.textContent).toContain("Invalid username or password.");
    expect(screen.getByRole("button", { name: "Dismiss error" })).toBeTruthy();

    fireEvent.submit(screen.getByLabelText(/password/i).closest("form")!);
    await waitFor(() => {
      const second = screen.getByRole("alert");
      expect(second.textContent).toContain("Invalid username or password.");
      expect(second).not.toBe(first);
    });
  });
});
