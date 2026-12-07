/**
 * @vitest-environment jsdom
 *
 * #5408: Dismiss error removes the refusal box with the focused button in it;
 * focus must go to the username field, never the page body.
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

afterEach(() => {
  cleanup();
  login.mockReset();
});

describe("LoginPage dismiss error focus (#5408)", () => {
  it("hands focus to the username field when the box removes itself", async () => {
    login.mockRejectedValue({ response: { status: 401 } });
    render(<LoginPage />);
    fireEvent.change(screen.getByLabelText(/username/i), {
      target: { value: "alice" },
    });
    fireEvent.change(screen.getByLabelText(/password/i), {
      target: { value: "pw" },
    });
    fireEvent.submit(screen.getByLabelText(/password/i).closest("form")!);
    const btn = await screen.findByRole("button", { name: "Dismiss error" });
    btn.focus();
    expect(document.activeElement).toBe(btn);
    fireEvent.click(btn);
    await waitFor(() => {
      expect(screen.queryByRole("alert")).toBeNull();
      expect(document.activeElement).toBe(screen.getByLabelText(/username/i));
    });
  });
});
