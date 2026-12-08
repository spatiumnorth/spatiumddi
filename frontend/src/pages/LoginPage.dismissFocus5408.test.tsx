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
const completeMfa = vi.fn();
vi.mock("@/hooks/useAuth", () => ({
  useAuth: () => ({ login, completeMfa }),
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
  completeMfa.mockReset();
});

/** Sign in as alice; `login` decides what comes back. */
function submitPassword() {
  fireEvent.change(screen.getByLabelText(/username/i), {
    target: { value: "alice" },
  });
  fireEvent.change(screen.getByLabelText(/password/i), {
    target: { value: "pw" },
  });
  fireEvent.submit(screen.getByLabelText(/password/i).closest("form")!);
}

/** Reach the MFA step, then refuse its code with `detail`. */
async function refusedMfa(detail: string) {
  login.mockResolvedValue({
    mfa_required: true,
    mfa_token: "t",
    force_password_change: false,
  });
  completeMfa.mockRejectedValue({ response: { data: { detail } } });
  render(<LoginPage />);
  submitPassword();
  const code = await screen.findByLabelText(/authenticator code/i);
  fireEvent.change(code, { target: { value: "123456" } });
  code.focus();
  fireEvent.submit(code.closest("form")!);
  return code;
}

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

  it("hands focus to the code field when dismissed on the MFA step", async () => {
    await refusedMfa("Invalid MFA code.");
    const btn = await screen.findByRole("button", { name: "Dismiss error" });
    btn.focus();
    fireEvent.click(btn);
    await waitFor(() => {
      expect(screen.queryByRole("alert")).toBeNull();
      expect(document.activeElement).toBe(
        screen.getByLabelText(/authenticator code/i),
      );
    });
  });

  it("hands focus to the username field when Sign out leaves the MFA step", async () => {
    login.mockResolvedValue({
      mfa_required: true,
      mfa_token: "t",
      force_password_change: false,
    });
    render(<LoginPage />);
    submitPassword();
    const out = await screen.findByRole("button", { name: "Sign out" });
    out.focus();
    fireEvent.click(out);
    await waitFor(() => {
      expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
      expect(document.activeElement).toBe(screen.getByLabelText(/username/i));
    });
  });
});
