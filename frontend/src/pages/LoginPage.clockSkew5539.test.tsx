/**
 * @vitest-environment jsdom
 *
 * #5539: an OIDC refusal for clock skew says it is a clock problem.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";

const navigate = vi.fn();
vi.mock("react-router-dom", () => ({
  useNavigate: () => navigate,
  useSearchParams: () => [
    new URLSearchParams("error=oidc_clock_skew"),
    vi.fn(),
  ],
}));
vi.mock("@/hooks/useAuth", () => ({
  useAuth: () => ({ login: vi.fn(), completeMfa: vi.fn() }),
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

afterEach(cleanup);

describe("LoginPage OIDC clock skew (#5539)", () => {
  it("points at NTP, not provider configuration", async () => {
    render(<LoginPage />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("NTP");
    expect(alert.textContent).toContain(
      "time window does not match this server's clock",
    );
    expect(alert.textContent).not.toContain("Check provider configuration");
  });
});
