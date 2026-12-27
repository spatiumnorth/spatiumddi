/**
 * @vitest-environment jsdom
 *
 * #6592: the environment strip is on the Change Password screen as on every
 * other, although the screen stands outside the app frame.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: { ...actual.authApi, passwordPolicy: async () => null },
    publicSettingsApi: {
      get: async () => ({
        app_title: "SpatiumDDI",
        login_banner: {
          enabled: false,
          title: "",
          text: "",
          require_ack: false,
        },
        env_banner: {
          enabled: true,
          text: "STAGING",
          bg: "#b91c1c",
          fg: "#ffffff",
          position: "both",
        },
        logo_sha256: null,
      }),
    },
  };
});

const { ChangePasswordPage } = await import("./ChangePasswordPage");

afterEach(cleanup);

describe("Change Password environment banner (#6592)", () => {
  it("draws the strip at the configured edges", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <ChangePasswordPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findAllByText("STAGING")).toHaveLength(2);
  });
});
