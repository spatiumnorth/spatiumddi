/**
 * @vitest-environment jsdom
 *
 * #6592: a banner switched on without a text shows nothing, and Settings says
 * so under the box.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ is_superadmin: true }) },
    settingsApi: {
      ...actual.settingsApi,
      get: async () => ({
        app_title: "SpatiumDDI",
        login_banner_enabled: true,
        login_banner_text: "",
        login_banner_require_ack: true,
        env_banner_enabled: true,
        env_banner_text: "  ",
        delegate_writable_fields: [],
      }),
      getDefaults: async () => ({}),
    },
  };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));

const { SettingsPage } = await import("./SettingsPage");

afterEach(cleanup);

const LOGIN =
  "A banner needs a text. With this box empty the sign-in page shows no " +
  "banner and asks for no acknowledgement.";
const ENV = "A banner needs a text. With this box empty no strip is shown.";

const notes = () =>
  screen.queryAllByRole("status").map((n) => n.textContent ?? "");

describe("A banner without a text (#6592)", () => {
  it("is said under each box, and goes when a text is typed", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <SettingsPage />
      </QueryClientProvider>,
    );
    await screen.findByDisplayValue("SpatiumDDI");
    expect(notes()).toEqual(expect.arrayContaining([LOGIN, ENV]));

    fireEvent.change(
      screen.getByPlaceholderText("DEVELOPMENT — not production"),
      { target: { value: "STAGING" } },
    );
    expect(notes()).not.toContain(ENV);
    expect(notes()).toContain(LOGIN);
  });
});
