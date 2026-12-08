/**
 * @vitest-environment jsdom
 *
 * A user who may not read the settings is answered only the public subset
 * (#4933); the page must say so rather than draw the omitted fields as the
 * install's values (#5209).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const reply = vi.hoisted(() => ({
  value: {} as Record<string, unknown> | Error,
}));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ is_superadmin: false }),
      myPermissions: async () => ({ is_superadmin: false, grants: [] }),
    },
    settingsApi: {
      ...actual.settingsApi,
      get: async () => {
        if (reply.value instanceof Error) throw reply.value;
        return reply.value;
      },
      getDefaults: async () => ({}),
    },
  };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));

const { SettingsPage } = await import("./SettingsPage");

afterEach(cleanup);

function draw() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <SettingsPage />
    </QueryClientProvider>,
  );
}

describe("Settings for a user who may not read them (#5209)", () => {
  it("says so and draws no settings from the public subset", async () => {
    reply.value = { app_title: "SpatiumDDI", dns_default_ttl: 3600 };
    draw();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(
      /permission to see the platform settings/,
    );
    expect(screen.queryByText("Password Policy")).toBeNull();
    expect(screen.queryByText(/Require uppercase letter/)).toBeNull();
  });

  it("still draws the page for the full document", async () => {
    reply.value = { app_title: "SpatiumDDI", delegate_writable_fields: [] };
    draw();
    expect(
      await screen.findByRole("button", { name: /^Password Policy/ }),
    ).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("says the settings could not be read when the read fails", async () => {
    reply.value = new Error("Request failed with status code 500");
    draw();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/could not be read/);
    expect(screen.queryByText(/Require uppercase letter/)).toBeNull();
  });
});
