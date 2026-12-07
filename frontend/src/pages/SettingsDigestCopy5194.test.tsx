/**
 * @vitest-environment jsdom
 *
 * The Daily Operator Digest does not promise every audit-forward target (#5194):
 * a target's own minimum severity / resource type filters decide delivery.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ is_superadmin: true }),
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    settingsApi: {
      ...actual.settingsApi,
      get: async () => ({
        app_title: "SpatiumDDI",
        dns_default_dnssec_validation: "auto",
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

describe("Operator Daily Digest copy (#5194)", () => {
  it("says a target's own filters decide delivery", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <SettingsPage />
      </QueryClientProvider>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: /^Operator Daily Digest/ }),
    );
    const desc = await screen.findByText(/Fires daily at 08:00 UTC/);
    expect(desc.textContent).not.toMatch(/through every audit-forward target/);
    expect(desc.textContent).toMatch(/enabled audit-forward targets/);
    expect(desc.textContent).toMatch(/minimum severity/);
  });

  it("names every transport in the section description", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <SettingsPage />
      </QueryClientProvider>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: /^Operator Daily Digest/ }),
    );
    const section = await screen.findByText(/^Once-per-day rollup/);
    expect(section.textContent).toMatch(/syslog/);
    expect(section.textContent).toMatch(
      /whose minimum severity and resource type filters accept/,
    );
  });
});
