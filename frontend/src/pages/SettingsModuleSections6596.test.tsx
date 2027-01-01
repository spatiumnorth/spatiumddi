/**
 * @vitest-environment jsdom
 *
 * #6596: a Settings section that belongs to a feature exists only while the
 * feature is on.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

let off = "";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ is_superadmin: true }) },
    settingsApi: {
      ...actual.settingsApi,
      get: async () => ({
        app_title: "SpatiumDDI",
        delegate_writable_fields: [],
      }),
      getDefaults: async () => ({}),
    },
  };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    enabled: (id: string) => id !== off,
    ready: true,
  }),
}));

const { SettingsPage } = await import("./SettingsPage");

afterEach(cleanup);

const SECTIONS = [
  ["network.asn", "ASN Refresh"],
  ["network.domains", "Domain Refresh"],
  ["network.vrf", "VRF Validation"],
  ["ai.copilot", "Operator Daily Digest"],
] as const;

describe("Settings sections of a feature (#6596)", () => {
  it.each(SECTIONS)("with %s off, %s is not offered", async (mod, title) => {
    off = mod;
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
    expect(screen.queryByRole("button", { name: title })).toBeNull();
    // The other three stay.
    for (const [other, name] of SECTIONS) {
      if (other !== mod)
        expect(screen.getByRole("button", { name })).toBeTruthy();
    }
  });
});
