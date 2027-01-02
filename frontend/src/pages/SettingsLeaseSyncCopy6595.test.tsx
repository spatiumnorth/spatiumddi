/**
 * @vitest-environment jsdom
 *
 * #6595: the DHCP lease sync deletes what the server no longer lists, so
 * Settings must not call it additive.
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
        dhcp_pull_leases_enabled: false,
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

describe("DHCP Lease Sync wording (#6595)", () => {
  it("says what the sync removes", async () => {
    const { container } = render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <SettingsPage />
      </QueryClientProvider>,
    );
    await screen.findByDisplayValue("SpatiumDDI");
    fireEvent.click(screen.getByRole("button", { name: /^DHCP Lease Sync$/ }));
    await screen.findByText("Enable Lease Sync");

    const text = container.textContent ?? "";
    expect(text).not.toMatch(/additive/i);
    expect(text).toContain(
      "a lease the server no longer lists goes, with the IPAM address made " +
        "from it",
    );
    expect(text).toContain(
      "pools and reservations that are not on the server go too",
    );
    expect(text).toContain("Leases the server no longer lists are removed");
  });
});
