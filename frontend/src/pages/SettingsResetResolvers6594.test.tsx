/**
 * @vitest-environment jsdom
 *
 * #6594: "Reset to defaults" empties the Reverse DNS resolvers with the rest
 * of their section, and is live when only the resolvers differ.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const get = vi.fn();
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
      get,
      getDefaults: async () => ({
        reverse_dns_enabled: false,
        reverse_dns_interval_minutes: 360,
        reverse_dns_resolvers: [],
      }),
    },
  };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));

const { SettingsPage } = await import("./SettingsPage");

afterEach(cleanup);

async function openSection(resolvers: string[] | null) {
  get.mockResolvedValue({
    app_title: "SpatiumDDI",
    reverse_dns_enabled: false,
    reverse_dns_interval_minutes: 360,
    reverse_dns_resolvers: resolvers,
    delegate_writable_fields: [],
  });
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
    await screen.findByRole("button", { name: "Reverse DNS (PTR)" }),
  );
}

const reset = () =>
  screen.getByRole<HTMLButtonElement>("button", { name: /Reset to defaults/ });
const box = () =>
  screen.getByRole<HTMLInputElement>("textbox", { name: "Resolvers" });

describe("Reverse DNS reset to defaults (#6594)", () => {
  it("empties the resolvers when only they differ", async () => {
    await openSection(["192.0.2.53"]);
    expect(box().value).toBe("192.0.2.53");
    await waitFor(() => expect(reset().disabled).toBe(false));
    fireEvent.click(reset());
    expect(box().value).toBe("");
    expect(reset().disabled).toBe(true);
  });

  it("is grey for a resolver list that was never set", async () => {
    await openSection(null);
    // The defaults have answered once the button settles.
    await new Promise((r) => setTimeout(r, 20));
    expect(reset().disabled).toBe(true);
  });
});
