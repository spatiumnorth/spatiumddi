/**
 * @vitest-environment jsdom
 *
 * #6587: an External URL stored without a scheme is said to build no links.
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
        app_base_url: "ddi.example.com",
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

const NOTE = /The stored value is not a full http/;

describe("A stored External URL without a scheme (#6587)", () => {
  it("is said under the box, and goes when the value is typed over", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <SettingsPage />
      </QueryClientProvider>,
    );
    const box = await screen.findByDisplayValue("ddi.example.com");
    expect(screen.getByText(NOTE)).toBeTruthy();

    fireEvent.change(box, { target: { value: "https://ddi.example.com" } });
    expect(screen.queryByText(NOTE)).toBeNull();
  });
});
