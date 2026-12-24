/**
 * @vitest-environment jsdom
 *
 * #6063: below `md` the Settings section list folds away behind a button
 * above the content; from `md` up it stays the pane beside it.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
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
        ip_allocation_strategy: "sequential",
        delegate_writable_fields: [],
      }),
      getDefaults: async () => ({}),
    },
  };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => false, ready: true }),
}));

const { SettingsPage } = await import("./SettingsPage");

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function atWidth(phone: boolean) {
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: query === "not all and (min-width: 768px)" ? phone : !phone,
    addEventListener: () => {},
    removeEventListener: () => {},
  }));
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

const toggle = () => screen.getByRole("button", { name: /^Section:/ });

describe("Settings at phone width (#6063)", () => {
  it("folds the section list away until asked for", async () => {
    atWidth(true);
    await screen.findByRole("heading", { level: 2, name: "Branding & URL" });
    expect(toggle().textContent).toBe("Section: Branding & URL");
    expect(toggle().getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByRole("navigation")).toBeNull();
    // Kept mounted since #6207 (the pane is shared with the tree pages).
    expect(
      screen.getByPlaceholderText("Filter…").closest("[hidden]"),
    ).not.toBeNull();

    fireEvent.click(toggle());
    expect(toggle().getAttribute("aria-expanded")).toBe("true");
    const nav = screen.getByRole("navigation");
    expect(within(nav).getByText("Security")).toBeTruthy();
    expect(
      within(nav)
        .getByRole("button", { name: "Branding & URL" })
        .getAttribute("aria-current"),
    ).toBe("page");
    // A section whose module is off stays out of the list.
    expect(
      within(nav).queryByRole("button", { name: "DHCP Defaults" }),
    ).toBeNull();
    expect(screen.getByRole("main").className).toContain("hidden");
  });

  it("closes on a pick and moves focus to the section's heading", async () => {
    atWidth(true);
    await screen.findByRole("heading", { level: 2, name: "Branding & URL" });
    fireEvent.click(toggle());
    fireEvent.change(screen.getByPlaceholderText("Filter…"), {
      target: { value: "lockout" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Account Lockout" }));
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(toggle().textContent).toBe("Section: Account Lockout");
    expect(document.activeElement).toBe(
      screen.getByRole("heading", { level: 2, name: "Account Lockout" }),
    );
    expect(screen.getByRole("main").className).not.toContain("hidden");
  });

  it("closes on Escape and gives focus back to the button", async () => {
    atWidth(true);
    await screen.findByRole("heading", { level: 2, name: "Branding & URL" });
    fireEvent.click(toggle());
    fireEvent.keyDown(screen.getByPlaceholderText("Filter…"), {
      key: "Escape",
    });
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(document.activeElement).toBe(toggle());
  });

  it("keeps an unsaved edit while the list is open", async () => {
    atWidth(true);
    const title = await screen.findByRole("textbox", {
      name: "Application Title",
    });
    fireEvent.change(title, { target: { value: "Edited" } });
    fireEvent.click(toggle());
    fireEvent.click(toggle());
    expect((title as HTMLInputElement).value).toBe("Edited");
    expect(title.isConnected).toBe(true);
  });

  it("keeps the list beside the content on a wide screen", async () => {
    atWidth(false);
    await screen.findByRole("heading", { level: 2, name: "Branding & URL" });
    expect(screen.queryByRole("button", { name: /^Section:/ })).toBeNull();
    expect(screen.getByRole("navigation")).toBeTruthy();
    expect(
      screen.getByRole("separator", { name: "Resize settings sections" }),
    ).toBeTruthy();
  });
});
