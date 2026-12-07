/**
 * @vitest-environment jsdom
 *
 * #5209 — the Boot console card for a user who may not read the settings.
 * `GET /settings` answers such a user (the Appliance Operator, say) only the
 * public subset (#4933), which carries no `console_mode`; the card must not
 * draw "Dashboard" as the mode the appliance boots with.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const reply = vi.hoisted(() => ({ value: {} as Record<string, unknown> }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    applianceSystemApi: {
      ...actual.applianceSystemApi,
      info: () => new Promise(() => {}),
    },
    authApi: {
      ...actual.authApi,
      me: () => Promise.resolve({ is_superadmin: false }),
    },
    settingsApi: {
      ...actual.settingsApi,
      get: () => Promise.resolve(reply.value),
    },
  };
});

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => false,
      isSuperadmin: false,
      isLoading: false,
    }),
  };
});

const { NetworkTab } = await import("@/pages/appliance/NetworkTab");

afterEach(cleanup);

function draw() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <NetworkTab />
    </QueryClientProvider>,
  );
}

function checked(): string[] {
  return screen
    .getAllByRole("radio")
    .filter((r) => r.getAttribute("aria-checked") === "true")
    .map((r) => r.textContent ?? "");
}

describe("#5209 Boot console card", () => {
  it("draws no mode as active when the settings answer omits it", async () => {
    reply.value = { app_title: "SpatiumDDI" };
    draw();
    expect(
      await screen.findByText(/permission to see which boot console/),
    ).toBeTruthy();
    expect(checked()).toEqual([]);
  });

  it("draws the stored mode for a reader of the settings", async () => {
    reply.value = { app_title: "SpatiumDDI", console_mode: "text_console" };
    draw();
    await screen.findByText("Boot console");
    await vi.waitFor(() => {
      expect(checked()).toHaveLength(1);
      expect(checked()[0]).toMatch(/Plain text console/);
    });
    expect(
      screen.queryByText(/permission to see which boot console/),
    ).toBeNull();
  });
});
