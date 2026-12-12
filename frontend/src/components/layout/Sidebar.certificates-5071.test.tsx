/**
 * @vitest-environment jsdom
 *
 * #5071 — the Certificates entry shows in the left menu for a caller who can
 * read the store, with the ACME module on or off, and not for one who cannot.
 */
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({
  grants: ["read:certificate_store"] as string[],
  modules: new Set<string>(),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    versionApi: {
      ...actual.versionApi,
      get: () => Promise.resolve({ version: "1.0.0", appliance_mode: false }),
    },
    publicSettingsApi: {
      ...actual.publicSettingsApi,
      get: () => new Promise(() => {}),
    },
  };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    ready: true,
    enabled: (id: string) => state.modules.has(id),
  }),
}));
vi.mock("@/hooks/usePermissions", async (orig) => ({
  ...(await orig<typeof import("@/hooks/usePermissions")>()),
  usePermissions: () => ({
    can: (a: string, r: string) => state.grants.includes(`${a}:${r}`),
    isSuperadmin: false,
    isLoading: false,
  }),
}));

import { Sidebar } from "./Sidebar";

afterEach(cleanup);

function mount() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Sidebar />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Certificates nav entry (#5071)", () => {
  it("shows for a store reader, module on or off", () => {
    for (const mods of [[], ["security.certificates"]]) {
      state.modules = new Set(mods);
      mount();
      expect(
        screen.getByRole("link", { name: "Certificates" }).getAttribute("href"),
      ).toBe("/admin/certificates");
      cleanup();
    }
  });

  it("is absent without read on the store", () => {
    state.grants = ["read:dns_zone"];
    mount();
    expect(screen.queryByRole("link", { name: "Certificates" })).toBeNull();
  });
});
