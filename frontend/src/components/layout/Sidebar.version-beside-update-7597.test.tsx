/**
 * @vitest-environment jsdom
 *
 * With an update on offer the running version keeps its room (#7597). jsdom
 * lays nothing out, so this holds the two things the layout rests on: the
 * version's box takes a whole line of the footer, and the whole version is in
 * a tooltip for the names that are longer than that.
 */
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";

const VERSION = "0.0.0-nightly-20261231+1a2b3c4";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    versionApi: {
      ...actual.versionApi,
      get: () =>
        Promise.resolve({
          version: VERSION,
          appliance_mode: false,
          update_available: true,
          latest_version: "1.2.0",
          latest_release_url: "https://example.com/releases/1.2.0",
        }),
    },
    changeRequestsApi: {
      ...actual.changeRequestsApi,
      countPending: () => Promise.resolve({ count: 0 }),
    },
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    publicSettingsApi: {
      ...actual.publicSettingsApi,
      get: () => new Promise(() => {}),
    },
  };
});

vi.mock("@/hooks/useFeatureModules", async () => {
  const actual = await vi.importActual<
    typeof import("@/hooks/useFeatureModules")
  >("@/hooks/useFeatureModules");
  return {
    ...actual,
    useFeatureModules: () => ({ ready: true, enabled: () => true }),
  };
});

import { Sidebar } from "./Sidebar";

afterEach(cleanup);

it("gives the version its own line beside the update badge (#7597)", async () => {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <Sidebar />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const badge = await screen.findByRole("link", { name: /update/i });
  const box = badge.parentElement!;
  expect(box.textContent).toContain(`v${VERSION}`);
  expect(box.getAttribute("title")).toBe(`v${VERSION}`);
  expect(box.className).toContain("basis-full");
  expect(screen.getByTestId("sidebar-utility-row").className).toContain(
    "flex-wrap",
  );
});
