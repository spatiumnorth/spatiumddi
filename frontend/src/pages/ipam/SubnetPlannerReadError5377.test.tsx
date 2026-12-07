/**
 * @vitest-environment jsdom
 *
 * A plan that cannot be read says so, with a retry and a way back, instead of
 * an endless spinner (#5377).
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
import { MemoryRouter, Route, Routes } from "react-router-dom";

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => false }),
}));
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true }),
  permissionGate: () => ({}),
}));

let failure: Error;
const getSubnetPlan = vi.fn();

vi.mock("@/lib/api", async (importOriginal) => {
  const orig = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...orig,
    ipamApi: {
      ...orig.ipamApi,
      getSubnetPlan: (id: string) => getSubnetPlan(id),
      listSpaces: async () => [],
      validateSubnetPlanTree: async () => ({ conflicts: [] }),
    },
  };
});

const { SubnetPlannerEditorPage } = await import("./SubnetPlannerEditorPage");

const answered = (status: number, detail: string) =>
  Object.assign(new Error(`Request failed with status code ${status}`), {
    response: { status, data: { detail } },
  });

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/ipam/plans/p1"]}>
        <Routes>
          <Route path="/ipam/plans/:id" element={<SubnetPlannerEditorPage />} />
          <Route path="/ipam/plans" element={<p>plans list</p>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  getSubnetPlan.mockReset();
});

describe("Subnet planner editor, a failed plan read (#5377)", () => {
  it("says a failed read and offers retry and a way back", async () => {
    failure = new Error("Network Error");
    getSubnetPlan.mockImplementation(async () => {
      throw failure;
    });
    renderPage();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Couldn't load this plan");
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(getSubnetPlan).toHaveBeenCalledTimes(2));
    fireEvent.click(screen.getByRole("button", { name: "Back to plans" }));
    expect(await screen.findByText("plans list")).toBeTruthy();
  });

  it("reads a 404 as not found, a 403 as a refusal", async () => {
    getSubnetPlan.mockImplementation(async () => {
      throw answered(404, "Plan not found");
    });
    renderPage();
    expect((await screen.findByRole("alert")).textContent).toContain(
      "not found",
    );
    // A missing plan does not come back by asking again.
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
    expect(screen.getByRole("button", { name: "Back to plans" })).toBeTruthy();
    cleanup();
    getSubnetPlan.mockImplementation(async () => {
      throw answered(403, "Forbidden");
    });
    renderPage();
    expect((await screen.findByRole("alert")).textContent).toContain(
      "don't have permission",
    );
  });
});
