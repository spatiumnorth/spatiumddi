/**
 * @vitest-environment jsdom
 *
 * A re-read of the plan must not discard unsaved edits (#5139).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { PlanNode, SubnetPlanRead } from "@/lib/api";
import { hydrationAction } from "@/lib/plan-hydration";

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => false }),
}));
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true }),
  permissionGate: () => ({}),
}));

// The stored plan, as the server would answer it; a test changes it to play
// another session's save.
let stored: SubnetPlanRead;
const updateSubnetPlan = vi.fn();
// While set, a read of the plan waits for it: holds a re-read back.
let readGate: Promise<void> | null = null;

vi.mock("@/lib/api", async (importOriginal) => {
  const orig = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...orig,
    ipamApi: {
      ...orig.ipamApi,
      getSubnetPlan: async () => {
        if (readGate) await readGate;
        return structuredClone(stored);
      },
      listSpaces: async () => [],
      validateSubnetPlanTree: async () => ({ conflicts: [] }),
      updateSubnetPlan: (id: string, body: { tree: PlanNode }) =>
        updateSubnetPlan(id, body),
    },
  };
});

const { SubnetPlannerEditorPage } = await import("./SubnetPlannerEditorPage");

const node = (name: string, children: PlanNode[] = []): PlanNode =>
  ({
    id: "r",
    network: "10.0.0.0/16",
    name,
    description: "",
    kind: "block",
    children,
  }) as unknown as PlanNode;

const subnet = {
  id: "s1",
  network: "10.0.1.0/24",
  name: "added",
  description: "",
  kind: "subnet",
  children: [],
} as unknown as PlanNode;

function plan(tree: PlanNode): SubnetPlanRead {
  return {
    id: "p1",
    name: "plan",
    description: "",
    space_id: "sp",
    tree,
    applied_at: null,
    applied_resource_ids: null,
    created_by_user_id: null,
    created_at: "2026-12-01T00:00:00Z",
    modified_at: "2026-12-01T00:00:00Z",
  };
}

let qc: QueryClient;

function renderPage() {
  qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/ipam/plans/p1"]}>
        <Routes>
          <Route path="/ipam/plans/:id" element={<SubnetPlannerEditorPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/** The read the page makes when its tab becomes visible again. React Query
 *  hands the result to the page on a later tick, so wait that out too: an
 *  assertion that the edit survived means nothing before the read lands. */
async function reread() {
  await act(() => qc.refetchQueries({ queryKey: ["subnet-plan", "p1"] }));
  await act(() => new Promise((r) => setTimeout(r, 50)));
}

const saveButton = () =>
  screen.getByRole("button", { name: /Save/ }) as HTMLButtonElement;

async function renameRoot(to: string) {
  const input = await screen.findByDisplayValue("root");
  fireEvent.change(input, { target: { value: to } });
  await waitFor(() => expect(saveButton().disabled).toBe(false));
}

beforeEach(() => {
  readGate = null;
  stored = plan(node("root"));
  updateSubnetPlan.mockReset();
  updateSubnetPlan.mockImplementation(
    async (_id: string, body: { tree: PlanNode }) => {
      stored = plan(structuredClone(body.tree));
      return structuredClone(stored);
    },
  );
});
afterEach(cleanup);

describe("Subnet Planner editor, a re-read with unsaved edits (#5139)", () => {
  it("keeps the edit and says the plan was saved elsewhere", async () => {
    renderPage();
    await renameRoot("renamed");

    stored = plan(node("root", [subnet])); // another session's save
    await reread();

    expect(screen.getByDisplayValue("renamed")).toBeTruthy();
    expect(saveButton().disabled).toBe(false);
    expect(screen.getByText(/saved elsewhere/)).toBeTruthy();
  });

  it("reloads the stored plan when the operator discards the edits", async () => {
    renderPage();
    await renameRoot("renamed");
    stored = plan(node("root", [subnet]));
    await reread();

    fireEvent.click(screen.getByRole("button", { name: /Discard my edits/ }));

    expect(await screen.findByDisplayValue("root")).toBeTruthy();
    expect(screen.getByText("added")).toBeTruthy();
    expect(screen.queryByText(/saved elsewhere/)).toBeNull();
    expect(saveButton().disabled).toBe(true);
  });

  it("a save clears the notice and its re-read keeps the saved tree", async () => {
    renderPage();
    await renameRoot("renamed");
    stored = plan(node("root", [subnet]));
    await reread();

    fireEvent.click(saveButton());
    await waitFor(() => expect(updateSubnetPlan).toHaveBeenCalledTimes(1));
    await waitFor(() =>
      expect(screen.queryByText(/saved elsewhere/)).toBeNull(),
    );
    expect(updateSubnetPlan.mock.calls[0][1].tree.name).toBe("renamed");
    expect(screen.getByDisplayValue("renamed")).toBeTruthy();
  });

  it("does not take its own save's re-read for another session's save", async () => {
    renderPage();
    await renameRoot("renamed");
    let release = () => {};
    readGate = new Promise<void>((r) => (release = r));
    fireEvent.click(saveButton());
    await waitFor(() => expect(saveButton().disabled).toBe(true));

    // An edit made before the save's own re-read lands.
    fireEvent.change(screen.getByDisplayValue("renamed"), {
      target: { value: "renamed again" },
    });
    readGate = null;
    release();
    await act(() => new Promise((r) => setTimeout(r, 50)));

    expect(screen.getByDisplayValue("renamed again")).toBeTruthy();
    expect(screen.queryByText(/saved elsewhere/)).toBeNull();
  });

  it("a clean editor takes the newer stored tree without a notice", async () => {
    renderPage();
    await screen.findByDisplayValue("root");
    stored = plan(node("root", [subnet]));
    await reread();

    expect(await screen.findByText("added")).toBeTruthy();
    expect(screen.queryByText(/saved elsewhere/)).toBeNull();
  });
});

describe("hydrationAction", () => {
  const t = (name: string) => node(name);
  it("replaces a clean tree with a newer stored one", () => {
    expect(hydrationAction(false, JSON.stringify(t("a")), t("b"))).toBe(
      "replace",
    );
  });
  it("keeps unsaved edits and defers the newer stored tree", () => {
    expect(hydrationAction(true, JSON.stringify(t("a")), t("b"))).toBe("defer");
  });
  it("does nothing when the stored tree is the one already copied", () => {
    expect(hydrationAction(true, JSON.stringify(t("a")), t("a"))).toBe("none");
  });
});
