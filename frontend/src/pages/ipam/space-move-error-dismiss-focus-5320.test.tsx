/**
 * @vitest-environment jsdom
 *
 * The IPAM tree's move error: its "Dismiss" removes the alert it sits in.
 * Focus goes back to the space's own row in the tree, not into the detail
 * pane beside it and not to the page body (#5320).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { DragEndEvent } from "@dnd-kit/core";
import type { IPBlock, IPSpace, Subnet } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

// A drop cannot be driven through jsdom's pointer events; keep the tree's
// own drop handler so the test can call it with a refused move.
let dropHandler: ((e: DragEndEvent) => void) | undefined;
vi.mock("@dnd-kit/core", async () => {
  const actual =
    await vi.importActual<typeof import("@dnd-kit/core")>("@dnd-kit/core");
  return {
    ...actual,
    DndContext: (props: Parameters<typeof actual.DndContext>[0]) => {
      dropHandler = props.onDragEnd;
      return <actual.DndContext {...props} />;
    },
  };
});

const { SpaceSection } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  dropHandler = undefined;
  for (const name of Object.keys(answers)) delete answers[name];
});

const space = { id: "sp-1", name: "lab" } as unknown as IPSpace;
const block = {
  id: "blk-1",
  space_id: "sp-1",
  parent_block_id: null,
  network: "10.142.0.0/16",
  name: "",
  created_at: "2026-11-03T00:00:00Z",
  utilization_percent: 0,
  total_ips: 0,
  allocated_ips: 0,
  tags: {},
  custom_fields: {},
  customer_id: null,
  site_id: null,
} as unknown as IPBlock;
const subnet = {
  id: "sub-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "10.142.1.0/24",
  name: "sn1",
  total_ips: 254,
  allocated_ips: 1,
  utilization_percent: 1,
  dns_group_ids: [],
  customer_id: null,
  site_id: null,
} as unknown as Subnet;

describe("IPAM tree move error Dismiss (#5320)", () => {
  it("hands focus to the space's row, not the detail pane's table", async () => {
    answers.authApi = {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    };
    answers.ipamApi = {
      listSubnets: () => Promise.resolve([subnet]),
      listBlocks: () => Promise.resolve([block]),
    };
    render(
      <main>
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter>
            <div className="flex">
              <aside>
                <SpaceSection
                  space={space}
                  selectedSubnetId={null}
                  selectedBlockId={null}
                  isSpaceSelected={false}
                  onSelectSpace={() => {}}
                  onSelectSubnet={() => {}}
                  onSelectBlock={() => {}}
                />
              </aside>
              {/* The detail pane beside the tree, with its address table. */}
              <section>
                <table>
                  <thead>
                    <tr>
                      <th>
                        <input type="checkbox" aria-label="Select all" />
                      </th>
                    </tr>
                  </thead>
                </table>
              </section>
            </div>
          </MemoryRouter>
        </QueryClientProvider>
      </main>,
    );
    await waitFor(() =>
      expect(
        document.querySelector('[role="treeitem"][aria-label="10.142.1.0/24"]'),
      ).toBeTruthy(),
    );
    await waitFor(() => expect(dropHandler).toBeDefined());
    // A subnet from another space dropped on this space's block: refused
    // client-side, and the alert is drawn. Dropped again until the caller's
    // permissions have loaded (a drop without the grant is ignored).
    const drop = {
      active: {
        data: {
          current: {
            kind: "subnet",
            subnet: {
              ...subnet,
              id: "sub-9",
              space_id: "sp-2",
              block_id: "blk-9",
            },
          },
        },
      },
      over: { data: { current: { kind: "block", block } } },
    } as unknown as DragEndEvent;
    await waitFor(() => {
      act(() => dropHandler!(drop));
      expect(
        screen.getByText("Cannot move subnet across IP spaces"),
      ).toBeTruthy();
    });
    const user = userEvent.setup();
    const dismiss = screen.getByRole("button", { name: "Dismiss" });
    dismiss.focus();
    await user.keyboard("{Enter}");
    await waitFor(() =>
      expect(
        screen.queryByText("Cannot move subnet across IP spaces"),
      ).toBeNull(),
    );
    await waitFor(() => expect(document.activeElement).not.toBe(document.body));
    const active = document.activeElement as HTMLElement;
    expect(active.closest("aside")).not.toBeNull();
    expect(active.textContent).toContain("lab");
  });
});
