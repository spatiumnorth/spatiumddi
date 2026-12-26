/**
 * @vitest-environment jsdom
 *
 * The rows ticked and the filters typed on one IP block's or IP space's page
 * do not follow to another one opened from the tree (#6622): Delete there
 * moved the first one's subnets to the Trash.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";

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

// Radix's context menu stalls jsdom; the tree rows need none of it here.
vi.mock("@/components/ui/context-menu", () => {
  const Pass = ({ children }: { children?: ReactNode }) => <>{children}</>;
  const Nothing = () => null;
  return {
    ContextMenu: Pass,
    ContextMenuTrigger: Pass,
    ContextMenuPortal: Pass,
    ContextMenuGroup: Pass,
    ContextMenuContent: Nothing,
    ContextMenuLabel: Nothing,
    ContextMenuSeparator: Nothing,
    ContextMenuItem: Nothing,
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { IPAMPage } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

const block = (id: string, space: string, network: string) => ({
  id,
  space_id: space,
  parent_block_id: null,
  network,
  name: "",
  utilization_percent: 0,
  total_ips: 1024,
  allocated_ips: 0,
});
const subnet = (
  id: string,
  space: string,
  blockId: string,
  network: string,
  name: string,
) => ({
  id,
  space_id: space,
  block_id: blockId,
  network,
  name,
  status: "active",
  utilization_percent: 0,
  total_ips: 254,
  allocated_ips: 0,
});

const spaces = [
  { id: "sp1", name: "first-space" },
  { id: "sp2", name: "second-space" },
];
const blocks = [
  block("b1", "sp1", "10.0.0.0/22"),
  block("b2", "sp1", "10.0.4.0/22"),
  block("b3", "sp2", "10.9.0.0/22"),
];
const subnets = [
  subnet("s1", "sp1", "b1", "10.0.0.0/24", "alpha"),
  subnet("s2", "sp1", "b1", "10.0.1.0/24", "beta"),
  subnet("s3", "sp1", "b2", "10.0.4.0/24", "gamma"),
  subnet("s4", "sp2", "b3", "10.9.0.0/24", "delta"),
];

function mount(rows: { current: typeof subnets }) {
  const inSpace = <T extends { space_id: string }>(list: T[], id?: string) =>
    Promise.resolve(id ? list.filter((x) => x.space_id === id) : list);
  answers.authApi = {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  };
  answers.ipamApi = {
    listSpaces: () => Promise.resolve(spaces),
    listBlocks: (id) => inSpace(blocks, id as string | undefined),
    listSubnets: (q) =>
      inSpace(rows.current, (q as { space_id?: string })?.space_id),
  };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <IPAMPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return qc;
}

const openBlock = async (cidr: string) => {
  const row = await screen.findByRole("treeitem", { name: cidr });
  fireEvent.click(
    within(row).getByRole("button", { name: new RegExp(`^${cidr}`) }),
  );
};
// The tree is drawn before the panel, so its row is the first match.
const openSpace = async (name: string) =>
  fireEvent.click((await screen.findAllByText(name))[0]);
const box = (cidr: string) =>
  screen.findByRole("checkbox", { name: `Select ${cidr}` });
const ticked = () =>
  screen
    .queryAllByRole("checkbox")
    .filter((c) => (c as HTMLInputElement).checked);
const bulkActions = () =>
  screen.queryAllByRole("button", { name: /^(Delete|Bulk Edit) \(|^Merge/ });
const typeName = (value: string) => {
  fireEvent.click(screen.getByTitle("Filter by Name"));
  // Network, then Name.
  fireEvent.change(screen.getAllByPlaceholderText("Filter…")[1], {
    target: { value },
  });
};

async function tickTwo() {
  fireEvent.click(await box("10.0.0.0/24"));
  fireEvent.click(await box("10.0.1.0/24"));
  await screen.findByRole("button", { name: /^Delete \(2\)/ });
}

describe("another IP block opens fresh (#6622)", () => {
  it("has nothing ticked and no selection action", async () => {
    mount({ current: subnets });
    await openBlock("10.0.0.0/22");
    await tickTwo();
    await openBlock("10.0.4.0/22");
    await box("10.0.4.0/24");
    expect(ticked()).toHaveLength(0);
    expect(bulkActions()).toHaveLength(0);
  });

  it("has no filter from the one before", async () => {
    mount({ current: subnets });
    await openBlock("10.0.0.0/22");
    await box("10.0.0.0/24");
    typeName("alpha");
    await openBlock("10.0.4.0/22");
    await box("10.0.4.0/24");
    expect(screen.queryByPlaceholderText("Filter…")).toBeNull();
  });
});

describe("another IP space opens fresh (#6622)", () => {
  it("has nothing ticked and no selection action", async () => {
    mount({ current: subnets });
    await openSpace("first-space");
    await tickTwo();
    await openSpace("second-space");
    await box("10.9.0.0/24");
    expect(ticked()).toHaveLength(0);
    expect(bulkActions()).toHaveLength(0);
  });

  it("has no filter from the one before", async () => {
    mount({ current: subnets });
    await openSpace("first-space");
    await box("10.0.0.0/24");
    typeName("alpha");
    await openSpace("second-space");
    await box("10.9.0.0/24");
    expect(screen.queryByPlaceholderText("Filter…")).toBeNull();
  });
});

describe("the same block or space keeps its ticks (#6622)", () => {
  it.each([
    ["block", () => openBlock("10.0.0.0/22")],
    ["space", () => openSpace("first-space")],
  ])("after a refetch and another click on the %s", async (_kind, open) => {
    const rows = { current: subnets };
    const qc = mount(rows);
    await open();
    await tickTwo();
    rows.current = subnets.map((s) =>
      s.id === "s1" ? { ...s, name: "renamed" } : s,
    );
    await act(() => qc.invalidateQueries({ queryKey: ["subnets"] }));
    await screen.findAllByText("renamed");
    await open();
    await waitFor(async () => {
      expect(((await box("10.0.0.0/24")) as HTMLInputElement).checked).toBe(
        true,
      );
      expect(((await box("10.0.1.0/24")) as HTMLInputElement).checked).toBe(
        true,
      );
    });
    expect(screen.getByRole("button", { name: /^Delete \(2\)/ })).toBeTruthy();
  });
});

describe("the bulk delete dialog names what it deletes (#6622)", () => {
  it.each([
    ["block", () => openBlock("10.0.0.0/22")],
    ["space", () => openSpace("first-space")],
  ])("on a %s", async (_kind, open) => {
    mount({ current: subnets });
    await open();
    await tickTwo();
    fireEvent.click(screen.getByRole("button", { name: /^Delete \(2\)/ }));
    expect(screen.getByRole("dialog").textContent).toContain(
      "Selected: 10.0.0.0/24, 10.0.1.0/24.",
    );
  });

  it("lists the first five and counts the rest", async () => {
    mount({
      current: Array.from({ length: 7 }, (_, i) =>
        subnet(`m${i}`, "sp1", "b1", `10.0.${i}.0/26`, `n${i}`),
      ),
    });
    await openBlock("10.0.0.0/22");
    for (let i = 0; i < 7; i++) fireEvent.click(await box(`10.0.${i}.0/26`));
    fireEvent.click(screen.getByRole("button", { name: /^Delete \(7\)/ }));
    expect(screen.getByRole("dialog").textContent).toContain(
      "Selected: 10.0.0.0/26, 10.0.1.0/26, 10.0.2.0/26, 10.0.3.0/26, 10.0.4.0/26 and 2 more.",
    );
  });
});
