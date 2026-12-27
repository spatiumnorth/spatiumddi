/**
 * @vitest-environment jsdom
 *
 * A block deleted from the tree (its Delete, its Edit, or a block above it)
 * does not stay open (#6634).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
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
  const Menu = ({ children }: { children?: ReactNode }) => (
    <div data-menu>{children}</div>
  );
  return {
    ContextMenu: Menu,
    ContextMenuTrigger: Pass,
    ContextMenuPortal: Pass,
    ContextMenuGroup: Pass,
    ContextMenuContent: Pass,
    ContextMenuLabel: Nothing,
    ContextMenuSeparator: Nothing,
    ContextMenuItem: ({
      children,
      onSelect,
    }: {
      children?: ReactNode;
      onSelect?: () => void;
    }) => <button onClick={onSelect}>{children}</button>,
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
  parent_block_id: null as string | null,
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

function mount(rows: { current: typeof subnets }, held = blocks) {
  const inSpace = <T extends { space_id: string }>(list: T[], id?: string) =>
    Promise.resolve(id ? list.filter((x) => x.space_id === id) : list);
  answers.authApi = {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  };
  answers.ipamApi = {
    listSpaces: () => Promise.resolve(spaces),
    deleteBlock: () => Promise.resolve(undefined),
    getBlock: (id) => Promise.resolve(held.find((b) => b.id === id)),
    listBlocks: (id) => inSpace(held, id as string | undefined),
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
const nested = [
  ...blocks,
  { ...block("c1", "sp1", "10.0.2.0/24"), parent_block_id: "b1" },
];

// The tree row's own menu is the first one inside its treeitem.
const menuItem = async (cidr: string, name: RegExp) => {
  const row = await screen.findByRole("treeitem", { name: cidr });
  return within(row.querySelector("[data-menu]") as HTMLElement).getByRole(
    "button",
    {
      name,
    },
  );
};

const pageOpen = () =>
  screen.queryByRole("button", { name: /^Add child block/ }) !== null;

const confirmDelete = async () => {
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Continue" }));
  const step2 = screen.getByRole("dialog");
  fireEvent.click(within(step2).getByRole("checkbox"));
  fireEvent.click(within(step2).getByRole("button", { name: /Move to Trash/ }));
};

describe.each([
  ["its Delete", "10.0.0.0/22", "10.0.0.0/22"],
  ["a Delete above it", "10.0.0.0/22", "10.0.2.0/24"],
])("a block deleted from the tree (%s) (#6634)", (_how, victim, open) => {
  it("closes the page", async () => {
    mount({ current: subnets }, nested);
    await openBlock(open);
    await waitFor(() => expect(pageOpen()).toBe(true));
    fireEvent.click(await menuItem(victim, /^Delete/));
    await confirmDelete();
    await waitFor(() => expect(pageOpen()).toBe(false));
  });
});

describe("a block deleted from the tree's Edit dialog (#6634)", () => {
  it("closes the page", async () => {
    mount({ current: subnets });
    await openBlock("10.0.0.0/22");
    await waitFor(() => expect(pageOpen()).toBe(true));
    fireEvent.click(await menuItem("10.0.0.0/22", /^Edit/));
    fireEvent.click(await screen.findByRole("tab", { name: "Danger zone" }));
    fireEvent.click(screen.getByRole("button", { name: /^Delete this block/ }));
    await confirmDelete();
    await waitFor(() => expect(pageOpen()).toBe(false));
  });
});

describe("a subnet's page inside a block deleted from the tree (#6634)", () => {
  it("closes too", async () => {
    mount({ current: subnets });
    await openBlock("10.0.0.0/22");
    const row = await screen.findByRole("treeitem", {
      name: /10\.0\.0\.0\/24/,
    });
    fireEvent.click(within(row).getByText("10.0.0.0/24"));
    const subnetPage = () =>
      screen.queryAllByRole("tab", { name: /IP Addresses/ }).length;
    await waitFor(() => expect(subnetPage()).toBeGreaterThan(0));
    fireEvent.click(await menuItem("10.0.0.0/22", /^Delete/));
    await confirmDelete();
    await waitFor(() => expect(subnetPage()).toBe(0));
  });
});

describe("deleting another block (#6634)", () => {
  it("leaves the open page alone", async () => {
    mount({ current: subnets });
    await openBlock("10.0.0.0/22");
    await waitFor(() => expect(pageOpen()).toBe(true));
    fireEvent.click(await menuItem("10.0.4.0/22", /^Delete/));
    await confirmDelete();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(pageOpen()).toBe(true);
  });
});
