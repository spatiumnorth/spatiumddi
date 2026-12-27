/**
 * @vitest-environment jsdom
 *
 * A column filter that matches no row of a block's or an IP space's table
 * keeps the table, so the text can be corrected or cleared (#6635).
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
  name: "core",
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
// The tree is drawn before the panel, so its row is the first match.
const openSpace = async (name: string) =>
  fireEvent.click((await screen.findAllByText(name))[0]);
const box = (cidr: string) =>
  screen.findByRole("checkbox", { name: `Select ${cidr}` });
const nameBox = () => screen.getAllByPlaceholderText("Filter…")[1];
const typeName = (value: string) =>
  fireEvent.change(nameBox(), { target: { value } });

describe.each([
  ["block", () => openBlock("10.0.0.0/22")],
  ["space", () => openSpace("first-space")],
])("a filter that matches no row of a %s's table (#6635)", (_kind, open) => {
  const start = async () => {
    mount({ current: subnets });
    await open();
    await box("10.0.0.0/24");
    fireEvent.click(screen.getByTitle("Filter by Name"));
    typeName("alpx");
  };

  it("keeps the box and says nothing matches", async () => {
    await start();
    expect((nameBox() as HTMLInputElement).value).toBe("alpx");
    expect(
      screen.getByText("No results match the active filters."),
    ).toBeTruthy();
    expect(screen.queryByText(/in this space yet/)).toBeNull();
    typeName("alp");
    await box("10.0.0.0/24");
  });

  it("can be cleared", async () => {
    await start();
    fireEvent.click(screen.getByTitle("Clear all filters"));
    await box("10.0.1.0/24");
  });
});

describe("an empty one still says it is empty (#6635)", () => {
  it("on a space", async () => {
    mount({ current: [] }, []);
    await openSpace("first-space");
    await screen.findByText("No blocks or subnets in this space yet.");
  });
});
