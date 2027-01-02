/**
 * @vitest-environment jsdom
 *
 * A person who may read single blocks gets those and no others (#3039). One that
 * is inside a block they may not read stands at the top, in the tree and in the
 * table of the space. It was in neither (#7324).
 */

import { afterEach, expect, it, vi } from "vitest";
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

const block = (id: string, parent: string | null, network: string) => ({
  id,
  space_id: "sp1",
  parent_block_id: parent,
  network,
  name: "core",
  utilization_percent: 0,
  total_ips: 1024,
  allocated_ips: 0,
});
const subnet = (id: string, blockId: string, network: string) => ({
  id,
  space_id: "sp1",
  block_id: blockId,
  network,
  name: "lan",
  status: "active",
  utilization_percent: 0,
  total_ips: 254,
  allocated_ips: 0,
});

type Block = ReturnType<typeof block>;

function mount(blocks: Block[], subnets: ReturnType<typeof subnet>[] = []) {
  answers.authApi = {
    myPermissions: () =>
      Promise.resolve({
        is_superadmin: false,
        grants: [
          { action: "read", resource_type: "ip_space", resource_id: null },
          { action: "read", resource_type: "subnet", resource_id: null },
          ...blocks.map((b) => ({
            action: "read",
            resource_type: "ip_block",
            resource_id: b.id,
          })),
        ],
      }),
  };
  answers.ipamApi = {
    listSpaces: () => Promise.resolve([{ id: "sp1", name: "first-space" }]),
    listBlocks: () => Promise.resolve(blocks),
    listSubnets: () => Promise.resolve(subnets),
  };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <IPAMPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

// The tree is drawn before the panel, so its row is the first match.
const openSpace = async () =>
  fireEvent.click((await screen.findAllByText("first-space"))[0]);

/** Each row of the tree, with the row that it is in. */
const inTree = async () => {
  const tree = await screen.findByRole("tree", { name: /^first-space/ });
  const rows = await within(tree).findAllByRole("treeitem");
  return Object.fromEntries(
    rows.map((row) => [
      row.getAttribute("aria-label"),
      row.parentElement
        ?.closest("[role=treeitem]")
        ?.getAttribute("aria-label") ?? null,
    ]),
  );
};

it.each([
  [
    "its parent is missing",
    [
      block("b1", "missing", "10.20.0.0/16"),
      block("b2", null, "172.20.0.0/16"),
    ],
    { "10.20.0.0/16": null, "172.20.0.0/16": null },
  ],
  [
    "its parent is there",
    [block("b1", null, "10.0.0.0/8"), block("b2", "b1", "10.20.0.0/16")],
    { "10.0.0.0/8": null, "10.20.0.0/16": "10.0.0.0/8" },
  ],
  [
    "only the block between it and another one is missing",
    [block("b1", null, "10.0.0.0/8"), block("b2", "missing", "10.20.8.0/21")],
    { "10.0.0.0/8": null, "10.20.8.0/21": null },
  ],
])("draws a block when %s", async (_case, blocks, expected) => {
  mount(blocks);
  await openSpace();
  expect(await inTree()).toEqual(expected);
});

// The first one's parent is missing, and the others are in it.
const blocks = [
  block("b1", "missing", "10.20.0.0/16"),
  block("b2", "b1", "10.20.8.0/21"),
  block("b3", null, "172.20.0.0/16"),
];
const subnets = [subnet("s1", "b2", "10.20.8.0/24")];

it("has it in the table of the space, with what is in it", async () => {
  mount(blocks, subnets);
  await openSpace();
  await screen.findByRole("checkbox", { name: "Select block 172.20.0.0/16" });
  const rows = screen
    .getAllByRole("row")
    .flatMap((row) => row.textContent?.match(/[\d.]+\/\d+/)?.[0] ?? []);
  expect(rows).toEqual([
    "10.20.0.0/16",
    "10.20.8.0/21",
    "10.20.8.0/24",
    "172.20.0.0/16",
  ]);
});

it("finds it with the filter above the tree", async () => {
  mount(blocks, subnets);
  fireEvent.change(await screen.findByPlaceholderText(/^Filter tree/), {
    target: { value: "10.20.8.0/24" },
  });
  expect(await inTree()).toEqual({
    "10.20.0.0/16": null,
    "10.20.8.0/21": "10.20.0.0/16",
    "10.20.8.0/24": "10.20.8.0/21",
  });
});
