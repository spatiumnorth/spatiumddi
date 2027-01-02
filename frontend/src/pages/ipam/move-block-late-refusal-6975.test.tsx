/**
 * @vitest-environment jsdom
 *
 * Move block: a refusal is shown only under the target it was about, however
 * late it answers (#6975).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

// Anything a test does not answer stays pending.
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

vi.mock("@/components/ipam/space-label", () => ({
  spaceOptionLabel: (s: { name: string }) => s.name,
  useTenantNames: () => new Map(),
}));

const { MoveBlockModal } = await import("./MoveBlockModal");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

const REFUSED = "Target space already has a block 10.20.0.0/16";

async function open(moveBlockPreview: Answer) {
  answers.ipamApi = {
    listSpaces: () =>
      Promise.resolve([
        { id: "sp2", name: "taken" },
        { id: "sp3", name: "free" },
      ]),
    listBlocks: () => Promise.resolve([{ id: "p1", network: "10.0.0.0/8" }]),
    moveBlockPreview,
  };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MoveBlockModal
        block={{ id: "b1", space_id: "sp1", network: "10.20.0.0/16" } as never}
        onClose={() => {}}
        onCommitted={() => {}}
      />
    </QueryClientProvider>,
  );
  await screen.findByRole("option", { name: "taken" });
}

const pick = (value: string, index = 0) =>
  fireEvent.change(screen.getAllByRole("combobox")[index], {
    target: { value },
  });
const preview = () =>
  fireEvent.click(screen.getByRole("button", { name: "Preview move" }));
const refusal = {
  response: { status: 409, data: { detail: REFUSED } },
};

describe("Move block refusal (#6975)", () => {
  it("is not shown under a space picked before it answered", async () => {
    let refuse: (() => void) | null = null;
    await open(
      () =>
        new Promise((_resolve, reject) => {
          refuse = () => reject(refusal);
        }),
    );
    pick("sp2");
    preview();
    await waitFor(() => expect(refuse).not.toBeNull());
    pick("sp3");
    await act(async () => refuse!());
    expect(screen.queryByText(REFUSED)).toBeNull();
  });

  it("goes when the target parent changes", async () => {
    await open(() => Promise.reject(refusal));
    pick("sp2");
    preview();
    expect(await screen.findByText(REFUSED)).toBeTruthy();
    await screen.findByRole("option", { name: "10.0.0.0/8" });
    pick("p1", 1);
    expect(screen.queryByText(REFUSED)).toBeNull();
  });
});
