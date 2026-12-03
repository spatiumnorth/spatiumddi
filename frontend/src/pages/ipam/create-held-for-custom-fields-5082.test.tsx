/**
 * @vitest-environment jsdom
 *
 * New Subnet / New IP Block hold Create until their custom-field reads
 * answer: the request sends the fields' defaults, so an early press stored a
 * default over the value the block chain gives (#5082).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};
function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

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
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { CreateSubnetModal, CreateBlockModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function mount(ui: React.ReactNode) {
  const c = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 30_000 } },
  });
  render(
    <QueryClientProvider client={c}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Create held until custom fields answer (#5082)", () => {
  it("New Subnet", async () => {
    let release!: (v: unknown[]) => void;
    answer(
      "customFieldsApi",
      "list",
      () => new Promise((r) => (release = r as (v: unknown[]) => void)),
    );
    answer("ipamApi", "listBlocks", async () => []);
    answer("ipamApi", "effectiveBlockFields", async () => ({
      custom_fields: {},
    }));
    mount(
      <CreateSubnetModal
        spaceId="sp-1"
        defaultBlockId="b-1"
        defaultNetwork="10.5.0.0/24"
        onClose={() => {}}
      />,
    );
    const btn = await screen.findByRole("button", { name: "Create" });
    expect((btn as HTMLButtonElement).disabled).toBe(true);
    release([]);
    await waitFor(() =>
      expect((btn as HTMLButtonElement).disabled).toBe(false),
    );
  });

  it("New IP Block", async () => {
    let release!: (v: unknown[]) => void;
    answer(
      "customFieldsApi",
      "list",
      () => new Promise((r) => (release = r as (v: unknown[]) => void)),
    );
    answer("ipamApi", "listBlocks", async () => []);
    mount(<CreateBlockModal spaceId="sp-1" onClose={() => {}} />);
    await userEvent.type(
      await screen.findByPlaceholderText(/10\.0\.0\.0\/8/),
      "10.9.0.0/16",
    );
    const btn = screen.getByRole("button", { name: "Create Block" });
    expect((btn as HTMLButtonElement).disabled).toBe(true);
    release([]);
    await waitFor(() =>
      expect((btn as HTMLButtonElement).disabled).toBe(false),
    );
  });
});
