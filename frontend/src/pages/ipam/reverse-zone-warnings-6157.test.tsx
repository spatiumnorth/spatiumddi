/**
 * @vitest-environment jsdom
 *
 * A subnet whose reverse zone the DNS server refused is created, and the
 * operator is told before the dialog goes (#6157).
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

const { CreateSubnetModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

async function create(warnings: string[]) {
  answer("customFieldsApi", "list", async () => []);
  answer("ipamApi", "listBlocks", async () => []);
  answer("ipamApi", "effectiveBlockFields", async () => ({
    custom_fields: {},
  }));
  answer("ipamApi", "createSubnet", async () => ({ id: "s-1", warnings }));
  const onClose = vi.fn();
  const c = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={c}>
      <MemoryRouter>
        <CreateSubnetModal
          spaceId="sp-1"
          defaultBlockId="b-1"
          defaultNetwork="10.5.0.0/24"
          onClose={onClose}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const btn = await screen.findByRole("button", { name: "Create" });
  await waitFor(() => expect((btn as HTMLButtonElement).disabled).toBe(false));
  await userEvent.click(btn);
  return onClose;
}

describe("New Subnet and a reverse zone the server refused (#6157)", () => {
  it("shows why and waits to be closed", async () => {
    const note =
      "Reverse zone 0.5.10.in-addr.arpa. could not be created on the DNS server (dc1: access denied).";
    const onClose = await create([note]);
    expect(await screen.findByText(note)).toBeTruthy();
    expect(onClose).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "OK" }));
    expect(onClose).toHaveBeenCalled();
  });

  it("closes as before when nothing was refused", async () => {
    const onClose = await create([]);
    await waitFor(() => expect(onClose).toHaveBeenCalled());
  });
});
