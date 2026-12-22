/**
 * @vitest-environment jsdom
 *
 * Bulk edit says which addresses' DNS could not follow the edit, and keeps
 * that on screen until the dialog is closed (#6090).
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
import { MemoryRouter } from "react-router-dom";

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
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { BulkEditAddressesModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  for (const name of Object.keys(answers)) delete answers[name];
});

function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

describe("Bulk edit DNS warnings (#6090)", () => {
  it("shows them, counts the rest and waits to be closed", async () => {
    answer("customFieldsApi", "list", () => Promise.resolve([]));
    answer("ipamApi", "getEffectiveSubnetDns", () =>
      Promise.resolve({
        dns_group_ids: [],
        dns_zone_id: null,
        dns_additional_zone_ids: [],
      }),
    );
    const warnings = [1, 2, 3, 4, 5, 6].map(
      (n) => `10.0.0.${n}: held holds a CNAME.`,
    );
    answer("ipamApi", "bulkEditAddresses", () =>
      Promise.resolve({ updated_count: 6, skipped: [], warnings }),
    );
    const onDone = vi.fn();
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <BulkEditAddressesModal
            ipIds={["i1", "i2"]}
            subnetId="s1"
            onClose={() => {}}
            onDone={onDone}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByLabelText("Description"));
    fireEvent.change(screen.getByPlaceholderText(/description/i), {
      target: { value: "x" },
    });
    const apply = screen.getByRole("button", { name: "Apply to all" });
    await waitFor(() =>
      expect((apply as HTMLButtonElement).disabled).toBe(false),
    );
    vi.useFakeTimers({ shouldAdvanceTime: true });
    fireEvent.click(apply);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("6 updated.");
    expect(alert.textContent).toContain("10.0.0.5: held holds a CNAME.");
    expect(alert.textContent).not.toContain("10.0.0.6");
    expect(alert.textContent).toContain("And 1 more address;");
    vi.advanceTimersByTime(60_000);
    expect(onDone).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(onDone).toHaveBeenCalled();
  });
});
