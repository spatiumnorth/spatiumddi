/**
 * @vitest-environment jsdom
 *
 * #5833 - Edit Subnet's "Network / Broadcast records" box is disabled for a
 * multicast subnet with none, and an ordinary save never sends
 * manage_auto_addresses for it.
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
import type { ReactNode } from "react";
import type { Subnet } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
/** Per API object, the calls a test answers. Anything else stays pending. */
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

const { EditSubnetModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

/** A spy that resolves with ``value`` and records what it was sent. */
function sink(value: unknown = {}) {
  return vi.fn((..._args: unknown[]) => Promise.resolve(value));
}

function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

async function press(name: string) {
  const button = screen.getByRole("button", { name }) as HTMLButtonElement;
  await waitFor(() => expect(button.disabled).toBe(false));
  fireEvent.click(button);
}

const subnet = {
  id: "sub-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "239.1.0.0/24",
  kind: "multicast",
  name: "named",
  description: "",
  vlan_id: null,
  vxlan_id: null,
  gateway: null,
  status: "active",
  tags: {},
  custom_fields: {},
  utilization_percent: 0,
  allocated_ips: 0,
  total_ips: 254,
} as unknown as Subnet;

describe("multicast Edit Subnet takes no boundary rows (#5833)", () => {
  it("disables the box and saves a rename without manage_auto_addresses", async () => {
    const updateSubnet = sink(subnet);
    answer("ipamApi", "updateSubnet", updateSubnet);
    answer("ipamApi", "getSubnet", () => Promise.resolve(subnet));
    answer("ipamApi", "listAddresses", () => Promise.resolve([]));
    open(<EditSubnetModal subnet={subnet} onClose={() => {}} />);
    const box = (await screen.findByRole("checkbox", {
      name: /Network \/ Broadcast records/,
    })) as HTMLInputElement;
    await waitFor(() => expect(box.disabled).toBe(true));
    expect(box.checked).toBe(false);
    fireEvent.change(await screen.findByDisplayValue("named"), {
      target: { value: "renamed" },
    });
    await press("Save");
    await waitFor(() => expect(updateSubnet).toHaveBeenCalledTimes(1));
    expect(updateSubnet.mock.calls[0][1]).toEqual({ name: "renamed" });
  });
});
