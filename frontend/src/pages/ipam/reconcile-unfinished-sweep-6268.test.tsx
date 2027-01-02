/**
 * @vitest-environment jsdom
 *
 * A subnet's Reconcile report says when the latest sweep did not finish, why,
 * and that Allocated but not seen cannot be relied on; the time shown as the
 * last sweep is the last complete one (#6268).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";
import type { Subnet } from "@/lib/api";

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

// Module ids switched off for the current case; everything else is on.
const modulesOff = new Set<string>();

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: (id: string) => !modulesOff.has(id),
  }),
}));

const { SubnetDetail } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  modulesOff.clear();
  for (const name of Object.keys(answers)) delete answers[name];
});

const STAMP = "2026-10-22T00:00:00Z";

async function mount(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
  await act(async () => {
    await new Promise((r) => setTimeout(r, 80));
  });
}

const SUBNET = {
  id: "sub-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "10.1.0.0/24",
  name: "lab",
  total_ips: 254,
  allocated_ips: 0,
  utilization_percent: 0,
  dns_group_ids: [],
  created_at: STAMP,
  modified_at: STAMP,
} as unknown as Subnet;

async function openReport(report: Record<string, unknown>) {
  answers.authApi = {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  };
  answers.ipamApi = {
    listAddresses: () => Promise.resolve([]),
    getReconciliation: () =>
      Promise.resolve({
        last_discovery_at: STAMP,
        unfinished_sweep: null,
        not_probed: 0,
        counts: {
          in_ipam_not_seen: 0,
          discovered_not_allocated: 0,
          status_mismatch: 0,
        },
        in_ipam_not_seen: [],
        discovered_not_allocated: [],
        status_mismatch: [],
        ...report,
      }),
  };
  await mount(<SubnetDetail subnet={SUBNET} onSubnetEdited={() => {}} />);
  fireEvent.click(screen.getByRole("button", { name: /Tools/ }));
  const item = await screen.findByText("Reconcile (IP discovery)");
  fireEvent.click(item.closest("button") as HTMLButtonElement);
  await screen.findByText(/Allocated but not seen/, { selector: "h4" });
  return document.body.textContent ?? "";
}

const AT = "2026-10-23T10:00:00Z";

describe("Reconcile report of an unfinished sweep", () => {
  it.each([
    ["do_not_probe", "the subnet is marked Do not probe"],
    ["discovery_disabled", "IP discovery was turned off"],
    ["subnet_missing", "the subnet was deleted"],
    ["subnet_resized", "the subnet was resized"],
  ])("says that a sweep was stopped (%s)", async (reason, why) => {
    const text = await openReport({ unfinished_sweep: { at: AT, reason } });

    expect(text).toContain(
      `The last sweep was stopped at ${new Date(AT).toLocaleString()}: ${why}.`,
    );
    expect(text).toContain("Allocated but not seen cannot be relied on");
    expect(text).toContain(
      `Last complete sweep: ${new Date(STAMP).toLocaleString()}`,
    );
  });

  it("says that a killed sweep did not finish", async () => {
    const text = await openReport({
      unfinished_sweep: { at: AT, reason: "interrupted" },
      last_discovery_at: null,
    });

    expect(text).toContain(
      `The sweep started at ${new Date(AT).toLocaleString()} did not finish`,
    );
    expect(text).toContain("no sweep has finished");
    expect(text).toContain("No sweep has finished yet for this subnet.");
  });

  it.each([
    ["too_large", "it is larger than a /20"],
    ["ipv6", "IPv6 subnets cannot be swept"],
  ])("says that the subnet is not swept (%s, #6384)", async (reason, why) => {
    const text = await openReport({
      unfinished_sweep: { at: AT, reason },
      last_discovery_at: null,
    });

    expect(text).toContain(`This subnet is not swept: ${why}.`);
    expect(text).toContain("Allocated but not seen cannot be relied on");
    expect(text).not.toContain("The last sweep was stopped");
  });

  it("only says that a running sweep is running", async () => {
    const text = await openReport({
      unfinished_sweep: { at: AT, reason: "running" },
    });

    expect(text).toContain("A sweep has been running since");
    expect(text).not.toContain("cannot be relied on");
  });

  it("says nothing after a complete sweep", async () => {
    const text = await openReport({});

    expect(text).not.toContain("cannot be relied on");
    expect(text).not.toContain("running since");
  });
});
