/**
 * @vitest-environment jsdom
 *
 * A subnet's address list: the refused inline edit's "Dismiss error" and the
 * failed restore's "Dismiss" remove the alert they sit in; focus goes to a
 * control in the page, not the body (#5320).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { Subnet } from "@/lib/api";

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
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

const { SubnetDetail } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

const STAMP = "2026-01-01T00:00:00Z";
const addr = (id: string, address: string, status: string) => ({
  id,
  subnet_id: "sub-1",
  address,
  status,
  role: null,
  hostname: `h-${id}`,
  fqdn: null,
  description: "",
  mac_address: null,
  tags: {},
  custom_fields: {},
  created_at: STAMP,
  modified_at: STAMP,
});

const subnet = {
  id: "sub-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "10.1.0.0/24",
  name: "lab",
  total_ips: 254,
  allocated_ips: 2,
  utilization_percent: 1,
  dns_group_ids: [],
} as unknown as Subnet;

const refused = (detail: string) => () =>
  Promise.reject({ response: { status: 422, data: { detail } } });

async function open() {
  answer("authApi", "myPermissions", () =>
    Promise.resolve({ is_superadmin: true, grants: [] }),
  );
  answer("dhcpApi", "listScopesBySubnet", () => Promise.resolve([]));
  answer("ipamApi", "listAddresses", () =>
    Promise.resolve([
      addr("a", "10.1.0.5", "allocated"),
      addr("o", "10.1.0.6", "orphan"),
    ]),
  );
  render(
    <main>
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <SubnetDetail subnet={subnet} onSubnetEdited={() => {}} />
        </MemoryRouter>
      </QueryClientProvider>
    </main>,
  );
  await screen.findByText("10.1.0.5");
}

async function dismissKeepsFocus(name: string, text: RegExp) {
  await screen.findByText(text);
  const dismiss = screen.getByRole("button", { name });
  dismiss.focus();
  await userEvent.keyboard("{Enter}");
  await waitFor(() => expect(screen.queryByText(text)).toBeNull());
  expect(document.activeElement).not.toBe(document.body);
  expect(document.activeElement?.closest("main")).not.toBeNull();
}

describe("address list notices (#5320)", () => {
  it("Dismiss error on a refused inline edit keeps focus in the page", async () => {
    await open();
    answer("ipamApi", "updateAddress", refused("mac_address is required"));
    const user = userEvent.setup();
    await user.click(
      screen.getAllByTitle(/^Click to pick a different status/)[0],
    );
    await user.selectOptions(screen.getByLabelText("Status"), "static_dhcp");
    await dismissKeepsFocus("Dismiss error", /mac_address is required/);
  });

  it("Dismiss on a failed restore keeps focus in the page", async () => {
    await open();
    answer("ipamApi", "updateAddress", refused("Restore refused"));
    const user = userEvent.setup();
    await user.click(screen.getByLabelText("Restore (mark as allocated)"));
    await dismissKeepsFocus("Dismiss", /Restore refused/);
  });
});
