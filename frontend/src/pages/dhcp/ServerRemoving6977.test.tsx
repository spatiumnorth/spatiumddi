/**
 * @vitest-environment jsdom
 *
 * A deleted DHCP server is in no group any more while a worker takes its leases
 * and log lines out. It stays listed where it was, as "Removing…" (#6977).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { deleteServerDescription } from "./serverDeleteCopy";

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

const { DHCPPage } = await import("./DHCPPage");

const kea = (id: string, more: object) => ({
  id,
  name: "kea1",
  driver: "kea",
  server_group_id: null,
  status: "active",
  ...more,
});
const removing = (id: string, group: string | null, name = "kea1") =>
  kea(id, { name, removing: true, removing_group_id: group });

let servers: object[] = [];

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  answers.dhcpApi = {
    listGroups: () => Promise.resolve([{ id: "g1", name: "Lab" }]),
    listServers: () => Promise.resolve(servers),
  };
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

/** The page with the group open, and its row in the tree. */
async function openPage() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={["/dhcp"]}>
        <DHCPPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const group = await screen.findByRole("button", { name: /^Lab/ });
  if (screen.queryByRole("button", { name: "Expand Lab" }))
    fireEvent.click(screen.getByRole("button", { name: "Expand Lab" }));
  return group;
}

describe("A DHCP server that is being removed (#6977)", () => {
  it("stays in the tree under its group, beside the one that took its name", async () => {
    servers = [removing("old", "g1"), kea("new", { server_group_id: "g1" })];
    const group = await openPage();
    const chip = await screen.findByText("Removing…");
    expect(within(chip.parentElement!).getByText("kea1")).toBeTruthy();
    expect(chip.closest("button")).toBeNull();
    expect(screen.getAllByRole("button", { name: "kea1" })).toHaveLength(1);
    expect(group.textContent).toBe("Lab1");
    expect(screen.queryByText("Ungrouped Servers")).toBeNull();
  });

  it("goes from the tree by itself when the worker is done", async () => {
    servers = [removing("old", "g1")];
    const group = await openPage();
    await screen.findByText("Removing…");
    expect(group.textContent).toBe("Lab0");
    expect(screen.queryByText("No servers in this group.")).toBeNull();
    servers = [];
    await act(() => vi.advanceTimersByTimeAsync(3_000));
    expect(screen.queryByText("Removing…")).toBeNull();
    expect(screen.getByText("No servers in this group.")).toBeTruthy();
  });

  it("is still found when its group is gone, or when it had none", async () => {
    servers = [removing("a", "deleted", "kea1"), removing("b", null, "kea2")];
    await openPage();
    const heading = await screen.findByText("Ungrouped Servers");
    const list = within(heading.parentElement!);
    expect(list.getAllByText("Removing…")).toHaveLength(2);
    expect(list.getByText("kea1")).toBeTruthy();
    expect(list.getByText("kea2")).toBeTruthy();
  });

  it("is announced by the delete dialog", () => {
    const said = deleteServerDescription("kea1");
    expect(said).toMatch(/listed as “Removing…” until that is done/);
    expect(said).toMatch(/activity log is kept/);
  });
});
