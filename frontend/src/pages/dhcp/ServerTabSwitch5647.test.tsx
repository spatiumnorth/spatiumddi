/**
 * @vitest-environment jsdom
 *
 * Picking a Kea server of a Kea-managed group from a server that was on
 * Scopes leaves one current tab (#5647).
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

const { DHCPPage } = await import("./DHCPPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

describe("DHCP server page tab after a sidebar switch (#5647)", () => {
  it("shows Leases as the current tab for a Kea-managed group's server", async () => {
    answers.dhcpApi = {
      listGroups: () =>
        Promise.resolve([
          { id: "g1", name: "KeaGroup", kea_member_count: 1 },
          { id: "g2", name: "Other", kea_member_count: 0 },
        ]),
      listServers: () =>
        Promise.resolve([
          {
            id: "w1",
            name: "win-one",
            driver: "windows_dhcp",
            server_group_id: null,
            status: "active",
          },
          {
            id: "k1",
            name: "kea-one",
            driver: "kea",
            server_group_id: "g1",
            status: "active",
          },
        ]),
    };
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/?server=w1"]}>
          <DHCPPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const scopes = await screen.findByRole("tab", { name: /^Scopes/ });
    expect(scopes.getAttribute("aria-selected")).toBe("true");

    fireEvent.click((await screen.findAllByTitle("Expand"))[0]);
    fireEvent.click(await screen.findByText("kea-one"));

    await waitFor(() => {
      const leases = screen.getByRole("tab", { name: /^Leases/ });
      expect(leases.getAttribute("aria-selected")).toBe("true");
    });
    expect(
      screen
        .getAllByRole("tab")
        .filter((t) => t.getAttribute("aria-selected") === "true"),
    ).toHaveLength(1);
  });
});
