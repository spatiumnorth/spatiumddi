/**
 * @vitest-environment jsdom
 *
 * The group page's tab strip is named "Group sections" and the server
 * page's "Server sections" (#5810).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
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

const answerDhcp = () => {
  answers.dhcpApi = {
    listGroups: () =>
      Promise.resolve([{ id: "g1", name: "KeaGroup", kea_member_count: 1 }]),
    listServers: () =>
      Promise.resolve([
        {
          id: "k1",
          name: "kea-one",
          driver: "kea",
          server_group_id: "g1",
          status: "active",
        },
      ]),
  };
};

const open = (query: string) =>
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={[query]}>
        <DHCPPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );

describe("DHCP tab strip names (#5810)", () => {
  it("names the group page's strip Group sections", async () => {
    answerDhcp();
    open("/?group=g1");
    await screen.findByRole("tablist", { name: "Group sections" });
    expect(
      screen.queryByRole("tablist", { name: "Server sections" }),
    ).toBeNull();
  });

  it("names the server page's strip Server sections", async () => {
    answerDhcp();
    open("/?server=k1");
    await screen.findByRole("tablist", { name: "Server sections" });
    expect(
      screen.queryByRole("tablist", { name: "Group sections" }),
    ).toBeNull();
  });
});
