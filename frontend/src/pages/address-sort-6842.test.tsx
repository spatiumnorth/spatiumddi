/**
 * @vitest-environment jsdom
 *
 * The DHCP pools tab and the Looking Glass routes sort addresses by their
 * value, not as text (#6842).
 */
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const prefixes = ["10.20.0.0/16", "192.0.2.0/24", "8.8.8.0/24"];
const starts = ["2001:db8::1000", "2001:db8::200", "2001:db8::3000"];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const answers: Record<string, unknown> = {
    "lookingGlassApi.searchRoutes": {
      total: prefixes.length,
      items: prefixes.map((prefix, i) => ({
        id: String(i),
        prefix,
        communities: [],
        as_path: [],
        large_communities: [],
        extended_communities: [],
      })),
    },
    "dhcpApi.listScopesByGroup": [{ id: "sc", name: "v6", subnet_id: "sn" }],
    "dhcpApi.listPools": starts.map((start_ip, i) => ({
      id: String(i),
      name: `pool ${i}`,
      start_ip,
      end_ip: start_ip,
      pool_type: "dynamic",
    })),
  };
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) => {
              if (typeof method === "symbol") return undefined;
              const k = `${name}.${method}`;
              return () =>
                k in answers
                  ? Promise.resolve(answers[k])
                  : new Promise(() => {});
            },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { RoutesTab } = await import("./network/looking-glass/RoutesTab");
const { ServerPoolsOrStaticsTab } = await import("./dhcp/DHCPPage");

afterEach(cleanup);

function show(ui: React.ReactNode) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const order = (values: string[]) => {
  const text = document.body.textContent ?? "";
  return [...values].sort((a, b) => text.indexOf(a) - text.indexOf(b));
};

describe("address columns sort by value (#6842)", () => {
  it("DHCP pools, ascending by start", async () => {
    show(<ServerPoolsOrStaticsTab groupId="g" kind="pools" />);
    await screen.findAllByText(starts[0], { exact: false });
    expect(order(starts)).toEqual([starts[1], starts[0], starts[2]]);
  });

  it("Looking Glass routes, ascending by prefix", async () => {
    show(<RoutesTab />);
    await screen.findByText(prefixes[0]);
    fireEvent.click(screen.getByRole("button", { name: /^Prefix/ }));
    expect(order(prefixes)).toEqual([
      "8.8.8.0/24",
      "10.20.0.0/16",
      "192.0.2.0/24",
    ]);
  });
});
