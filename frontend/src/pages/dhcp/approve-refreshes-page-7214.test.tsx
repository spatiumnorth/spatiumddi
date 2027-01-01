/**
 * @vitest-environment jsdom
 *
 * The server's own page drops "pending approval" and Approve as soon as the
 * approval is answered (#7214).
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

// Anything a test does not answer stays pending.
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

const { DHCPPage } = await import("./DHCPPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

describe("approving from the DHCP server's own page (#7214)", () => {
  it("takes the chip and the button away at once", async () => {
    let approved = false;
    const server = () => ({
      id: "k1",
      name: "kea-one",
      driver: "kea",
      server_group_id: null,
      status: "active",
      host: "10.0.0.5",
      port: 67,
      agent_approved: approved,
      is_agentless: false,
    });
    answers.authApi = {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    };
    answers.dhcpApi = {
      listGroups: () => Promise.resolve([]),
      listServers: () => Promise.resolve([server()]),
      getServer: () => Promise.resolve(server()),
      approveServer: () => {
        approved = true;
        return Promise.resolve(server());
      },
    };
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/?server=k1"]}>
          <DHCPPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const approve = await screen.findByRole("button", { name: "Approve" });
    await waitFor(() =>
      expect((approve as HTMLButtonElement).disabled).toBe(false),
    );
    // The page has read the server itself, not only the list.
    await waitFor(() =>
      expect(qc.getQueryData(["dhcp-server", "k1"])).toBeTruthy(),
    );
    fireEvent.click(approve);

    await waitFor(() =>
      expect(screen.queryByText("pending approval")).toBeNull(),
    );
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  });
});
