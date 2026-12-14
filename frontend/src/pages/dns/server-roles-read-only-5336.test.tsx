/**
 * @vitest-environment jsdom
 *
 * #5336 — an agent-managed DNS server's roles are reported by its agent, so
 * the edit dialog shows them read-only and never sends them; an agentless
 * server keeps the editable field.
 */
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DNSServer } from "@/lib/api";

const updateServer = vi.fn();
let stored: DNSServer;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    dnsApi: {
      ...actual.dnsApi,
      listGroups: () => Promise.resolve([]),
      listServers: () => Promise.resolve([stored]),
      updateServer: (...a: unknown[]) => updateServer(...a),
    },
  };
});

const { ServerModal } = await import("./DNSPage");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const base = {
  id: "s1",
  group_id: "g1",
  name: "dns1",
  driver: "bind9",
  host: "dns1.example",
  port: 53,
  api_port: null,
  roles: ["authoritative"],
  notes: "",
  is_enabled: true,
  is_primary: true,
  is_agentless: false,
} as unknown as DNSServer;

function ui(server: DNSServer) {
  stored = server;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ServerModal groupId="g1" server={server} onClose={() => {}} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("DNS server roles (#5336)", () => {
  it("agent-managed: shown read-only with a hint, not sent on save", async () => {
    updateServer.mockResolvedValue({ id: "s1" });
    ui(base);
    await screen.findByText("Roles", { selector: "label" });
    expect(
      screen.queryByPlaceholderText("authoritative, recursive"),
    ).toBeNull();
    expect(screen.getByText(/Reported by the server/)).toBeTruthy();
    const notes = screen.getByPlaceholderText("Optional notes");
    fireEvent.change(notes, { target: { value: "x" } });
    fireEvent.submit(notes.closest("form")!);
    await waitFor(() => expect(updateServer).toHaveBeenCalled());
    expect(updateServer.mock.calls[0][2]).not.toHaveProperty("roles");
  });

  it("agentless: roles stay editable and are sent", async () => {
    updateServer.mockResolvedValue({ id: "s1" });
    ui({ ...base, driver: "windows_dns", is_agentless: true, roles: [] });
    const input = await screen.findByPlaceholderText(
      "authoritative, recursive",
    );
    fireEvent.change(input, { target: { value: "authoritative" } });
    fireEvent.submit(input.closest("form")!);
    await waitFor(() => expect(updateServer).toHaveBeenCalled());
    expect(updateServer.mock.calls[0][2].roles).toEqual(["authoritative"]);
  });
});
