// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DNSSimulation } from "@/lib/api";
import { LiveCompare } from "./LiveCompare";

const state = { module: true, permission: true };
const dig = vi.fn();
const listServers = vi.fn();

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => state.module }),
}));
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ isLoading: false, can: () => state.permission }),
}));
vi.mock("@/lib/api", () => ({
  dnsApi: { listServers: (id: string) => listServers(id) },
  networkToolsApi: { dig: (body: unknown) => dig(body) },
  formatApiError: (e: unknown) => String(e),
}));

const SIM = {
  group_id: "g1",
  client_ip: "10.0.0.9",
  qname: "www.corp.test",
  qtype: "A",
  zone: "corp.test.",
  disposition: "authoritative",
  rcode: "NOERROR",
  answers: ["www.corp.test. 60 IN A 192.0.2.1"],
  partial: false,
  answer_filtered: false,
} as unknown as DNSSimulation;

function show() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <LiveCompare sim={SIM} />
    </QueryClientProvider>,
  );
}

const NOTE = /needs the Network Tools feature and permission/;

describe("LiveCompare (#4726)", () => {
  beforeEach(() => {
    state.module = true;
    state.permission = true;
    listServers.mockResolvedValue([
      { id: "s1", name: "ns1", host: "192.0.2.53", port: 53, is_enabled: true },
    ]);
    dig.mockResolvedValue({
      available: true,
      error: null,
      stderr: "",
      stdout:
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; ANSWER SECTION:\nwww.corp.test. 60 IN A 192.0.2.1\n",
    });
  });
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it.each([
    ["the module is off", { module: false, permission: true }],
    ["the permission is missing", { module: true, permission: false }],
  ])("shows a note and asks nothing when %s", (_label, over) => {
    Object.assign(state, over);
    show();
    expect(screen.getByText(NOTE)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Verify live" })).toBeNull();
    expect(listServers).not.toHaveBeenCalled();
    expect(dig).not.toHaveBeenCalled();
  });

  it("sends the query only when the button is pressed", async () => {
    show();
    await screen.findByRole("option", { name: "ns1" });
    expect(dig).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Verify live" }));
    expect(await screen.findByText("Matches", { exact: false })).toBeTruthy();
    expect(dig).toHaveBeenCalledTimes(1);
    expect(dig).toHaveBeenCalledWith({
      name: "www.corp.test",
      record_type: "A",
      server: "192.0.2.53",
    });
  });
});
