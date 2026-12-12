/**
 * @vitest-environment jsdom
 *
 * The zone's Transfers tab (#4495): who transferred the zone and who asked
 * and was refused, from the servers' own logs.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type {
  DNSServerGroup,
  DNSZone,
  ZoneTransferEntry,
  ZoneTransferList,
} from "@/lib/api";

const calls: Array<Record<string, unknown>> = [];
let rows: ZoneTransferEntry[] = [];
let total = 0;
let fail: Error | null = null;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      getZoneTransfers: (
        _g: string,
        _z: string,
        params: Record<string, unknown>,
      ): Promise<ZoneTransferList> => {
        calls.push(params);
        if (fail) return Promise.reject(fail);
        return Promise.resolve({
          items: rows,
          total,
          limit: 50,
          offset: Number(params.offset ?? 0),
        });
      },
    },
  };
});

const { TransfersView } = await import("./TransfersView");

afterEach(() => {
  cleanup();
  calls.length = 0;
  fail = null;
});

function entry(over: Partial<ZoneTransferEntry>): ZoneTransferEntry {
  return {
    id: 1,
    ts: "2026-12-10T12:00:00Z",
    server_id: "s1",
    server_name: "ns1",
    zone_name: "example.com.",
    view: null,
    client_ip: "192.0.2.5",
    client_port: 4000,
    transfer_type: "AXFR",
    result: "completed",
    tsig_key: null,
    serial: 7,
    bytes_sent: 2048,
    ...over,
  };
}

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <TransfersView
        group={{ id: "g1" } as DNSServerGroup}
        zone={{ id: "z1" } as DNSZone}
      />
    </QueryClientProvider>,
  );
}

describe("TransfersView", () => {
  it("lists each transfer with its client, outcome and key", async () => {
    rows = [
      entry({
        id: 2,
        result: "refused",
        client_ip: "203.0.113.9",
        bytes_sent: null,
        serial: null,
      }),
      entry({ id: 1, tsig_key: "xfer-key" }),
    ];
    total = 2;
    show();
    expect(await screen.findByText("203.0.113.9")).toBeTruthy();
    expect(screen.getByText("Refused", { selector: "span" })).toBeTruthy();
    expect(screen.getByText("Completed", { selector: "span" })).toBeTruthy();
    expect(screen.getByText("xfer-key")).toBeTruthy();
    expect(screen.getByText("2.0 KiB", { selector: "td" })).toBeTruthy();
    expect(screen.getByText(/1–2 of 2/)).toBeTruthy();
  });

  it("says so when nothing was logged, rather than showing an empty table", async () => {
    rows = [];
    total = 0;
    show();
    expect(
      await screen.findByText(/No zone transfers were logged/),
    ).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("refetches with the chosen outcome and from the first page", async () => {
    rows = [entry({})];
    total = 1;
    show();
    await screen.findByText("192.0.2.5");
    fireEvent.change(screen.getByLabelText("Filter by outcome"), {
      target: { value: "refused" },
    });
    await screen.findByText("192.0.2.5");
    expect(calls.at(-1)).toMatchObject({ result: "refused", offset: 0 });
  });

  it("pages with Older and Newer", async () => {
    rows = [entry({})];
    total = 120;
    show();
    await screen.findByText("192.0.2.5");
    expect((screen.getByText("Newer") as HTMLButtonElement).disabled).toBe(
      true,
    );
    fireEvent.click(screen.getByText("Older"));
    await screen.findByText(/51–51 of 120/);
    expect(calls.at(-1)).toMatchObject({ offset: 50 });
  });

  it("shows the refusal instead of an empty list", async () => {
    fail = new Error("Permission denied");
    show();
    expect((await screen.findByRole("alert")).textContent).toContain(
      "Permission denied",
    );
  });
});
