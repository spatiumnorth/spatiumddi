/**
 * @vitest-environment jsdom
 *
 * A device's Interfaces / ARP / FDB / Neighbours tabs say their read failed
 * instead of drawing a device that has none (#5654). The Neighbours tab keeps
 * its "enable LLDP" advice for a device that answered with no neighbours.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";

const failing = vi.hoisted(() => ({ on: true }));

vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true }),
  permissionGate: () => ({}),
}));

vi.mock("@/lib/api", async (importOriginal) => {
  const orig = await importOriginal<typeof import("@/lib/api")>();
  const read = async () => {
    if (failing.on) throw new Error("Network Error");
    return { items: [], total: 0, page: 1, page_size: 50 };
  };
  return {
    ...orig,
    networkApi: {
      ...orig.networkApi,
      getDevice: async () => ({
        id: "d1",
        name: "sw1",
        device_type: "switch",
        hostname: "sw1.example.test",
        ip_address: "192.0.2.205",
        snmp_version: "v2c",
        is_active: false,
        vendor: null,
        sys_name: null,
        last_poll_at: null,
        last_poll_status: null,
        sys_uptime_seconds: null,
      }),
      listInterfaces: read,
      listArp: read,
      listFdb: read,
      listNeighbours: read,
    },
  };
});

const { DeviceDetailView } = await import("./DeviceDetailView");

afterEach(() => {
  cleanup();
  failing.on = true;
});

async function openTab(name: RegExp) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/network/devices/d1"]}>
        <Routes>
          <Route path="/network/devices/:id" element={<DeviceDetailView />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByRole("tab", { name }));
}

describe("device tabs, a failed read (#5654)", () => {
  it.each([
    [/Interfaces/, /No interfaces yet/, /0 total/, "the interfaces"],
    [/ARP/, /No ARP entries/, /0 total/, "the ARP entries"],
    [/FDB/, /No FDB entries/, /0 total/, "the FDB entries"],
    [/Neighbours/, /No neighbours\./, /0 neighbours/, "the neighbours"],
  ])("%s says the read failed", async (tab, empty, count, what) => {
    await openTab(tab);
    expect(
      await screen.findByText(new RegExp(`Couldn't load ${what}`)),
    ).toBeTruthy();
    expect(screen.queryByText(empty)).toBeNull();
    expect(screen.queryByText(count)).toBeNull();
    expect(screen.queryByText(/No neighbours seen/)).toBeNull();
  });

  it("Neighbours keeps its LLDP advice for a device that answered with none", async () => {
    failing.on = false;
    await openTab(/Neighbours/);
    expect(await screen.findByText(/No neighbours seen/)).toBeTruthy();
    expect(screen.getByText("No neighbours.")).toBeTruthy();
  });
});
