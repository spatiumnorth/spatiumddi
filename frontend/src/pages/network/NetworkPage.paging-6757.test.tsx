/**
 * @vitest-environment jsdom
 *
 * Network Discovery counts every device and leads to all of them (#6757).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const list = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    networkApi: { ...actual.networkApi, listDevices: list },
    authApi: {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
  };
});

import { allNetworkDevices } from "@/lib/allNetworkDevices";
import { NetworkPage } from "./NetworkPage";

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const device = (i: number) => ({
  id: `d${i}`,
  name: `sw-${i}`,
  hostname: "sw.example.com",
  ip_address: "192.0.2.1",
  device_type: "switch",
  snmp_version: "v2c",
  is_active: false,
  last_poll_status: "pending",
  tags: {},
});

const answer = ({ page, page_size }: { page: number; page_size: number }) => {
  const total = 1105;
  const start = (page - 1) * page_size;
  return Promise.resolve({
    total,
    page,
    page_size,
    items: Array.from(
      { length: Math.max(0, Math.min(page_size, total - start)) },
      (_, i) => device(start + i),
    ),
  });
};

describe("more than one page of devices (#6757)", () => {
  it("says the total and reads the next page", async () => {
    list.mockImplementation(answer);
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <NetworkPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("1105 devices")).toBeTruthy();
    await userEvent.click(screen.getAllByRole("button", { name: "Next" })[0]);
    await waitFor(() => expect(screen.getByText("sw-100")).toBeTruthy());
  });

  it("reads every page for the export and the pickers", async () => {
    list.mockImplementation(answer);
    expect(await allNetworkDevices()).toHaveLength(1105);
    expect(list).toHaveBeenCalledTimes(3);
  });
});
