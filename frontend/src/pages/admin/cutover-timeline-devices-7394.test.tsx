// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";

import { cutoverApi } from "@/lib/api";

import { TimelineModal } from "./CutoverPage";

it("lists the devices of a way back in the timeline (#7394)", async () => {
  const event = {
    item_id: "i1",
    at: "2026-12-31T22:00:00Z",
    kind: "rollback",
    user_display_name: "Admin",
  };
  vi.spyOn(cutoverApi, "listEvents").mockResolvedValue([
    {
      ...event,
      id: "e2",
      summary: "Way back of DHCP scope 198.51.100.0: 1 device(s) to check",
      detail: {
        clients_to_check: [
          {
            ip_address: "198.51.100.102",
            mac_address: "aa:bb:cc:00:00:02",
            hostname: "newcomer",
          },
        ],
      },
    },
    { ...event, id: "e1", summary: "Plan created", detail: null },
  ]);
  render(
    <QueryClientProvider client={new QueryClient()}>
      <TimelineModal planId="p1" canQuery onClose={() => {}} />
    </QueryClientProvider>,
  );
  const row = await screen.findByText(/198\.51\.100\.102/);
  expect(row.textContent).toBe("198.51.100.102 · aa:bb:cc:00:00:02 · newcomer");
  expect(screen.getAllByText(/Devices to check/)).toHaveLength(1);
});
