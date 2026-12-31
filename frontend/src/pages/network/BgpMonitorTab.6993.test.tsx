/**
 * @vitest-environment jsdom
 *
 * #6993: a BGP check that RIPEstat did not answer says so, and Stop tracking
 * says what it closes.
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

import type { BGPRefreshResult, BGPTrackedPrefix } from "@/lib/api";

const api = {
  listTrackedPrefixes: vi.fn(),
  listHijacks: vi.fn(),
  refreshBgp: vi.fn(),
};

vi.mock("@/lib/api", async () => ({
  ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")),
  asnsApi: api,
}));

vi.mock("@/hooks/usePermissions", async () => ({
  ...(await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  )),
  usePermissions: () => ({
    can: () => true,
    isSuperadmin: true,
    isLoading: false,
  }),
}));

const { BgpMonitorTab } = await import("@/pages/network/BgpMonitorTab");

const tracked = (
  prefix: string,
  source: BGPTrackedPrefix["source"],
): BGPTrackedPrefix => ({
  id: prefix,
  asn_id: "asn-1",
  prefix,
  expected_origin_asn: 64500,
  source,
  enabled: true,
  allowed_origins: [],
  last_seen_origins: null,
  last_checked_at: null,
  next_check_at: null,
});

const result = (over: Partial<BGPRefreshResult>): BGPRefreshResult => ({
  asn_id: "asn-1",
  asn_number: 64500,
  announced_list_answered: true,
  prefixes_added: 0,
  prefixes_evaluated: 3,
  prefixes_unanswered: 0,
  detections_opened: 0,
  detections_resolved: 0,
  ...over,
});

function show(...prefixes: BGPTrackedPrefix[]) {
  api.listTrackedPrefixes.mockResolvedValue(prefixes);
  api.listHijacks.mockResolvedValue([]);
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <BgpMonitorTab asnId="asn-1" asnKind="public" />
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const check = () =>
  fireEvent.click(screen.getByRole("button", { name: "Check BGP now" }));

describe("Check BGP now (#6993)", () => {
  it("says for how many prefixes RIPEstat did not answer", async () => {
    show(tracked("192.0.2.0/24", "announced"));
    const note = (which: string) =>
      waitFor(() =>
        expect(screen.getByRole("status").textContent).toBe(
          `RIPEstat did not answer for ${which}. What is shown there is from the last check that was answered.`,
        ),
      );
    api.refreshBgp.mockResolvedValue(result({ prefixes_unanswered: 2 }));
    check();
    await note("2 of 3 prefixes");
    api.refreshBgp.mockResolvedValue(
      result({ prefixes_evaluated: 1, prefixes_unanswered: 1 }),
    );
    check();
    await note("1 of 1 prefix");

    // The next check is answered, and the note goes.
    api.refreshBgp.mockResolvedValue(result({}));
    check();
    await waitFor(() => expect(screen.queryByRole("status")).toBeNull());
    expect(api.refreshBgp).toHaveBeenCalledTimes(3);
  });
});

describe("the first check of an ASN (#6994)", () => {
  it("does not say that it announces nothing when nobody answered", async () => {
    show();
    api.refreshBgp.mockResolvedValue(
      result({ announced_list_answered: false, prefixes_evaluated: 0 }),
    );
    await screen.findByText(/No tracked prefixes/);
    expect(screen.queryByRole("status")).toBeNull();
    check();
    expect((await screen.findByRole("status")).textContent).toBe(
      "RIPEstat did not say which prefixes this ASN announces, so some may be missing below.",
    );
  });
});

describe("Stop tracking (#6993)", () => {
  const ask = async (prefix: string) => {
    fireEvent.click(
      await screen.findByRole("button", { name: "Stop tracking" }),
    );
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain(
      `Stop tracking ${prefix}? The watch is deleted, its open detections are closed, and no further hijack alerts fire for it.`,
    );
    return dialog.textContent;
  };
  const again = "the next check tracks it again";

  it("says that a prefix named by a source comes back", async () => {
    show(tracked("192.0.2.0/24", "announced"));
    expect(await ask("192.0.2.0/24")).toContain(again);
  });

  it("does not say it of one added by hand", async () => {
    show(tracked("198.51.100.0/24", "manual"));
    expect(await ask("198.51.100.0/24")).not.toContain(again);
  });
});
