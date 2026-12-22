/**
 * @vitest-environment jsdom
 *
 * #3298: per-service blocking modal — the feed switch is off by default,
 * services are grouped by category, and Save sends the picked ids.
 */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

const services = vi.fn();
const setSelection = vi.fn();
const getSelection = vi.fn();
const setFeed = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsBlocklistApi: {
      ...actual.dnsBlocklistApi,
      list: () =>
        Promise.resolve([{ id: "l1", name: "kids", source_type: "manual" }]),
    },
    dnsContentFilterApi: {
      services: (...a: unknown[]) => services(...a),
      setSelection: (...a: unknown[]) => setSelection(...a),
      getSelection: (...a: unknown[]) => getSelection(...a),
      setFeed: (...a: unknown[]) => setFeed(...a),
      refresh: vi.fn(),
    },
  };
});

import { ContentFilterModal } from "./ContentFilterModal";

const feed = (over = {}) => ({
  enabled: true,
  service_count: 2,
  fetched_at: "2026-01-01T00:00:00Z",
  last_attempt_at: null,
  last_status: "success",
  last_error: null,
  ...over,
});

const svc = [
  {
    id: "gamez",
    name: "Gamez",
    group: "gaming",
    domain_count: 1,
    skipped_rules: 0,
  },
  {
    id: "videoco",
    name: "VideoCo",
    group: "streaming",
    domain_count: 2,
    skipped_rules: 1,
  },
];

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function open() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <ContentFilterModal onClose={() => {}} />
    </QueryClientProvider>,
  );
}

describe("content filter modal (#3298)", () => {
  it("groups services by category and saves the picked ids", async () => {
    services.mockResolvedValue({ feed: feed(), services: svc });
    getSelection.mockResolvedValue([]);
    setSelection.mockResolvedValue({});
    open();
    await screen.findByText("Gaming");
    expect(screen.getByText("Streaming")).toBeTruthy();
    await userEvent.selectOptions(screen.getByRole("combobox"), "l1");
    await userEvent.click(screen.getByLabelText("VideoCo"));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(setSelection).toHaveBeenCalledWith("l1", ["videoco"]),
    );
  });

  it("shows the opt-in switch off and an empty catalogue hint", async () => {
    services.mockResolvedValue({
      feed: feed({ enabled: false, service_count: 0, fetched_at: null }),
      services: [],
    });
    setFeed.mockResolvedValue(feed());
    open();
    const sw = await screen.findByRole("checkbox", {
      name: /Download the service catalogue/,
    });
    expect((sw as HTMLInputElement).checked).toBe(false);
    await screen.findByText(/No services yet/);
    await userEvent.click(sw);
    await waitFor(() => expect(setFeed.mock.calls[0][0]).toBe(true));
  });

  it("surfaces a failed refresh and says the entries are kept", async () => {
    services.mockResolvedValue({
      feed: feed({
        last_status: "error",
        last_error: "Fetch failed: timed out",
      }),
      services: svc,
    });
    open();
    await screen.findByText(/Fetch failed: timed out/);
    expect(screen.getByText(/all entries are kept/)).toBeTruthy();
  });
});
