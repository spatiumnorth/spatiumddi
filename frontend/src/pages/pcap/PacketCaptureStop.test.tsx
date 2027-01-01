/**
 * @vitest-environment jsdom
 *
 * The Live tab around Stop (#6451): a queued capture can be stopped, and a
 * stopped capture whose file never arrives is still handed to Last result
 * once the wait for it is over.
 */

import { act, cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

const capture: Record<string, unknown> = {};

vi.mock("@/hooks/usePermissions", async () => ({
  ...(await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  )),
  usePermissions: () => ({ can: () => true, canExplicit: () => true }),
}));

vi.mock("@/lib/api", async () => ({
  ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")),
  pcapApi: { getCapture: () => Promise.resolve({ ...capture }) },
}));

import { LiveTab } from "@/pages/pcap/PacketCapturePage";

function renderLive(onComplete: (id: string) => void) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <LiveTab captureId="c1" onComplete={onComplete} />
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("LiveTab and Stop", () => {
  it("offers Stop while the capture is still queued", async () => {
    Object.assign(capture, { id: "c1", status: "queued", interface: "any" });
    renderLive(vi.fn());
    expect(
      await screen.findByRole("button", { name: /Stop capture/ }),
    ).toBeTruthy();
  });

  it("moves on when a stopped capture's file never arrives", async () => {
    vi.useFakeTimers();
    Object.assign(capture, {
      id: "c1",
      status: "cancelled",
      interface: "any",
      has_artifact: false,
      started_at: new Date().toISOString(),
      finished_at: new Date().toISOString(),
    });
    const onComplete = vi.fn();
    renderLive(onComplete);
    await act(() => vi.advanceTimersByTimeAsync(5_000));
    expect(onComplete).not.toHaveBeenCalled();
    await act(() => vi.advanceTimersByTimeAsync(25_000));
    expect(onComplete).toHaveBeenCalledWith("c1");
  });
});
