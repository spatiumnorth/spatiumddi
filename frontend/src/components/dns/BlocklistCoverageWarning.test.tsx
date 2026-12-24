/**
 * @vitest-environment jsdom
 *
 * #6052: the warning is never the answer to an earlier question. The app takes
 * an answer as fresh for 30 seconds; a list changed in that time showed the
 * old warning, or none at all.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const blocklistCoverage = vi.fn();
vi.mock("@/lib/api", () => ({
  dnsApi: { blocklistCoverage: (...a: unknown[]) => blocklistCoverage(...a) },
}));

const { BlocklistCoverageWarning } = await import("./BlocklistCoverageWarning");

const TEXT = "Group 'filtered' has blocklists (ads).";

function setup() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 30_000 } },
  });
  const ui = (
    <QueryClientProvider client={qc}>
      <BlocklistCoverageWarning groupId="g1" driver="powerdns" />
    </QueryClientProvider>
  );
  return { qc, ui };
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("BlocklistCoverageWarning asks again (#6052)", () => {
  it("when the dialog opens again after a list was enabled", async () => {
    const { ui } = setup();
    blocklistCoverage.mockResolvedValue({ warning: null });
    const first = render(ui);
    await waitFor(() => expect(blocklistCoverage).toHaveBeenCalledTimes(1));
    first.unmount();

    blocklistCoverage.mockResolvedValue({ warning: TEXT });
    render(ui);
    await screen.findByText(TEXT);
  });

  it("when a blocklist is saved while the warning shows", async () => {
    const { qc, ui } = setup();
    blocklistCoverage.mockResolvedValue({ warning: TEXT });
    render(ui);
    await screen.findByText(TEXT);

    blocklistCoverage.mockResolvedValue({ warning: null });
    await act(() => qc.invalidateQueries({ queryKey: ["dns-blocklists"] }));
    await waitFor(() => expect(screen.queryByText(TEXT)).toBeNull());
  });
});
