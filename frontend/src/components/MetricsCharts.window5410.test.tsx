/**
 * @vitest-environment jsdom
 *
 * #5410: the chart window picker told the chosen window by bold text alone.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { DNSQueryRateCard } from "./MetricsCharts";

afterEach(cleanup);

describe("chart window picker (#5410)", () => {
  it("reports which window is chosen", () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response("{}", { status: 200 }),
    );
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <DNSQueryRateCard />
      </QueryClientProvider>,
    );
    const w6 = screen.getByRole("button", { name: "6h" });
    const w1 = screen.getByRole("button", { name: "1h" });
    const pressed = ["1h", "6h", "24h", "7d"].map((n) =>
      screen.getByRole("button", { name: n }).getAttribute("aria-pressed"),
    );
    expect(pressed.filter((p) => p === "true")).toHaveLength(1);
    fireEvent.click(w6);
    expect(w6.getAttribute("aria-pressed")).toBe("true");
    expect(w1.getAttribute("aria-pressed")).toBe("false");
  });
});
