/**
 * @vitest-environment jsdom
 *
 * /health/platform used to answer an expired access token with 200 and the
 * anonymous body (``{status}`` only), which never took the 401 refresh path;
 * it is a 401 now (#5352), but a caller the server still treats as anonymous
 * gets that body. The Platform health card used to throw on the missing
 * ``components`` and its error boundary stayed tripped for good, so the
 * card read "failed to load" until a page reload.
 */
import { act, cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({
  health: vi.fn(),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) => {
              if (typeof method === "symbol") return undefined;
              if (name === "platformHealthApi" && method === "get")
                return () => h.health();
              return pending;
            },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { DashboardPage } = await import("@/pages/DashboardPage");
const { WidgetErrorBoundary } =
  await import("@/components/WidgetErrorBoundary");

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  h.health.mockReset();
});

const FULL = {
  status: "ok",
  components: [{ name: "api", status: "ok", detail: "responding" }],
};

async function flush() {
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });
}

describe("Platform health recovers without a reload (#5352)", () => {
  it("an anonymous reply draws no card, and the next full reply does", async () => {
    h.health.mockResolvedValue({ status: "ok" });
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DashboardPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await flush();
    expect(screen.queryByText(/failed to load/i)).toBeNull();
    expect(screen.queryByText("Platform Health")).toBeNull();

    h.health.mockResolvedValue(FULL);
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["platform-health"] });
    });
    await flush();
    expect(screen.queryByText(/failed to load/i)).toBeNull();
    expect(screen.getByText("Platform Health")).toBeTruthy();
  });
});

describe("a tripped WidgetErrorBoundary resets when its resetKeys change", () => {
  function Boom({ ok }: { ok: boolean }) {
    if (!ok) throw new Error("boom");
    return <p>fine</p>;
  }
  function Harness() {
    const [ok, setOk] = useState(false);
    return (
      <>
        <button onClick={() => setOk(true)}>heal</button>
        <WidgetErrorBoundary title="Panel" resetKeys={[ok]}>
          <Boom ok={ok} />
        </WidgetErrorBoundary>
      </>
    );
  }

  it("renders the children again once the keys change", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    render(<Harness />);
    expect(screen.getByText(/Panel failed to load/)).toBeTruthy();
    await act(async () => {
      screen.getByText("heal").click();
    });
    expect(screen.getByText("fine")).toBeTruthy();
  });
});
