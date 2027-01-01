/**
 * @vitest-environment jsdom
 *
 * The dot at the Live tab goes when its capture was deleted in History, or has
 * ended, without the Live tab being opened (#6947).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

// Anything a test does not answer stays pending.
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
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));
vi.mock("@/hooks/usePermissions", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/usePermissions")>()),
  usePermissions: () => ({ can: () => true, canExplicit: () => true }),
}));

const { PacketCapturePage } = await import("./PacketCapturePage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

const capture = {
  id: "c1",
  status: "running",
  interface: "any",
  bpf_filter: null,
  created_at: "2026-12-26T00:00:00Z",
};

const dot = () =>
  screen.getByRole("tab", { name: "Live" }).querySelector("span");

async function startThenOpenHistory(getCapture: Answer) {
  answers.applianceApprovalApi = { list: () => Promise.resolve([]) };
  answers.pcapApi = {
    listInterfaces: () => Promise.resolve({ interfaces: ["any"] }),
    createCapture: () => Promise.resolve(capture),
    getCapture,
    listCaptures: () => Promise.resolve({ items: [capture] }),
    bulkDeleteCaptures: () => Promise.resolve({ deleted: 0, cancelled: 1 }),
  };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <PacketCapturePage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.submit(
    screen.getByRole("button", { name: /Run capture|Start/ }).closest("form")!,
  );
  await waitFor(() => expect(dot()).not.toBeNull());
  fireEvent.click(screen.getByRole("tab", { name: "History" }));
}

describe("the Live tab's dot (#6947)", () => {
  it("goes when the running capture is deleted in History", async () => {
    await startThenOpenHistory(() => Promise.resolve(capture));
    fireEvent.click(await screen.findByLabelText("Select capture c1"));
    fireEvent.click(screen.getByRole("button", { name: "Delete 1" }));
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", {
        name: "Delete 1",
      }),
    );
    await waitFor(() => expect(dot()).toBeNull());
  });

  it("goes when the capture ends while History is shown", async () => {
    await startThenOpenHistory(() =>
      Promise.resolve({ ...capture, status: "completed" }),
    );
    await waitFor(() => expect(dot()).toBeNull());
  });
});
