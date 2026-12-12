/**
 * @vitest-environment jsdom
 *
 * IPAM opens with its only top-level entry selected (#5069).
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
import { MemoryRouter, useLocation } from "react-router-dom";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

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
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { IPAMPage } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

function Probe() {
  const l = useLocation();
  return <div data-testid="loc">{l.search}</div>;
}

function mount(names: string[], url = "/") {
  const rows = names.map((name, i) => ({ id: `e${i + 1}`, name }));
  answers.ipamApi = { listSpaces: () => Promise.resolve(rows) };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>
        <IPAMPage />
        <Probe />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const loc = () => screen.getByTestId("loc").textContent;
const settle = () => new Promise((r) => setTimeout(r, 80));

describe("IPAM auto-selects a lone entry (#5069)", () => {
  it("one entry: selected", async () => {
    mount(["Only"]);
    await waitFor(() => expect(loc()).toContain("space=e1"));
    expect(screen.getByTitle("Collapse")).toBeTruthy();
  });

  it("two entries: nothing selected", async () => {
    mount(["One", "Two"]);
    await screen.findByText("Two");
    await settle();
    expect(loc()).toBe("");
  });

  it("a deep link wins", async () => {
    mount(["Only"], "/?space=other");
    await screen.findByText("Only");
    await settle();
    expect(loc()).toBe("?space=other");
  });

  it("a saved last URL wins", async () => {
    sessionStorage.setItem("spatium.lastUrl.ipam", "/ipam?space=other");
    mount(["Only"]);
    await screen.findByText("Only");
    await settle();
    expect(loc()).not.toContain("space=e1");
  });

  it("collapsing afterwards sticks", async () => {
    mount(["Only"]);
    await waitFor(() => expect(loc()).toContain("space=e1"));
    fireEvent.click(await screen.findByTitle("Collapse"));
    await settle();
    expect(screen.getByTitle("Expand")).toBeTruthy();
    expect(loc()).toContain("space=e1");
  });
});
