/**
 * @vitest-environment jsdom
 *
 * #5954: a zone's scheduled changes are their own tab. The panel is drawn on
 * that tab only, ?subtab=scheduled selects it, and the tab carries the count
 * of pending changes.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};
const ok = (v: unknown) => () => Promise.resolve(v);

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

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      isSuperadmin: false,
      isLoading: false,
    }),
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { ZoneDetailView } = await import("@/pages/dns/DNSPage");

afterEach(() => {
  cleanup();
  for (const k of Object.keys(answers)) delete answers[k];
  try {
    sessionStorage.clear();
  } catch {
    // jsdom without storage: nothing was kept to clear.
  }
});

const group = { id: "g1", name: "grp1", description: "" };
const zone = {
  id: "z1",
  group_id: "g1",
  name: "example.com.",
  zone_type: "primary",
  kind: "forward",
};
const change = (id: string, state: string) => ({
  id,
  state,
  action: "create",
  scheduled_at: "2099-01-01T00:00:00Z",
});

function openZone(url = "/") {
  answers.dnsApi = {
    listScheduledChanges: ok({
      items: [
        change("a", "pending"),
        change("b", "pending"),
        change("c", "done"),
      ],
      total: 3,
    }),
  };
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={[url]}>
        <ZoneDetailView
          group={group as never}
          zone={zone as never}
          onDeleted={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("zone Scheduled tab (#5954)", () => {
  it("has a tab with the pending count, and no panel on Records", async () => {
    openZone();
    expect(
      await screen.findByRole("tab", { name: "Scheduled (2)" }),
    ).toBeTruthy();
    expect(screen.queryByLabelText("Scheduled changes")).toBeNull();
  });

  it("shows the panel only once the tab is opened", async () => {
    openZone();
    fireEvent.click(await screen.findByRole("tab", { name: /^Scheduled/ }));
    expect(await screen.findByLabelText("Scheduled changes")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: /^Records/ }));
    expect(screen.queryByLabelText("Scheduled changes")).toBeNull();
  });

  it("?subtab=scheduled selects the tab", async () => {
    openZone("/?subtab=scheduled");
    expect(await screen.findByLabelText("Scheduled changes")).toBeTruthy();
    expect(
      screen
        .getByRole("tab", { name: /^Scheduled/ })
        .getAttribute("aria-selected"),
    ).toBe("true");
  });
});
