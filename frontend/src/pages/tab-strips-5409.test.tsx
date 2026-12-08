/**
 * @vitest-environment jsdom
 *
 * The Overview's tab strip, DNS import's source tabs and the IPAM template
 * editor's sections say which tab is shown to a screen reader, not only by
 * colour (#5409): a tablist whose shown tab carries aria-selected.
 */
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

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
              if (name === "authApi" && method === "myPermissions")
                return () =>
                  Promise.resolve({ is_superadmin: true, grants: [] });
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
const { DNSImportPage } = await import("@/pages/admin/DNSImportPage");
const { IPAMTemplatesPage } = await import("@/pages/admin/IPAMTemplatesPage");

afterEach(() => {
  cleanup();
  localStorage.clear();
});

async function show(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
  await act(async () => {
    await new Promise((r) => setTimeout(r, 100));
  });
}

function selected(list: HTMLElement) {
  return screen
    .getAllByRole("tab")
    .filter(
      (t) => list.contains(t) && t.getAttribute("aria-selected") === "true",
    )
    .map((t) => t.textContent?.trim());
}

describe("tab strips announce the shown tab (#5409)", () => {
  it("Overview: a tablist, the shown tab selected, following a press", async () => {
    await show(<DashboardPage />);
    const list = screen.getByRole("tablist", { name: "Dashboard sections" });
    expect(screen.getAllByRole("tab")).toHaveLength(9);
    expect(selected(list)).toEqual(["Overview"]);
    fireEvent.click(screen.getByRole("tab", { name: "Security" }));
    expect(selected(list)).toEqual(["Security"]);
  });

  it("DNS import: source tabs are tabs, one selected", async () => {
    await show(<DNSImportPage />);
    const list = screen.getByRole("tablist", { name: "Import source" });
    expect(selected(list)).toHaveLength(1);
  });

  it("IPAM template editor: sections are tabs, one selected", async () => {
    await show(<IPAMTemplatesPage />);
    fireEvent.click(screen.getByRole("button", { name: /New template/ }));
    const list = screen.getByRole("tablist", { name: "Template sections" });
    expect(selected(list)).toEqual(["General"]);
    fireEvent.click(screen.getByRole("tab", { name: "Stamp values" }));
    expect(selected(list)).toEqual(["Stamp values"]);
  });
});
