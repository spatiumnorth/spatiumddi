/**
 * @vitest-environment jsdom
 *
 * A conformity pass rate is passes out of what was judged (#6796). All three
 * places divided by the results that are "not applicable" too, so a
 * framework with one pass and 71 addresses that the policy has nothing to
 * say about read "1%", and one to which nothing applied read "0%".
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { passRate, passRateText } from "@/lib/conformity";

const framework = (
  name: string,
  [pass, warn, fail, notApplicable]: number[],
) => ({
  framework: name,
  policies_total: 1,
  policies_enabled: 1,
  pass_count: pass,
  warn_count: warn,
  fail_count: fail,
  not_applicable_count: notApplicable,
});

const FRAMEWORKS = [
  framework("One passed", [1, 0, 0, 71]),
  framework("Nothing applied", [0, 0, 0, 72]),
  framework("Never judged", [0, 0, 0, 0]),
  framework("Half passed", [1, 0, 1, 70]),
  framework("One warned", [3, 1, 0, 0]),
];
const RATES = ["100%", "—", "—", "50%", "75%"];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const never = () => new Promise(() => {});
  return {
    ...actual,
    // Platform Insights opens on its Postgres tab.
    postgresApi: Object.fromEntries(
      Object.keys(actual.postgresApi).map((name) => [name, never]),
    ),
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    conformityApi: {
      ...actual.conformityApi,
      listPolicies: async () => [],
      summary: async () => ({
        overall_pass: 5,
        overall_warn: 1,
        overall_fail: 1,
        overall_not_applicable: 213,
        last_evaluated_at: "2026-12-30T00:00:00Z",
        frameworks: FRAMEWORKS,
      }),
      listCheckKinds: async () => [],
      listResults: async () => ({ items: [], total: 0 }),
    },
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { ConformityPage } = await import("./admin/ConformityPage");
const { ConformityPanel } = await import("./DashboardPage");
const { PlatformInsightsPage } = await import("./admin/PlatformInsightsPage");

function show(page: JSX.Element) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>{page}</MemoryRouter>
    </QueryClientProvider>,
  );
}

/**
 * The rate on each framework's card, by the only bold figure it has. Beside it
 * each card says how much was not judged: a check that broke is part of that.
 */
async function rates() {
  await screen.findByText("One passed");
  return FRAMEWORKS.map((f) => {
    const card = screen
      .getByText(f.framework)
      .closest(".rounded-lg.border.p-3, .rounded-md.border.p-3");
    const drawn = [...(card?.querySelectorAll(".font-bold") ?? [])];
    expect(drawn, f.framework).toHaveLength(1);
    expect(card?.textContent, f.framework).toMatch(
      new RegExp(`(\\D|^)${f.not_applicable_count} ?n/a$`),
    );
    return drawn[0].textContent;
  });
}

afterEach(cleanup);

describe("Conformity pass rate", () => {
  it("is passes out of pass, warn and fail", () => {
    const rate = (pass_count: number, warn_count: number, fail_count: number) =>
      passRateText(passRate({ pass_count, warn_count, fail_count }));
    expect(rate(0, 0, 0)).toBe("—");
    expect(rate(4, 0, 0)).toBe("100%");
    expect(rate(0, 0, 3)).toBe("0%");
    expect(rate(1, 1, 1)).toBe("33%");
    // One failure is never rounded away.
    expect(rate(299, 0, 1)).toBe("99%");
    expect(rate(299, 1, 0)).toBe("99%");
  });

  it("is drawn so on the Conformity page", async () => {
    show(<ConformityPage />);
    expect(await rates()).toEqual(RATES);
  });

  it("is drawn so on the Dashboard, for each framework and overall", async () => {
    show(<ConformityPanel />);
    expect(await rates()).toEqual(RATES);
    const overall = screen.getByText("Overall pass rate").parentElement;
    expect(overall?.textContent).toBe(
      "Overall pass rate71%5 pass · 1 fail · 1 warn · 213 not applicable",
    );
    // Nothing judged is no bad mark: no red, no amber.
    const card = screen.getByText("Nothing applied").closest("a");
    expect(card?.querySelector(".font-bold")?.className).toContain(
      "text-muted-foreground",
    );
  });

  it("is drawn so on Platform Insights", async () => {
    show(<PlatformInsightsPage />);
    fireEvent.click(screen.getByRole("tab", { name: /Conformity/ }));
    expect(await rates()).toEqual(RATES);
  });
});
