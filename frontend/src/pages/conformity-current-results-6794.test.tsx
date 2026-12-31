/**
 * @vitest-environment jsdom
 *
 * Conformity's Latest results and the Dashboard's failing results list what
 * the cards beside them count: each enabled policy's most recent evaluation
 * (#6794). Both read the history, so a failure stayed listed after it was
 * put right, and one that stood was left out once 500 newer rows existed.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type {
  ConformityResult,
  ConformityResultPage,
  ConformityStatus,
} from "@/lib/api";

const policy = (id: string, enabled: boolean) => ({
  id,
  name: `Policy ${id}`,
  description: "",
  framework: "HIPAA",
  reference: null,
  severity: "critical",
  target_kind: "subnet",
  target_filter: {},
  check_kind: "has_field",
  check_args: {},
  is_builtin: false,
  enabled,
  eval_interval_hours: 24,
  last_evaluated_at: null,
  fail_alert_rule_id: null,
});

const row = (
  n: number,
  status: ConformityStatus = "fail",
): ConformityResult => ({
  id: `r${n}`,
  policy_id: "on",
  resource_kind: "subnet",
  resource_id: `s${n}`,
  resource_display: `10.0.${n}.0/24`,
  evaluated_at: "2026-12-30T00:00:00Z",
  status,
  detail: "description is empty",
  diagnostic: null,
});

let answer: ConformityResultPage;
let offLastRun: string | null;
const listResults = vi.fn();
const updatePolicy = vi.fn(async () => policy("on", false));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    conformityApi: {
      ...actual.conformityApi,
      listPolicies: async () => [
        policy("on", true),
        { ...policy("off", false), last_evaluated_at: offLastRun },
      ],
      summary: async () => ({
        overall_pass: 1,
        overall_warn: 0,
        overall_fail: 1,
        overall_not_applicable: 0,
        last_evaluated_at: null,
        frameworks: [],
      }),
      listCheckKinds: async () => [],
      listResults: (...a: unknown[]) => listResults(...a),
      updatePolicy: (...a: unknown[]) => updatePolicy(...(a as [])),
    },
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { ConformityPage } = await import("./admin/ConformityPage");
const { ConformityPanel } = await import("./DashboardPage");

function show(page: JSX.Element) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>{page}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const choose = (from: HTMLElement, value: string) =>
  fireEvent.change(from, { target: { value } });

beforeEach(() => {
  answer = { items: [row(1)], total: 1 };
  offLastRun = "2026-12-30T00:00:00Z";
  listResults.mockReset().mockImplementation(async () => answer);
});
afterEach(cleanup);

describe("Conformity, Latest results", () => {
  it("says where the results of a disabled policy are when its list is empty", async () => {
    // Somebody evaluates a policy that is off, to see what it would find. Every
    // built-in one is off after an installation.
    answer = { items: [], total: 0 };
    show(<ConformityPage />);
    await screen.findByText(/^No results match/);

    // It is no answer about another policy, nor about the history.
    const plain =
      "No results match the current filter. Re-evaluate a policy or relax the filter.";
    const says = (what: string) =>
      waitFor(() =>
        expect(screen.getByText(/^No results match/).textContent).toBe(what),
      );
    const policies = screen.getByRole("option", { name: "HIPAA · Policy on" })
      .parentElement as HTMLElement;
    choose(policies, "on");
    await says(plain);
    choose(policies, "");
    await says(
      `${plain} What a disabled policy found is under “Every evaluation”.`,
    );
    choose(screen.getByLabelText("Evaluations to list"), "every");
    await says(plain);
  });

  it("does not send anybody there when no disabled policy ever ran", async () => {
    // Every new installation: all built-in policies are off and never ran.
    answer = { items: [], total: 0 };
    offLastRun = null;
    show(<ConformityPage />);
    await screen.findByRole("option", { name: "HIPAA · Policy off" });
    expect((await screen.findByText(/^No results match/)).textContent).toBe(
      "No results match the current filter. Re-evaluate a policy or relax the filter.",
    );
  });

  it("asks for what holds now, and says so", async () => {
    show(<ConformityPage />);
    expect(await screen.findByText("10.0.1.0/24")).toBeTruthy();
    expect(listResults).toHaveBeenLastCalledWith({
      status: "fail",
      policy_id: undefined,
      current: true,
      limit: 500,
    });
    expect(
      screen.getByRole("heading", { name: "Latest results" }),
    ).toBeTruthy();
    expect(
      screen.getByText(
        "From the most recent evaluation of each enabled policy.",
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/^Showing/)).toBeNull();
  });

  it("keeps the history one choice away, under its own name", async () => {
    show(<ConformityPage />);
    await screen.findByText("10.0.1.0/24");
    answer = { items: [row(1), row(2)], total: null };
    choose(screen.getByLabelText("Evaluations to list"), "every");
    expect(await screen.findByText("10.0.2.0/24")).toBeTruthy();
    expect(listResults).toHaveBeenLastCalledWith({
      status: "fail",
      policy_id: undefined,
      current: undefined,
      limit: 500,
    });
    expect(
      screen.queryByRole("heading", { name: "Latest results" }),
    ).toBeNull();
    expect(
      screen.getByRole("heading", { name: "Results of every evaluation" }),
    ).toBeTruthy();
    expect(
      screen.getByText(/A failure stays in this list after it is put right/),
    ).toBeTruthy();
    // Two rows of a history that was not counted: nothing was cut.
    expect(screen.queryByText(/^Showing/)).toBeNull();
  });

  it("says how many results a list that is cut leaves out", async () => {
    const full = Array.from({ length: 500 }, (_, n) => row(n));
    answer = { items: full, total: 1234 };
    show(<ConformityPage />);
    expect(
      await screen.findByText(/^Showing 500 of 1,234 results\./),
    ).toBeTruthy();
    // The history's rows are not counted: a full page is all there is to go by.
    answer = { items: full, total: null };
    choose(screen.getByLabelText("Evaluations to list"), "every");
    expect(
      await screen.findByText(/^Showing the newest 500 results\./),
    ).toBeTruthy();
  });

  it("tells why a policy that is off has none", async () => {
    show(<ConformityPage />);
    await screen.findByText("10.0.1.0/24");
    answer = { items: [], total: 0 };
    const policies = screen.getByRole("option", { name: "HIPAA · Policy off" })
      .parentElement as HTMLElement;
    choose(policies, "off");
    expect(
      await screen.findByText(/This policy is disabled, so it has no latest/),
    ).toBeTruthy();
    choose(policies, "on");
    expect(
      await screen.findByText(/No results match the current filter/),
    ).toBeTruthy();
    choose(policies, "off");
    choose(screen.getByLabelText("Evaluations to list"), "every");
    expect(
      await screen.findByText(/No results match the current filter/),
    ).toBeTruthy();
    expect(screen.queryByText(/This policy is disabled/)).toBeNull();
  });

  it("reads the list again when a policy is switched off", async () => {
    show(<ConformityPage />);
    await screen.findByText("10.0.1.0/24");
    answer = { items: [], total: 0 };
    fireEvent.click(await screen.findByRole("button", { name: "Disable" }));
    await waitFor(() => expect(screen.queryByText("10.0.1.0/24")).toBeNull());
    expect(updatePolicy).toHaveBeenCalledWith("on", { enabled: false });
  });

  it("reads the list again when a policy is saved", async () => {
    show(<ConformityPage />);
    await screen.findByText("10.0.1.0/24");
    answer = { items: [], total: 0 };
    fireEvent.click(screen.getAllByRole("button", { name: "Edit" })[0]);
    fireEvent.click(await screen.findByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByText("10.0.1.0/24")).toBeNull());
  });
});

describe("conformityApi.listResults", () => {
  it.each([
    [{ "x-total-count": "1234" }, 1234],
    [{ "x-total-count": "0" }, 0],
    // The history, which the server does not count.
    [{}, null],
  ])("takes the number of matches from %j", async (headers, total) => {
    const { api, conformityApi } =
      await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
    const get = vi
      .spyOn(api, "get")
      .mockResolvedValue({ data: [row(1)], headers });
    expect(await conformityApi.listResults({ status: "fail" })).toEqual({
      items: [row(1)],
      total,
    });
    get.mockRestore();
  });
});

describe("Dashboard, Conformity", () => {
  it("lists what fails now", async () => {
    show(<ConformityPanel />);
    expect(await screen.findByText(/10\.0\.1\.0\/24/)).toBeTruthy();
    expect(listResults).toHaveBeenLastCalledWith({
      status: "fail",
      current: true,
      limit: 20,
    });
    expect(
      screen.getByRole("heading", { name: "Currently failing" }),
    ).toBeTruthy();
    expect(screen.queryByText(/^Showing/)).toBeNull();
  });

  it("says how many failures it does not draw", async () => {
    answer = { items: Array.from({ length: 20 }, (_, n) => row(n)), total: 33 };
    show(<ConformityPanel />);
    expect(
      await screen.findByText("Showing 20 of 33 failing results."),
    ).toBeTruthy();
  });

  it("says that nothing fails once it is put right", async () => {
    answer = { items: [], total: 0 };
    show(<ConformityPanel />);
    // Not "every evaluated resource is in policy": the numbers above it can
    // count warnings, and what no check could judge (#6796).
    expect(
      (await screen.findByText(/Nothing currently failing/)).textContent,
    ).toBe(
      "Nothing currently failing. Either no policies are enabled, or nothing that was judged failed.",
    );
  });
});
