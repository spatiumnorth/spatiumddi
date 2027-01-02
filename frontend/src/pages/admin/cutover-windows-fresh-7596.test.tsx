// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

import { cutoverApi } from "@/lib/api";
import { queryClient } from "@/lib/queryClient";

import { CutoverPage, TimelineModal } from "./CutoverPage";

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  vi.restoreAllMocks();
});

it("shows the runbook as the plan is when it is opened (#7596)", async () => {
  sessionStorage.setItem("admin.cutover.plan", JSON.stringify("p1"));
  vi.spyOn(cutoverApi, "getPlan").mockResolvedValue({
    id: "p1",
    name: "Plan one",
    status: "draft",
    item_count: 0,
    blocked_count: 0,
    items: [],
  } as unknown as Awaited<ReturnType<typeof cutoverApi.getPlan>>);
  vi.spyOn(cutoverApi, "runbook")
    .mockResolvedValueOnce({ markdown: "Parity - not verified" } as Awaited<
      ReturnType<typeof cutoverApi.runbook>
    >)
    .mockResolvedValueOnce({ markdown: "Parity - in sync" } as Awaited<
      ReturnType<typeof cutoverApi.runbook>
    >);
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: queryClient.getDefaultOptions() })
      }
    >
      <CutoverPage />
    </QueryClientProvider>,
  );

  fireEvent.click(await screen.findByRole("button", { name: /Runbook/ }));
  await screen.findByText("Parity - not verified");
  fireEvent.click(screen.getByRole("button", { name: /close/i }));
  await waitFor(() =>
    expect(screen.queryByText("Parity - not verified")).toBeNull(),
  );
  fireEvent.click(screen.getByRole("button", { name: /Runbook/ }));

  // Not even for a moment: nothing of the last opening is there to copy.
  expect(screen.queryByText("Parity - not verified")).toBeNull();
  expect(await screen.findByText("Parity - in sync")).toBeTruthy();
});

it("shows the events as they are at each opening (#7596)", async () => {
  const event = {
    item_id: "i1",
    at: "2026-12-31T22:00:00Z",
    kind: "parity",
    user_display_name: "Admin",
    detail: null,
  };
  const list = vi
    .spyOn(cutoverApi, "listEvents")
    .mockResolvedValueOnce([{ ...event, id: "e1", summary: "Not verified" }])
    .mockResolvedValueOnce([{ ...event, id: "e2", summary: "In parity" }]);
  // The app's own cache settings: 30 s of "fresh" is what hid the change.
  const client = new QueryClient({
    defaultOptions: queryClient.getDefaultOptions(),
  });
  const open = () =>
    render(
      <QueryClientProvider client={client}>
        <TimelineModal planId="p1" canQuery onClose={() => {}} />
      </QueryClientProvider>,
    );

  const first = open();
  await screen.findByText("Not verified");
  first.unmount();
  open();

  expect(await screen.findByText("In parity")).toBeTruthy();
  expect(screen.queryByText("Not verified")).toBeNull();
  expect(list).toHaveBeenCalledTimes(2);
});
