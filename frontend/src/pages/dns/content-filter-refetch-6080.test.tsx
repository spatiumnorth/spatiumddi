/**
 * @vitest-environment jsdom
 *
 * #6080: a later read of a list's saved services never replaces the picks in
 * the open Block services dialog; it is announced and Save waits.
 */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

const getSelection = vi.fn();
const setSelection = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const svc = (id: string, name: string) => ({
    id,
    name,
    group: "gaming",
    domain_count: 1,
    skipped_rules: 0,
  });
  return {
    ...actual,
    dnsBlocklistApi: {
      ...actual.dnsBlocklistApi,
      list: () =>
        Promise.resolve([
          { id: "l1", name: "kids", source_type: "manual" },
          { id: "l2", name: "guests", source_type: "manual" },
        ]),
    },
    dnsContentFilterApi: {
      services: () =>
        Promise.resolve({
          feed: { enabled: true, service_count: 3, last_status: "success" },
          services: [
            svc("gamez", "Gamez"),
            svc("videoco", "VideoCo"),
            svc("chatly", "Chatly"),
          ],
        }),
      getSelection: (...a: unknown[]) => getSelection(...a),
      setSelection: (...a: unknown[]) => setSelection(...a),
      setFeed: vi.fn(),
      refresh: vi.fn(),
    },
  };
});

import { ContentFilterModal } from "./ContentFilterModal";

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});

const key = ["dns", "content-filter", "selection", "l1"];

function open(qc = new QueryClient()) {
  qc.setDefaultOptions({ queries: { retry: false, staleTime: 30_000 } });
  render(
    <QueryClientProvider client={qc}>
      <ContentFilterModal onClose={() => {}} />
    </QueryClientProvider>,
  );
  return qc;
}

const box = (name: string) =>
  screen.getByRole("checkbox", { name }) as HTMLInputElement;
const save = () =>
  screen.getByRole("button", { name: "Save" }) as HTMLButtonElement;

async function choose(id: string) {
  await screen.findByRole("option", { name: "kids" });
  await screen.findByRole("checkbox", { name: "Gamez" });
  await userEvent.selectOptions(screen.getByRole("combobox"), id);
}

async function pickThenOthersSave() {
  getSelection.mockResolvedValue(["gamez"]);
  const qc = open();
  await choose("l1");
  await waitFor(() => expect(box("Gamez").checked).toBe(true));
  await userEvent.click(box("VideoCo"));
  getSelection.mockResolvedValue(["chatly"]);
  await act(() => qc.refetchQueries({ queryKey: key }));
  await screen.findByRole("alert");
}

describe("content filter picks survive a refetch (#6080)", () => {
  it("keeps the picks, names the change and holds Save", async () => {
    await pickThenOthersSave();
    expect(box("Gamez").checked).toBe(true);
    expect(box("VideoCo").checked).toBe(true);
    expect(box("Chatly").checked).toBe(false);
    expect(screen.getByRole("alert").textContent).toContain("Added: Chatly.");
    expect(screen.getByRole("alert").textContent).toContain("Removed: Gamez.");
    expect(save().disabled).toBe(true);

    await userEvent.click(
      screen.getByRole("button", { name: "Keep my picks" }),
    );
    setSelection.mockResolvedValue({});
    await userEvent.click(save());
    await waitFor(() =>
      expect(setSelection).toHaveBeenCalledWith("l1", ["gamez", "videoco"]),
    );
  });

  it("can take the saved services instead", async () => {
    await pickThenOthersSave();
    await userEvent.click(
      screen.getByRole("button", { name: "Use the saved services" }),
    );
    expect(box("Chatly").checked).toBe(true);
    expect(box("Gamez").checked).toBe(false);
    expect(box("VideoCo").checked).toBe(false);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(save().disabled).toBe(false);
  });

  it("fills from a read made now, not from an older cached one", async () => {
    const qc = new QueryClient();
    qc.setQueryData(key, ["gamez"]);
    getSelection.mockResolvedValue(["chatly"]);
    open(qc);
    await choose("l1");
    await waitFor(() => expect(box("Chatly").checked).toBe(true));
    expect(box("Gamez").checked).toBe(false);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("does not save one list's picks to another before it is read", async () => {
    getSelection.mockImplementation((id: string) =>
      id === "l1" ? Promise.resolve(["gamez"]) : new Promise(() => {}),
    );
    open();
    await choose("l1");
    await waitFor(() => expect(box("Gamez").checked).toBe(true));
    await userEvent.selectOptions(screen.getByRole("combobox"), "l2");
    expect(box("Gamez").checked).toBe(false);
    expect(box("Gamez").disabled).toBe(true);
    expect(save().disabled).toBe(true);
  });

  it("holds Save when the list's services cannot be read", async () => {
    getSelection.mockRejectedValue(new Error("boom"));
    open();
    await choose("l1");
    await screen.findByText(/boom|Could not read/);
    expect(save().disabled).toBe(true);
  });
});
