/**
 * @vitest-environment jsdom
 *
 * A preview read again (tab switch, Re-check, after Apply) never changes a
 * tick in the Sync DNS modal (#6070). It used to tick every Missing and
 * Mismatched row again, so Apply overwrote a record the operator had unticked.
 * Now the ticks stay, the rows that moved are named (new ones unticked), and
 * Apply is held until the operator says they have checked them.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { DnsSyncPreview } from "@/lib/api";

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

const { DnsSyncModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

const missing = (n: number) => ({
  ip_id: `ip-m${n}`,
  ip_address: `10.1.0.${n}`,
  hostname: `miss${n}`,
  record_type: "A" as const,
  expected_name: `miss${n}`,
  expected_value: `10.1.0.${n}`,
  zone_id: "z-1",
  zone_name: "corp.example.",
});
const mismatched = (n: number, current = `10.9.0.${n}`) => ({
  record_id: `rec-x${n}`,
  ip_id: `ip-x${n}`,
  ip_address: `10.1.1.${n}`,
  record_type: "A" as const,
  zone_id: "z-1",
  zone_name: "corp.example.",
  current_name: `edit${n}`,
  current_value: current,
  expected_name: `edit${n}`,
  expected_value: `10.1.1.${n}`,
});
const stale = (n: number) => ({
  record_id: `rec-s${n}`,
  record_type: "A",
  zone_id: "z-1",
  zone_name: "corp.example.",
  name: `ghost${n}`,
  value: `10.1.2.${n}`,
  reason: "ip-deleted",
  ip_id: null,
});

const preview = (
  p: Partial<Pick<DnsSyncPreview, "missing" | "mismatched" | "stale">>,
): DnsSyncPreview => ({
  subnet_id: "sn-1",
  forward_zone_id: "z-1",
  forward_zone_name: "corp.example.",
  reverse_zone_id: null,
  reverse_zone_name: null,
  reverse_zone_names: [],
  missing: [],
  mismatched: [],
  stale: [],
  ...p,
});

const FIRST = preview({
  missing: [missing(1), missing(2)],
  mismatched: [mismatched(1), mismatched(2)],
  stale: [stale(1)],
});

const SCOPES = [
  ["subnet", "Subnet", ""],
  ["block", "Block", "Block"],
  ["space", "Space", "Space"],
] as const;

let current: DnsSyncPreview;
let reads = 0;
const commit = vi.fn<Answer>();

function open(
  kind: "subnet" | "block" | "space" = "subnet",
  qc = new QueryClient({
    defaultOptions: {
      // The app's focus refetch fires once the data is stale (30 s).
      queries: { retry: false, staleTime: 0 },
      mutations: { retry: false },
    },
  }),
) {
  const suffix = SCOPES.find((s) => s[0] === kind)![2];
  answers.ipamApi = {
    [`dnsSyncPreview${suffix}`]: () => {
      reads += 1;
      return Promise.resolve(current);
    },
    [`dnsSyncCommit${suffix}`]: commit,
    [`backfillReverseZones${suffix || "Subnet"}`]: () =>
      Promise.resolve({ created: [], skipped: 0 }),
  };
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DnsSyncModal
          scope={{ kind, id: "id-1", label: "10.1.0.0/16" }}
          onClose={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function box(text: string): HTMLInputElement {
  const el = screen
    .getAllByText(text, { exact: false })
    .map((e) => e.closest("label"))
    .find((l) => l !== null);
  if (!el) throw new Error(`no row for ${text}`);
  return el.querySelector("input[type=checkbox]") as HTMLInputElement;
}

const applyButton = () =>
  screen.getByRole("button", { name: /^Apply/ }) as HTMLButtonElement;

async function loaded() {
  await screen.findByText("ghost1 → 10.1.2.1");
  await vi.waitFor(() => expect(box("miss1 → 10.1.0.1").checked).toBe(true));
}

/** Leave the tab and come back: React Query reads the preview again. */
async function tabSwitch() {
  const before = reads;
  const state = vi.spyOn(document, "visibilityState", "get");
  state.mockReturnValue("hidden");
  act(() => void window.dispatchEvent(new Event("visibilitychange")));
  state.mockReturnValue("visible");
  await act(async () => {
    window.dispatchEvent(new Event("visibilitychange"));
    await new Promise((r) => setTimeout(r, 20));
  });
  state.mockRestore();
  expect(reads).toBeGreaterThan(before);
}

const notice = () =>
  screen.queryByText(/changed while the dialog was open/)?.closest("div") ??
  null;

/** miss2 and edit1 unticked, ghost1 ticked. */
function choose() {
  fireEvent.click(box("miss2 → 10.1.0.2"));
  fireEvent.click(box("edit1 → 10.9.0.1"));
  fireEvent.click(box("ghost1 → 10.1.2.1"));
}

function reset() {
  current = FIRST;
  reads = 0;
  commit.mockReset();
  commit.mockResolvedValue({ created: 1, updated: 1, deleted: 1, errors: [] });
}

describe.each(SCOPES)(
  "Sync DNS on a %s: the preview read again (#6070)",
  (kind) => {
    it("keeps the ticks, names the new row unticked, and holds Apply", async () => {
      reset();
      open(kind);
      await loaded();
      choose();
      expect(applyButton().textContent).toBe("Apply (3)");

      current = preview({ ...FIRST, missing: [...FIRST.missing, missing(3)] });
      await tabSwitch();

      expect(box("miss1 → 10.1.0.1").checked).toBe(true);
      expect(box("miss2 → 10.1.0.2").checked).toBe(false);
      expect(box("edit1 → 10.9.0.1").checked).toBe(false);
      expect(box("edit2 → 10.9.0.2").checked).toBe(true);
      expect(box("ghost1 → 10.1.2.1").checked).toBe(true);
      expect(box("miss3 → 10.1.0.3").checked).toBe(false);
      expect(notice()!.textContent).toContain(
        "New: Missing A miss3 → 10.1.0.3 in corp.example. (not ticked)",
      );
      expect(applyButton().disabled).toBe(true);

      fireEvent.click(
        screen.getByRole("button", { name: "I have checked the changes" }),
      );
      expect(notice()).toBeNull();
      expect(applyButton().disabled).toBe(false);
      await act(async () => {
        fireEvent.click(applyButton());
      });
      await vi.waitFor(() => expect(commit).toHaveBeenCalled());
      expect(commit.mock.calls[0][1]).toEqual({
        create_for_ip_ids: ["ip-m1"],
        update_record_ids: ["rec-x2"],
        delete_stale_record_ids: ["rec-s1"],
        skip_records: [
          { ip_id: "ip-m2", record_type: "A", zone_id: "z-1" },
          { ip_id: "ip-m3", record_type: "A", zone_id: "z-1" },
        ],
      });
    });
  },
);

describe("Sync DNS: the preview read again (#6070)", () => {
  it("names changed and removed rows, with what is ticked", async () => {
    reset();
    open();
    await loaded();
    choose();

    current = preview({
      missing: [missing(1)],
      mismatched: [mismatched(1, "10.9.9.9"), mismatched(2, "10.9.9.8")],
      stale: [stale(1)],
    });
    await tabSwitch();

    const text = notice()!.textContent;
    expect(text).toContain("Changed: Mismatched A edit1");
    expect(text).toContain("(not ticked)");
    expect(text).toContain("(still ticked)");
    expect(text).toContain(
      "No longer listed: Missing A miss2 → 10.1.0.2 in corp.example.",
    );
    expect(box("edit1 → 10.9.9.9").checked).toBe(false);
    expect(box("edit2 → 10.9.9.8").checked).toBe(true);
    expect(applyButton().disabled).toBe(true);
  });

  it("does the same for Re-check, and a new stale row arrives unticked", async () => {
    reset();
    open();
    await loaded();
    choose();

    current = preview({ ...FIRST, stale: [stale(1), stale(2)] });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Re-check" }));
    });
    await screen.findAllByText("ghost2 → 10.1.2.2");

    expect(box("edit1 → 10.9.0.1").checked).toBe(false);
    expect(box("ghost2 → 10.1.2.2").checked).toBe(false);
    expect(notice()!.textContent).toContain("New: Stale A ghost2");
    expect(applyButton().disabled).toBe(true);
  });

  it("says nothing when the preview is the same", async () => {
    reset();
    open();
    await loaded();
    choose();
    current = structuredClone(FIRST);
    await tabSwitch();
    expect(notice()).toBeNull();
    expect(box("edit1 → 10.9.0.1").checked).toBe(false);
    expect(applyButton().textContent).toBe("Apply (3)");
    expect(applyButton().disabled).toBe(false);
  });

  it("Select all still ticks every row, new ones included", async () => {
    reset();
    open();
    await loaded();
    choose();
    current = preview({ ...FIRST, missing: [...FIRST.missing, missing(3)] });
    await tabSwitch();
    // Missing is the first section with rows left unticked.
    fireEvent.click(screen.getAllByRole("button", { name: "Select all" })[0]);
    expect(box("miss2 → 10.1.0.2").checked).toBe(true);
    expect(box("miss3 → 10.1.0.3").checked).toBe(true);
    expect(box("edit1 → 10.9.0.1").checked).toBe(false);
    expect(applyButton().disabled).toBe(true);
  });

  it("ticks nothing again on the read after Apply, and shows no notice", async () => {
    reset();
    open();
    await loaded();
    choose();
    commit.mockImplementation(() => {
      current = preview({
        missing: [missing(2)],
        mismatched: [mismatched(1)],
      });
      return Promise.resolve({
        created: 1,
        updated: 1,
        deleted: 1,
        errors: [],
      });
    });
    await act(async () => {
      fireEvent.click(applyButton());
    });
    await screen.findByText(/Applied: 1 created/);
    await vi.waitFor(() =>
      expect(screen.queryByText("ghost1 → 10.1.2.1")).toBeNull(),
    );
    expect(box("miss2 → 10.1.0.2").checked).toBe(false);
    expect(box("edit1 → 10.9.0.1").checked).toBe(false);
    expect(notice()).toBeNull();
    expect(screen.queryByRole("button", { name: /^Apply/ })).toBeNull();
  });

  // The subnet page reads the same query key, so an older report can be
  // cached when the dialog opens.
  it("takes its ticks from a fresh read, not from a cached report", async () => {
    reset();
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    qc.setQueryData(["dns-sync-preview", "subnet", "id-1"], FIRST);
    current = preview({ ...FIRST, missing: [...FIRST.missing, missing(3)] });
    open("subnet", qc);
    await screen.findByText("miss3 → 10.1.0.3");
    await vi.waitFor(() => expect(box("miss3 → 10.1.0.3").checked).toBe(true));
    expect(notice()).toBeNull();
    expect(applyButton().disabled).toBe(false);
  });
});
