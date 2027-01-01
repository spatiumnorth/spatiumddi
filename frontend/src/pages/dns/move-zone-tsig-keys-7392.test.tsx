/**
 * @vitest-environment jsdom
 *
 * Move zone offers to take the zone's TSIG keys along, and asks for an
 * acknowledgement when the target's key of that name differs (#7392).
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
import type { DNSZone, ZoneMovePreview } from "@/lib/api";

const BASE = {
  zone_name: "a.example.test.",
  target_group_name: "other",
  records_total: 1,
  records_trashed: 0,
  records_remapped: 0,
  acl_rows_remapped: 0,
  pools_repointed: 0,
  pending_ops: 0,
  name_collision: false,
  dnssec_unsupported_drivers: [],
  acl_names_lost: [],
  key_names_lost: [],
  keys_differ: [],
  keys_copyable: [],
  warnings: [],
  required_acknowledgements: [],
} as unknown as ZoneMovePreview;

let answer: ZoneMovePreview = BASE;
const previewMove = vi.fn(
  (_g: string, _z: string, _t: string, _copy?: boolean) =>
    Promise.resolve(answer),
);
const commitMove = vi.fn(() => Promise.resolve(answer));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      listGroups: () => Promise.resolve([{ id: "grp-2", name: "other" }]),
      previewZoneMove: previewMove,
      commitZoneMove: commitMove,
    },
  };
});

const { MoveZoneModal } = await import("./DNSPage");

const ZONE = {
  id: "zone-1",
  group_id: "grp-1",
  name: "a.example.test.",
} as unknown as DNSZone;

afterEach(() => {
  cleanup();
  answer = BASE;
  previewMove.mockClear();
  commitMove.mockClear();
});

async function pickTarget() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MoveZoneModal zone={ZONE} onClose={() => {}} onMoved={() => {}} />
    </QueryClientProvider>,
  );
  await screen.findByRole("option", { name: "other" });
  fireEvent.change(screen.getByRole("combobox"), {
    target: { value: "grp-2" },
  });
  await screen.findByText("Records moving");
}

describe("Move zone and TSIG keys (#7392)", () => {
  it("copies the keys when the box is ticked", async () => {
    answer = { ...BASE, keys_copyable: ["upd.example.com"] };
    await pickTarget();

    fireEvent.click(screen.getByLabelText(/Copy TSIG key/));
    await waitFor(() =>
      expect(previewMove).toHaveBeenLastCalledWith(
        "grp-1",
        "zone-1",
        "grp-2",
        true,
      ),
    );
    fireEvent.change(screen.getAllByRole("textbox")[0], {
      target: { value: "a.example.test" },
    });
    const move = screen.getByRole("button", {
      name: /^Move/,
    }) as HTMLButtonElement;
    await waitFor(() => expect(move.disabled).toBe(false));
    fireEvent.click(move);
    await waitFor(() =>
      expect(commitMove).toHaveBeenCalledWith(
        "grp-1",
        "zone-1",
        expect.objectContaining({ copy_tsig_keys: true }),
      ),
    );
  });

  it.each([
    [["spatium-a"], false, true],
    [["upd.example.com"], true, false],
    [["upd.example.com", "spatium-a"], true, true],
  ])("says what helps with missing keys %j", async (lost, copy, takeOut) => {
    answer = { ...BASE, key_names_lost: lost };
    await pickTarget();

    const text = screen.getByRole("alert").textContent ?? "";
    expect(text.includes("Copy the keys with this move")).toBe(copy);
    expect(/spatium-a is this group.s own generated key/.test(text)).toBe(
      takeOut,
    );
  });

  it("words the acknowledgement for a key that differs", async () => {
    answer = {
      ...BASE,
      keys_differ: ["upd.example.com"],
      required_acknowledgements: ["tsig_key_differs"],
    };
    await pickTarget();

    screen.getByLabelText(/another secret or algorithm in the target group/);
    expect(screen.queryByLabelText(/Copy TSIG key/)).toBeNull();
  });
});
