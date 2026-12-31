/**
 * @vitest-environment jsdom
 *
 * Sync with server says which damaged rows it corrects or removes (#6168).
 */
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { SyncResultModal } from "./DNSPage";

afterEach(cleanup);

const row = {
  name: "town",
  record_type: "TXT",
  value: "Zürich café",
  old_name: "town",
  old_value: "Z?rich caf?",
};

describe("Sync with server repaired records", () => {
  it("lists the corrected and the removed rows", () => {
    render(
      <SyncResultModal
        zoneName="example.com."
        drivers={["windows_dns"]}
        onClose={() => {}}
        result={{
          ok: true,
          server_records: 1,
          existing_in_db: 1,
          imported: 0,
          skipped_unsupported: 0,
          imported_records: [],
          repaired_records: [
            { ...row, action: "repaired" },
            { ...row, action: "removed", old_value: "Z?rich" },
          ],
          push_candidates: 0,
          pushed: 0,
          pushed_records: [],
          push_errors: [],
        }}
      />,
    );
    expect(screen.getByText(/stored damaged \(2\)/)).toBeTruthy();
    expect(screen.getByText("Zürich café")).toBeTruthy();
    expect(screen.getByText(/right record is already there/)).toBeTruthy();
    expect(screen.queryByText(/Already in sync/)).toBeNull();
  });
});
