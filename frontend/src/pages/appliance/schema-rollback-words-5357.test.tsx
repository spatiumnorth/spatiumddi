/**
 * @vitest-environment jsdom
 *
 * #5357: the schema-rollback confirmation names the put-back that works, not
 * a restore the product refuses after the rollback.
 */
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import type { SchemaRollbackCheck } from "@/lib/api";
import { SchemaRollbackWayBack } from "./FleetTab";
import { schemaRollbackAckLabel } from "@/lib/schema-rollback";

afterEach(cleanup);

const base: SchemaRollbackCheck = {
  verdict: "incompatible",
  target_version: "1.0.1",
  target_head: "aaa",
  head_source: "bundled",
  database_revision: "bbb",
  message: "cannot run",
};
const withSnap: SchemaRollbackCheck = {
  ...base,
  pre_upgrade_snapshot: {
    filename: "pre-upgrade-aaa-20261209T101500Z.zip",
    created_at: "2026-12-09T10:15:00Z",
    from_head: "aaa",
    to_head: "bbb",
  },
};

describe("schema rollback confirmation (#5357)", () => {
  it("names the put-back, filename and time when a snapshot matches", () => {
    render(<SchemaRollbackWayBack check={withSnap} hostname="node1" />);
    expect(
      screen.getByText("pre-upgrade-aaa-20261209T101500Z.zip"),
    ).toBeTruthy();
    expect(document.body.textContent).toContain("put-back");
    expect(document.body.textContent).toContain("2026-12-09T10:15:00Z");
    expect(document.body.textContent).not.toContain("restore a copy");
    expect(schemaRollbackAckLabel(withSnap)).toMatch(/put the pre-upgrade/);
  });

  it("says restore is refused and what to do instead without a snapshot", () => {
    render(<SchemaRollbackWayBack check={base} hostname="node1" />);
    const text = document.body.textContent ?? "";
    expect(text).toContain("refused");
    expect(text).toContain("Boot the newer release again");
    expect(text).toContain("node1");
    expect(schemaRollbackAckLabel(base)).not.toMatch(/restore/);
  });
});
