/**
 * @vitest-environment jsdom
 *
 * Delete Pool on the pool page counts what the card calls live, not every
 * healthy member (#7300).
 */

import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import type { DNSPool, DNSZone } from "@/lib/api";
import { ConfirmDelete } from "./PoolsView";

const member = (over: object) => ({
  enabled: true,
  last_check_state: "healthy",
  ...over,
});

function show(members: object[]) {
  render(
    <ConfirmDelete
      pool={
        {
          name: "web",
          record_name: "www",
          record_type: "A",
          enabled: true,
          members,
        } as unknown as DNSPool
      }
      zone={{ name: "example.com." } as DNSZone}
      onConfirm={() => {}}
      onClose={() => {}}
      pending={false}
    />,
  );
}

afterEach(cleanup);

describe("Delete Pool on the pool page (#7300)", () => {
  it("claims no published record for members the provider did not take", () => {
    show([
      member({ publish_error: "cf: refused" }),
      member({ family_mismatch: true }),
    ]);
    expect(screen.queryByText(/currently publishes/)).toBeNull();
  });

  it("counts the one that is served", () => {
    show([member({ publish_error: "cf: refused" }), member({})]);
    screen.getByText(/currently publishes 1 record as/);
  });
});
