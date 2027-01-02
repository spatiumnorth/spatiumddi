/**
 * @vitest-environment jsdom
 *
 * #7266: the DNS import review names the zones that are live at a hosted
 * provider of the target group, which the commit refuses.
 */

import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import type { DNSImportPreview, DNSImportedZone } from "@/lib/api";
import { PreviewPanel } from "./DNSImportPage";

afterEach(cleanup);

const zone = (name: string): DNSImportedZone => ({
  name,
  zone_type: "primary",
  kind: "forward",
  soa: null,
  records: [],
  view_name: null,
  forwarders: [],
  skipped_record_types: {},
  parse_warnings: [],
  foreign_apex_ns: [],
});

describe("DNS import review, a zone live at the provider (#7266)", () => {
  it("says which zone is not imported and why, and leaves the others new", () => {
    const preview = {
      source: "bind9",
      zones: [zone("example.com."), zone("example.net.")],
      conflicts: [],
      warnings: [],
      total_records: 0,
      record_type_histogram: {},
      provider_refusals: { "example.com.": "cf: the zone holds records" },
    } as unknown as DNSImportPreview;
    render(
      <PreviewPanel
        preview={preview}
        decisions={{}}
        setDecisions={() => {}}
        conflictByZone={new Map()}
        onCommit={() => {}}
        committing={false}
        onReset={() => {}}
      />,
    );
    expect(screen.getByText(/cf: the zone holds records/)).toBeTruthy();
    expect(screen.getAllByText("not imported")).toHaveLength(1);
    expect(screen.getAllByText("new")).toHaveLength(1);
  });
});
