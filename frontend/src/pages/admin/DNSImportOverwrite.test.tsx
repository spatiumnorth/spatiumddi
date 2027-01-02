// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { OverwriteDetails } from "./DNSImportPage";

const base = {
  refusal: null,
  added: { A: 1 },
  changed: {},
  removed: { A: 2, TXT: 1 },
  unchanged: 4,
  kept: { IPAM: 3 },
  stays: ["bound in IPAM: 1 subnet(s)", "DNSSEC signing and its keys"],
  settings: [],
  notes: ["printer A 10.9.9.9: not imported - IPAM keeps 10.253.70.5"],
};

afterEach(cleanup);

describe("#6662 — what Overwrite does to a zone", () => {
  it("says what is removed, what is kept and what stays", () => {
    const { container } = render(<OverwriteDetails overwrite={base} />);
    const text = container.textContent ?? "";
    expect(text).toContain(
      "Removes (not in the source, hand-made records too): 2 A, 1 TXT",
    );
    expect(text).toContain("Left to their owners: 3 IPAM");
    expect(text).toContain("1 subnet(s); DNSSEC signing");
    expect(screen.getByText(/printer A 10\.9\.9\.9/)).toBeTruthy();
  });

  it("gives the reason when it cannot be done", () => {
    render(
      <OverwriteDetails
        overwrite={{ ...base, refusal: "no records for this zone" }}
      />,
    );
    expect(screen.getByText(/not possible: no records/)).toBeTruthy();
    expect(screen.queryByText(/Removes/)).toBeNull();
  });
});
