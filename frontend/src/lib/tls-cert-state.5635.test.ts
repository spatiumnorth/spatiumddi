import { describe, expect, it } from "vitest";
import { fmtDateTime, nextRunLabel } from "./tls-cert-state";

describe("nextRunLabel (#5635)", () => {
  const iso = "2030-01-01T00:00:00Z";
  it("shows the time while enabled", () => {
    expect(nextRunLabel(true, fmtDateTime, iso)).toBe(fmtDateTime(iso));
  });
  it("shows a dash when switched off, whatever is stored", () => {
    expect(nextRunLabel(false, fmtDateTime, iso)).toBe("— (switched off)");
  });
});
