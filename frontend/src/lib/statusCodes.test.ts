import { describe, expect, it } from "vitest";
import { formatStatusCodes, parseStatusCodes } from "./statusCodes";

describe("expected status codes (#6752)", () => {
  it("reads a range and a class as all of their codes", () => {
    const range = parseStatusCodes("200-299") as { codes: number[] };
    expect(range.codes).toHaveLength(100);
    const cls = parseStatusCodes("2xx, 404") as { codes: number[] };
    expect(cls.codes).toHaveLength(101);
    expect(cls.codes).toContain(404);
    expect(parseStatusCodes("200;204")).toEqual({ codes: [200, 204] });
  });

  it("refuses what it cannot read instead of dropping it", () => {
    for (const text of ["2x, 404", "200, abc", "99", "299-200", "5353x"])
      expect(parseStatusCodes(text)).toHaveProperty("error");
  });

  it("shows a long run as a range and a short one as codes", () => {
    const codes = parseStatusCodes("2xx,301,302") as { codes: number[] };
    expect(formatStatusCodes(codes.codes)).toBe("200-299,301,302");
    expect(formatStatusCodes([200, 201, 202])).toBe("200,201,202");
  });
});
