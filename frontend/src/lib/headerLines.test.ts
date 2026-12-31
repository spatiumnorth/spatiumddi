/**
 * The "Custom headers" box of a webhook, one `Key: value` a line (#6756). A
 * line without a colon was skipped: the header was not stored, and nothing
 * said so.
 */

import { describe, expect, it } from "vitest";

import { parseHeaderLines } from "./headerLines";

describe("parseHeaderLines (#6756)", () => {
  it.each([
    ["", null],
    ["  \n\n", null],
    ["X-Env: lab", { "X-Env": "lab" }],
    ["\n  X-Env :  lab  \n\nX-Empty:", { "X-Env": "lab", "X-Empty": "" }],
    ["Authorization: Basic a:b", { Authorization: "Basic a:b" }],
    ["X_A.b-1~!: ü", { "X_A.b-1~!": "ü" }],
    ["X-SpatiumDDI: own", { "X-SpatiumDDI": "own" }],
  ])("reads %j", (text, headers) => {
    expect(parseHeaderLines(text)).toEqual(headers);
  });

  it.each([
    ["Authorization Bearer s3cret", /line 1: there is no colon/],
    ["X-Env: lab\n\nAuthorization s3cret", /line 3: there is no colon/],
    [": s3cret", /line 1: there is no name before the colon/],
    ["Authorization Bearer s3cret: x", /line 1: .* is no header name/],
    ["X(Env): s3cret", /line 1: .* is no header name/],
    ["Ä-Env: s3cret", /line 1: .* is no header name/],
    ["x-env: s3cret\nX-B: 1\nX-Env: 2", /line 3: line 1 has this name/],
    ["X-SpatiumDDI-Token: s3cret", /line 1: .* SpatiumDDI's own/],
    ["X-A: 1\nx-spatiumddi-event: s3cret", /line 2: .* SpatiumDDI's own/],
  ])("refuses %j and names the line, not what is in it", (text, reason) => {
    expect(() => parseHeaderLines(text)).toThrow(reason);
    expect(() => parseHeaderLines(text)).not.toThrow(/s3cret/);
  });
});
