import { describe, expect, it } from "vitest";

import { controlPlaneOutage } from "@/lib/control-plane-outage";

const detail = {
  code: "control_plane_outage",
  not_ready: ["node-b"],
  message: "node-b is not Ready.",
};

const answer = (status: number, body: unknown) => ({
  response: { status, data: { detail: body } },
});

describe("controlPlaneOutage (#6608)", () => {
  it("recognises the question by its code", () => {
    expect(controlPlaneOutage(answer(409, detail))).toMatchObject({
      not_ready: ["node-b"],
    });
  });

  it("takes nothing else for the question", () => {
    for (const other of [
      answer(409, detail.message),
      answer(409, { ...detail, code: "schema_rollback_unsafe" }),
      answer(422, detail),
      new Error("network"),
      undefined,
    ])
      expect(controlPlaneOutage(other)).toBeNull();
  });
});
