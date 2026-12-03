/** @vitest-environment jsdom */
import { useState } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { BulkCustomFieldsSection } from "./BulkCustomFieldsSection";
import { bulkCustomFieldChanges } from "./bulk-custom-fields";
import type { CustomField } from "@/lib/api";

const defs = [
  { name: "flag", label: "Flag", field_type: "boolean" },
  { name: "n", label: "Num", field_type: "number" },
] as unknown as CustomField[];

let latest: Record<string, unknown> = {};

function Harness() {
  const [optIn, setOptIn] = useState<Record<string, boolean>>({});
  const [values, setValues] = useState<Record<string, unknown>>({});
  latest = bulkCustomFieldChanges(optIn, values);
  return (
    <BulkCustomFieldsSection
      definitions={defs}
      enabled
      onEnabledChange={() => {}}
      optIn={optIn}
      onOptInChange={setOptIn}
      values={values}
      onValuesChange={setValues}
      target="subnets"
    />
  );
}

describe("bulk custom fields boolean (#5159)", () => {
  it("a ticked boolean left as drawn is written false, not removed", () => {
    render(<Harness />);
    fireEvent.click(screen.getByLabelText("Flag"));
    expect(latest).toEqual({ flag: false });
  });

  it("an unticked field is not in the payload", () => {
    render(<Harness />);
    expect(latest).toEqual({});
  });

  it("false and 0 survive; empty string is still a removal", () => {
    expect(
      bulkCustomFieldChanges(
        { a: true, b: true, c: true },
        { a: false, b: 0, c: "" },
      ),
    ).toEqual({ a: false, b: 0, c: null });
  });
});
