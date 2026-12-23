/** @vitest-environment jsdom */
import { useState, type ReactNode } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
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

/** The section asks who is signed in (#6027); answer it up front. */
function Providers({ children }: { children: ReactNode }) {
  const [qc] = useState(() => {
    const client = new QueryClient({
      defaultOptions: { queries: { staleTime: Infinity } },
    });
    client.setQueryData(["auth-me"], { is_tenant_user: false });
    return client;
  });
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
}

/** The value checkbox drawn under a ticked field. */
function valueBox(label: string): HTMLInputElement {
  const row = screen.getByLabelText(label).closest("div");
  const box = row?.querySelector<HTMLInputElement>(
    '.pl-5 input[type="checkbox"]',
  );
  if (!box) throw new Error(`no value box under ${label}`);
  return box;
}

describe("bulk custom fields boolean (#5159)", () => {
  it("a ticked boolean left as drawn is written false, not removed", () => {
    render(<Harness />, { wrapper: Providers });
    fireEvent.click(screen.getByLabelText("Flag"));
    expect(latest).toEqual({ flag: false });
  });

  it("the value box draws the stored value, and clicks change it", () => {
    render(<Harness />, { wrapper: Providers });
    fireEvent.click(screen.getByLabelText("Flag"));
    const box = valueBox("Flag");
    expect(box.checked).toBe(false);
    fireEvent.click(box);
    expect(valueBox("Flag").checked).toBe(true);
    expect(latest).toEqual({ flag: true });
    // Unticking the field and ticking it again keeps the value it showed.
    fireEvent.click(screen.getByLabelText("Flag"));
    expect(latest).toEqual({});
    fireEvent.click(screen.getByLabelText("Flag"));
    expect(valueBox("Flag").checked).toBe(true);
    expect(latest).toEqual({ flag: true });
  });

  it("an unticked field is not in the payload", () => {
    render(<Harness />, { wrapper: Providers });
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
