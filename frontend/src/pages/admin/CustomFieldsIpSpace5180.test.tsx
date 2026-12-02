/**
 * @vitest-environment jsdom
 *
 * An IP space keeps no custom fields (#5180): New Field does not offer it,
 * while a definition that already exists stays listed so it can be deleted.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const legacy = {
  id: "1",
  resource_type: "ip_space",
  name: "legacy",
  label: "Legacy",
  field_type: "text",
  options: null,
  is_required: false,
  is_searchable: false,
  default_value: null,
  display_order: 0,
  description: "",
};

vi.mock("@/lib/api", () => ({
  authApi: {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  },
  customFieldsApi: { list: () => Promise.resolve([legacy]) },
  formatApiError: (e: unknown) => String(e),
}));

const { CustomFieldsPage } = await import("./CustomFieldsPage");

afterEach(() => cleanup());

describe("Custom Fields, IP Space (#5180)", () => {
  it("does not offer IP Space for a new field but lists an existing one", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <CustomFieldsPage />
      </QueryClientProvider>,
    );
    expect(await screen.findByText("legacy")).toBeTruthy();
    fireEvent.click(await screen.findByRole("button", { name: /New Field/ }));
    const sel = (await screen.findByLabelText(
      "Resource Type",
    )) as HTMLSelectElement;
    const values = Array.from(sel.options).map((o) => o.value);
    expect(values).toEqual(["ip_block", "subnet", "ip_address"]);
  });
});
