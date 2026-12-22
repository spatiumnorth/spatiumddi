/**
 * @vitest-environment jsdom
 *
 * Edit Custom Field applies the choices the operator added or removed onto a
 * fresh read of the field, so a choice another client changed while the dialog
 * was open is not put back (#5390).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { CustomField } from "@/lib/api";

const base: CustomField = {
  id: "f1",
  resource_type: "subnet",
  name: "cf",
  label: "Lbl",
  field_type: "select",
  options: ["Alpha", "Beta"],
  is_required: false,
  is_searchable: false,
  default_value: null,
  display_order: 0,
  description: "",
};

// First get() is the dialog's read, the second is the Save's re-read.
let reads: (CustomField | Error)[] = [];
const getField = vi.fn(() => {
  const r = reads.length > 1 ? reads.shift()! : reads[0];
  return r instanceof Error ? Promise.reject(r) : Promise.resolve(r);
});
const updateField = vi.fn((_id: string, _b: unknown) => Promise.resolve(base));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    customFieldsApi: {
      list: () => Promise.resolve([base]),
      get: () => getField(),
      update: (id: string, b: unknown) => updateField(id, b),
    },
  };
});
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { CustomFieldsPage } = await import("./CustomFieldsPage");

const withOptions = (options: string[]): CustomField => ({ ...base, options });

beforeEach(() => {
  reads = [base];
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function editOptions(value: string, shown = "Alpha, Beta") {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <CustomFieldsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByTitle("Edit"));
  const box = await screen.findByDisplayValue(shown);
  fireEvent.change(box, { target: { value } });
  fireEvent.click(screen.getByRole("button", { name: /^save/i }));
}

describe("#5390", () => {
  it("keeps a choice another client added when the Save added a different one", async () => {
    reads = [base, withOptions(["Alpha", "Beta", "Gamma"])];
    await editOptions("Alpha, Beta, Delta");
    await waitFor(() => expect(updateField).toHaveBeenCalled());
    expect(updateField).toHaveBeenCalledWith("f1", {
      options: ["Alpha", "Beta", "Gamma", "Delta"],
    });
  });

  it("removes only the choice the operator removed", async () => {
    reads = [base, withOptions(["Alpha", "Beta", "Gamma"])];
    await editOptions("Beta");
    await waitFor(() => expect(updateField).toHaveBeenCalled());
    expect(updateField).toHaveBeenCalledWith("f1", {
      options: ["Beta", "Gamma"],
    });
  });

  it("sends nothing when the stored list already holds the operator's change", async () => {
    reads = [base, withOptions(["Alpha", "Beta", "Delta"])];
    await editOptions("Alpha, Beta, Delta");
    await waitFor(() => expect(getField).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByText("Save")).toBeNull());
    expect(updateField).not.toHaveBeenCalled();
  });

  it("sends a reorder when the stored list is unchanged", async () => {
    await editOptions("Beta, Alpha");
    await waitFor(() => expect(updateField).toHaveBeenCalled());
    expect(updateField).toHaveBeenCalledWith("f1", {
      options: ["Beta", "Alpha"],
    });
  });

  it("refuses a reorder, with words, when another client changed the choices", async () => {
    reads = [base, withOptions(["Alpha", "Beta", "Gamma"])];
    await editOptions("Beta, Alpha");
    expect(await screen.findByText(/changed by someone else/)).toBeTruthy();
    expect(updateField).not.toHaveBeenCalled();
  });

  it("says the field no longer exists when the re-read is a 404", async () => {
    reads = [
      base,
      Object.assign(new Error("nf"), { response: { status: 404 } }),
    ];
    await editOptions("Alpha, Beta, Delta");
    expect(await screen.findByText(/no longer exists/)).toBeTruthy();
    expect(updateField).not.toHaveBeenCalled();
  });

  it("treats a choice typed twice as one", async () => {
    reads = [base, withOptions(["Alpha", "Beta", "Gamma"])];
    await editOptions("Alpha, Beta, Delta, Delta");
    await waitFor(() => expect(updateField).toHaveBeenCalled());
    expect(updateField).toHaveBeenCalledWith("f1", {
      options: ["Alpha", "Beta", "Gamma", "Delta"],
    });
  });

  it("says so, and sends nothing, when the field cannot be re-read", async () => {
    reads = [base, new Error("404")];
    await editOptions("Alpha, Beta, Delta");
    expect(await screen.findByText(/Could not re-read the field/)).toBeTruthy();
    expect(updateField).not.toHaveBeenCalled();
  });
});

describe("#5694", () => {
  it("sends a renamed choice where it was typed when nobody else changed the list", async () => {
    reads = [withOptions(["low", "medium", "high"])];
    await editOptions("low, middle, high", "low, medium, high");
    await waitFor(() => expect(updateField).toHaveBeenCalled());
    expect(updateField).toHaveBeenCalledWith("f1", {
      options: ["low", "middle", "high"],
    });
  });

  it("sends a choice typed in front where it was typed", async () => {
    await editOptions("none, Alpha, Beta");
    await waitFor(() => expect(updateField).toHaveBeenCalled());
    expect(updateField).toHaveBeenCalledWith("f1", {
      options: ["none", "Alpha", "Beta"],
    });
  });
});
