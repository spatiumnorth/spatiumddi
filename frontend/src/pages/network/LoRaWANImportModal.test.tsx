// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ipamApi, lorawanApi } from "@/lib/api";
import { LoRaWANImportModal } from "@/pages/network/LoRaWANImportModal";

function open(onImported = vi.fn()) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <LoRaWANImportModal onClose={vi.fn()} onImported={onImported} />
    </QueryClientProvider>,
  );
  return onImported;
}

const importDisabled = () =>
  screen.getByRole<HTMLButtonElement>("button", { name: "Import" }).disabled;

describe("LoRaWANImportModal", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(ipamApi, "listSpaces").mockResolvedValue([]);
    vi.spyOn(lorawanApi, "importPreview").mockResolvedValue({
      rows: [],
      create_count: 1,
      update_count: 0,
      skip_count: 0,
      error_count: 0,
      max_rows: 2000,
    });
    vi.spyOn(lorawanApi, "importCommit").mockResolvedValue({
      rows: [],
      created: 1,
      updated: 0,
      skipped: 0,
      errors: 0,
      gateway_ids: ["g1"],
    });
  });

  afterEach(cleanup);

  it("imports only what was previewed", async () => {
    const onImported = open();
    const csv = screen.getByLabelText("CSV");
    expect(importDisabled()).toBe(true);

    fireEvent.change(csv, { target: { value: "EUI\n0000000000000001" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await screen.findByText("1 to create");
    expect(importDisabled()).toBe(false);

    // An edit drops the preview, so Import waits for a new one.
    fireEvent.change(csv, { target: { value: "EUI\n0000000000000002" } });
    expect(importDisabled()).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await screen.findByText("1 to create");
    fireEvent.click(screen.getByRole("button", { name: "Import" }));
    await screen.findByText("1 created");
    await waitFor(() => expect(onImported).toHaveBeenCalled());
    expect(lorawanApi.importCommit).toHaveBeenCalledWith(
      expect.objectContaining({
        csv_text: "EUI\n0000000000000002",
        column_map: { gateway_eui: "EUI" },
      }),
    );
  });
});
