/**
 * @vitest-environment jsdom
 *
 * #7581: Test Connection in Add Network Device stores the device; the dialog
 * then edits that row, so nothing is created twice and a correction is stored.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const h = vi.hoisted(() => ({
  create: vi.fn(),
  update: vi.fn(),
  test: vi.fn(),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    networkApi: {
      ...actual.networkApi,
      createDevice: (...a: unknown[]) => h.create(...a),
      updateDevice: (...a: unknown[]) => h.update(...a),
      testConnection: (...a: unknown[]) => h.test(...a),
    },
  };
});

vi.mock("@/components/ipam/space-picker", () => ({
  IPSpacePicker: ({ onChange }: { onChange: (v: string) => void }) => (
    <button type="button" onClick={() => onChange("sp1")}>
      pick space
    </button>
  ),
}));

const { DeviceFormModal } = await import("./DeviceFormModal");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function row(body: Record<string, unknown>) {
  const rest = { ...body };
  delete rest.community;
  return { ...rest, id: "d1", has_community: true };
}

describe("Add Device after Test Connection (#7581)", { timeout: 30000 }, () => {
  it("stores once and saves the corrected address into that device", async () => {
    let held: Record<string, unknown> = {};
    h.create.mockImplementation((body) => {
      held = row(body);
      return Promise.resolve(held);
    });
    h.update.mockImplementation((_id, body) => {
      held = row({ ...held, ...body });
      return Promise.resolve(held);
    });
    h.test.mockResolvedValue({
      success: false,
      error_kind: "timeout",
      error_message: "no answer",
      elapsed_ms: 1,
    });
    const onClose = vi.fn();
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DeviceFormModal onClose={onClose} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.change(screen.getByPlaceholderText("core-sw-01"), {
      target: { value: "sw-lab" },
    });
    const address = screen.getByPlaceholderText("10.0.0.1");
    fireEvent.change(address, { target: { value: "192.0.2.77" } });
    fireEvent.click(screen.getByText("pick space"));
    fireEvent.click(screen.getByText("Test Connection"));
    fireEvent.click(screen.getByRole("button", { name: "Save and test" }));
    await screen.findByText(/no answer/);

    fireEvent.change(address, { target: { value: "192.0.2.78" } });
    fireEvent.click(screen.getByText("Test Connection"));
    await waitFor(() => expect(h.test).toHaveBeenCalledTimes(2));
    // The community typed here goes along with the new address.
    expect(h.update).toHaveBeenCalledWith(
      "d1",
      expect.objectContaining({
        ip_address: "192.0.2.78",
        community: "public",
      }),
    );

    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(h.create).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/already exists/)).toBeNull();
  });
});
