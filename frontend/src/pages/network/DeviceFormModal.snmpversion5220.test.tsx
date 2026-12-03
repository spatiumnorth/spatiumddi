/**
 * @vitest-environment jsdom
 *
 * The SNMP Version choice is a real single-choice control (#5220): the
 * chosen version is exposed as checked, not by colour alone.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const h = vi.hoisted(() => ({
  update: vi.fn(),
  get: vi.fn(),
  spaces: vi.fn(),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    networkApi: {
      ...actual.networkApi,
      getDevice: (...a: unknown[]) => h.get(...a),
      updateDevice: (...a: unknown[]) => {
        h.update(...a);
        return Promise.resolve({});
      },
    },
    ipamApi: {
      ...actual.ipamApi,
      listSpaces: () => h.spaces(),
    },
  };
});

const { DeviceFormModal } = await import("./DeviceFormModal");

const SPACES = [
  { id: "sp1", name: "space one" },
  { id: "sp2", name: "space two" },
];

beforeEach(() => {
  h.spaces.mockImplementation(() => Promise.resolve(SPACES));
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function open() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DeviceFormModal device={undefined} onClose={() => {}} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("SNMP version radio group (#5220)", { timeout: 30000 }, () => {
  it("exposes the chosen version as checked and moves with arrows", async () => {
    open();
    const group = await screen.findByRole(
      "radiogroup",
      { name: "SNMP version" },
      { timeout: 10000 },
    );
    const radios = within(group).getAllByRole("radio");
    expect(radios.map((r) => r.getAttribute("aria-checked"))).toEqual([
      "false",
      "true",
      "false",
    ]);
    radios[1].focus();
    fireEvent.keyDown(radios[1], { key: "ArrowRight" });
    const after = within(group).getAllByRole("radio");
    expect(after.map((r) => r.getAttribute("aria-checked"))).toEqual([
      "false",
      "false",
      "true",
    ]);
    expect(document.activeElement).toBe(after[2]);
    fireEvent.click(after[0]);
    expect(
      within(group)
        .getAllByRole("radio")
        .map((r) => r.getAttribute("aria-checked")),
    ).toEqual(["true", "false", "false"]);
  });
});
