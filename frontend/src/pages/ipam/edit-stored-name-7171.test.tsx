/**
 * @vitest-environment jsdom
 *
 * Edit IP Address over a stored host name the rule refuses (`web_01`, as the
 * reverse DNS sweep named rows before #7171): it does not block the save.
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
import type { ReactNode } from "react";
import type { IPAddress } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : (...args: unknown[]) =>
                    (answers[name]?.[method as string] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { EditAddressModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const k of Object.keys(answers)) delete answers[k];
});

const address = {
  id: "ip-1",
  subnet_id: "sub-1",
  address: "10.0.0.5",
  hostname: "web_01",
  status: "allocated",
  description: "",
  tags: {},
  custom_fields: {},
} as unknown as IPAddress;

function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Edit IP Address with a stored name the rule refuses (#7171)", () => {
  it("can be saved, and still judges a changed name", async () => {
    answers.authApi = {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    };
    answers.ipamApi = { getAddress: () => Promise.resolve(address) };
    open(<EditAddressModal address={address} onClose={() => {}} />);
    const save = await screen.findByRole("button", { name: /^Save/ });
    await waitFor(() => expect(save.hasAttribute("disabled")).toBe(false));
    expect(screen.queryByText(/not a valid host label/)).toBeNull();

    fireEvent.change(screen.getByDisplayValue("web_01"), {
      target: { value: "web_02" },
    });
    expect(screen.getByText(/not a valid host label/)).toBeTruthy();
    expect(save.hasAttribute("disabled")).toBe(true);
  });
});
