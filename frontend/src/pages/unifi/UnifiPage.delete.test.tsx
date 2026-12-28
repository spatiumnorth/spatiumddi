/**
 * @vitest-environment jsdom
 *
 * A refused controller delete shows its reason (#6834): the API answers 409
 * while an E911 location is bound to one of the controller's VLANs.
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

const REASON =
  "Cannot delete UniFi controller 'hq': E911 location binding(s) still point at it";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const answers: Record<string, unknown> = {
    "unifiApi.listControllers": async () => [
      {
        id: "c1",
        name: "hq",
        description: "",
        mode: "local",
        host: "192.0.2.10",
        port: 443,
        enabled: true,
      },
    ],
    "unifiApi.deleteController": async () => {
      throw { response: { status: 409, data: { detail: REASON } } };
    },
    "authApi.myPermissions": async () => ({ is_superadmin: true, grants: [] }),
  };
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
                : (answers[`${name}.${method}`] ?? pending),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { UnifiPage } = await import("./UnifiPage");

afterEach(cleanup);

describe("Delete UniFi Controller", () => {
  it("shows why the delete was refused and stays open", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/unifi"]}>
          <UnifiPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const open = (await screen.findByRole("button", {
      name: "Delete",
    })) as HTMLButtonElement;
    await waitFor(() => expect(open.disabled).toBe(false));
    fireEvent.click(open);
    // The dialog says beforehand that a bound VLAN stops the delete.
    expect(screen.getByText(/bound to one of its VLANs/)).toBeTruthy();
    fireEvent.click(
      await screen.findByRole("checkbox", { name: /I understand/ }),
    );
    const buttons = screen.getAllByRole("button", { name: "Delete" });
    fireEvent.click(buttons[buttons.length - 1]);

    expect(await screen.findByText(REASON)).toBeTruthy();
    expect(screen.getByText("Delete UniFi Controller")).toBeTruthy();
  });
});
