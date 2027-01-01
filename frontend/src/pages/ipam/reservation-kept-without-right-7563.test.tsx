/**
 * @vitest-environment jsdom
 *
 * #7563 - a user who may change addresses but not delete DHCP reservations is
 * not told that a change of status deletes one.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  const pending = () => new Promise(() => {});
  const mocked: Record<string, unknown> = { ...actual };
  for (const [name, value] of Object.entries(actual)) {
    if (name.endsWith("Api") && value && typeof value === "object") {
      mocked[name] = new Proxy(value, {
        get:
          (_, key: string) =>
          (...args: unknown[]) =>
            answers[name]?.[key]?.(...args) ?? pending(),
      });
    }
  }
  return mocked;
});

const { BulkEditAddressesModal } = await import("./IPAMPage");

afterEach(cleanup);

function bulk(actions: string[]) {
  answers.authApi = {
    myPermissions: () =>
      Promise.resolve({
        is_superadmin: false,
        grants: actions.map((action) => ({
          action,
          resource_type: "dhcp_static",
          resource_id: null,
        })),
      }),
  };
  render(
    <QueryClientProvider client={new QueryClient()}>
      <BulkEditAddressesModal
        ipIds={["a", "b"]}
        reservationCount={1}
        onClose={() => {}}
        onDone={() => {}}
      />
    </QueryClientProvider>,
  );
  fireEvent.click(screen.getByRole("checkbox", { name: "Status" }));
}

describe("Bulk edit of the status with a reservation (#7563)", () => {
  it("says the reservation stays without the right to delete it", async () => {
    bulk(["write"]);

    expect(await screen.findByText(/stays and is still served/)).toBeTruthy();
    expect(screen.queryByText(/which this deletes/)).toBeNull();
  });

  it("says it is deleted with that right", async () => {
    bulk(["write", "delete"]);

    expect(await screen.findByText(/which this deletes/)).toBeTruthy();
    expect(screen.queryByText(/stays and is still served/)).toBeNull();
  });
});
