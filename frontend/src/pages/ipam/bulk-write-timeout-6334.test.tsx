// @vitest-environment jsdom
/**
 * A 504 from the web server is not a failed write: the API goes on. The
 * dialogs read the lists again, say so, and offer no second run (#6334).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WORK_GOES_ON, workGoesOn } from "@/lib/long-write";

const gatewayTimeout = {
  response: {
    status: 504,
    data: { detail: "The api did not answer in time; retry shortly." },
  },
};

const bulkDelete = vi.fn(() => Promise.reject(gatewayTimeout));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    ipamApi: { ...actual.ipamApi, bulkDeleteAddresses: bulkDelete },
  };
});

const { BulkDeleteAddressesModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("a bulk write behind a 504 (#6334)", () => {
  it("says the work goes on, reads the list again and cannot be run twice", async () => {
    const client = new QueryClient();
    const reread = vi.spyOn(client, "invalidateQueries");
    render(
      <QueryClientProvider client={client}>
        <BulkDeleteAddressesModal
          ipIds={["a", "b"]}
          subnetId="s"
          onClose={() => {}}
          onDone={() => {}}
        />
      </QueryClientProvider>,
    );
    const button = screen.getByRole("button", { name: "Mark as orphan" });
    fireEvent.click(button);
    expect((await screen.findByRole("alert")).textContent).toBe(WORK_GOES_ON);
    expect(button).toHaveProperty("disabled", true);
    await vi.waitFor(() =>
      expect(reread).toHaveBeenCalledWith({ queryKey: ["addresses", "s"] }),
    );
  });

  it("reads again later too, and only for a 504", () => {
    vi.useFakeTimers();
    const reread = vi.fn();
    expect(workGoesOn({ response: { status: 409 } }, reread)).toBe(false);
    vi.runAllTimers();
    expect(reread).not.toHaveBeenCalled();
    expect(workGoesOn(gatewayTimeout, reread)).toBe(true);
    vi.runAllTimers();
    expect(reread).toHaveBeenCalledTimes(4);
  });
});
