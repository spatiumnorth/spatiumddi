/**
 * @vitest-environment jsdom
 *
 * #5169: Approve / Re-key refused with the coded "CA key unreadable" error
 * show its message, and a superadmin can regenerate the CA behind a confirm.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const regenerateCa = vi.fn(() =>
  Promise.resolve({
    old_fingerprint: "a",
    new_fingerprint: "b",
    resigned: 3,
    skipped: 0,
    offline: ["node-c"],
    skipped_hostnames: [] as string[],
  }),
);
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    applianceApprovalApi: { ...actual.applianceApprovalApi, regenerateCa },
  };
});

const { CaKeyUnreadableNotice } = await import("./CaKeyUnreadableNotice");
const { caKeyUnreadable } = await import("./caKeyUnreadable");

afterEach(cleanup);

const coded = {
  response: {
    status: 409,
    data: {
      detail: {
        code: "appliance_ca_key_unreadable",
        message: "Cannot decrypt.",
      },
    },
  },
};

function mount(error: unknown, isSuperadmin = true) {
  const qc = new QueryClient();
  render(
    <QueryClientProvider client={qc}>
      <CaKeyUnreadableNotice error={error} isSuperadmin={isSuperadmin} />
    </QueryClientProvider>,
  );
}

describe("CaKeyUnreadableNotice", () => {
  it("recognises only the coded error", () => {
    expect(caKeyUnreadable(coded)?.message).toBe("Cannot decrypt.");
    expect(caKeyUnreadable({ response: { data: { detail: "x" } } })).toBeNull();
  });

  it("renders nothing for another error", () => {
    mount(new Error("boom"));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows the message and regenerates after the confirm", async () => {
    mount(coded);
    expect(screen.getByRole("alert").textContent).toContain("Cannot decrypt.");
    fireEvent.click(screen.getByText("Regenerate appliance CA…"));
    fireEvent.click(screen.getByLabelText(/I understand/));
    fireEvent.click(screen.getByText("Regenerate CA"));
    const status = await screen.findByRole("status");
    expect(regenerateCa).toHaveBeenCalledTimes(1);
    // Appliances that missed the swap are named, so the operator knows which
    // may need re-pairing.
    expect(status.textContent).toContain("node-c");
  });

  it("offers no button to a non-superadmin", () => {
    mount(coded, false);
    expect(screen.queryByText("Regenerate appliance CA…")).toBeNull();
  });
});
