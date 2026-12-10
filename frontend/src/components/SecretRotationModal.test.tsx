/**
 * @vitest-environment jsdom
 *
 * Rotation policy + rotate now for a token or webhook secret (#4738).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";

import { SecretRotationModal } from "@/components/SecretRotationModal";

afterEach(cleanup);

function setup(over: Partial<Parameters<typeof SecretRotationModal>[0]> = {}) {
  const props = {
    title: "Token rotation",
    subject: "ci-token",
    noun: "token",
    initialDays: null as number | null,
    initialOverlap: 7,
    nextRotationAt: null,
    overlapEndsAt: null,
    pickupPending: false,
    needsStepup: true,
    onSavePolicy: vi.fn().mockResolvedValue(undefined),
    onRotate: vi.fn().mockResolvedValue(undefined),
    onCollect: vi.fn().mockResolvedValue(undefined),
    onClose: vi.fn(),
    ...over,
  };
  render(<SecretRotationModal {...props} />);
  return props;
}

describe("SecretRotationModal", () => {
  it("saves a schedule with its overlap, and null when switched off", async () => {
    const p = setup();
    fireEvent.click(screen.getByLabelText("Rotate on a schedule"));
    fireEvent.change(screen.getByLabelText(/Rotate every/), {
      target: { value: "30" },
    });
    fireEvent.change(screen.getByLabelText(/Overlap window/), {
      target: { value: "5" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(p.onSavePolicy).toHaveBeenCalledWith(30, 5));

    fireEvent.click(screen.getByLabelText("Rotate on a schedule"));
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() =>
      expect(p.onSavePolicy).toHaveBeenLastCalledWith(null, 5),
    );
  });

  it("refuses an out-of-range overlap before calling the API", () => {
    const p = setup();
    fireEvent.change(screen.getByLabelText(/Overlap window/), {
      target: { value: "0" },
    });
    expect(
      (screen.getByRole("button", { name: "Save policy" }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    expect(p.onSavePolicy).not.toHaveBeenCalled();
  });

  it("rotate now needs the step-up, then closes the dialog", async () => {
    const p = setup();
    const rotate = screen.getByRole("button", {
      name: /Rotate now/,
    }) as HTMLButtonElement;
    expect(rotate.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/Password/), {
      target: { value: "pw" },
    });
    expect(rotate.disabled).toBe(false);
    fireEvent.click(rotate);
    await waitFor(() =>
      expect(p.onRotate).toHaveBeenCalledWith(7, {
        stepup_password: "pw",
        stepup_totp_code: null,
      }),
    );
    await waitFor(() => expect(p.onClose).toHaveBeenCalled());
  });

  it("shows a refusal inside the dialog and stays open", async () => {
    const p = setup({
      needsStepup: false,
      onRotate: vi.fn().mockRejectedValue(new Error("already rotated")),
    });
    fireEvent.click(screen.getByRole("button", { name: /Rotate now/ }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(p.onClose).not.toHaveBeenCalled();
  });

  it("offers one-time collection of an uncollected rotation", async () => {
    const p = setup({
      pickupPending: true,
      alreadyRotated: true,
      overlapEndsAt: "2030-01-01T00:00:00Z",
      needsStepup: false,
    });
    expect(screen.queryByRole("button", { name: /Rotate now/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Collect new token" }));
    await waitFor(() => expect(p.onCollect).toHaveBeenCalled());
  });
});
