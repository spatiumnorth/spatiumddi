/**
 * @vitest-environment jsdom
 *
 * #7225: a Copy that cannot reach the clipboard (a plain-HTTP install) says so
 * in the console's own dialog, with the text there to select.
 */
import { afterEach, describe, expect, it } from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { CopyFailedDialog } from "@/components/ui/copy-failed-dialog";
import { copyOrAlert } from "./clipboard";

afterEach(cleanup);

describe("copyOrAlert when the clipboard is refused", () => {
  it("offers the text, selected, and closes", async () => {
    // jsdom has no clipboard and no execCommand: both paths fail.
    render(<CopyFailedDialog />);
    let ok = true;
    await act(async () => {
      ok = await copyOrAlert("shown-once-secret");
    });
    expect(ok).toBe(false);
    const field = screen.getByRole<HTMLTextAreaElement>("textbox", {
      name: "Text to copy",
    });
    expect(field.value).toBe("shown-once-secret");
    expect(document.activeElement).toBe(field);
    expect(field.selectionStart).toBe(0);
    expect(field.selectionEnd).toBe(field.value.length);
    expect(screen.getByRole("alert").textContent).toContain("copy it manually");
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});
