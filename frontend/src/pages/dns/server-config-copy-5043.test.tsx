/**
 * @vitest-environment jsdom
 */
// #5043: the named.conf Copy button did nothing on a plain-HTTP install,
// where navigator.clipboard is undefined.
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { FileViewer } from "./ServerDetailModal";

const CONTENT = 'options { directory "/var/cache/bind"; };';

afterEach(() => vi.restoreAllMocks());

describe("named.conf Copy button on an insecure origin", () => {
  it("copies through the execCommand fallback and shows Copied", async () => {
    Object.defineProperty(navigator, "clipboard", {
      value: undefined,
      configurable: true,
    });
    Object.defineProperty(window, "isSecureContext", {
      value: false,
      configurable: true,
    });
    let selected = "";
    const execCommand = vi.fn(() => {
      const ta = document.querySelector("textarea");
      selected = ta ? ta.value.slice(ta.selectionStart, ta.selectionEnd) : "";
      return true;
    });
    Object.defineProperty(document, "execCommand", {
      value: execCommand,
      configurable: true,
    });
    render(
      <FileViewer
        file={{ path: "/etc/bind/named.conf", content: CONTENT } as never}
      />,
    );
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /copy/i }));
    });
    expect(execCommand).toHaveBeenCalledWith("copy");
    expect(selected).toBe(CONTENT);
    expect(screen.getByRole("button", { name: /copied/i })).toBeTruthy();
  });
});
