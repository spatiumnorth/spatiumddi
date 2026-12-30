import { useEffect, useState } from "react";

import { onCopyFailed } from "@/lib/clipboard";

import { Modal } from "./modal";

/** Shown when `copyOrAlert` could not reach the clipboard (#7225). Mounted
 *  once, at the app's root. The text is offered selected, so a value shown
 *  once can still be copied by hand. */
export function CopyFailedDialog() {
  const [text, setText] = useState<string | null>(null);
  useEffect(() => onCopyFailed(setText), []);
  if (text === null) return null;
  const close = () => setText(null);
  return (
    <Modal title="Copy to clipboard failed" onClose={close}>
      <div className="space-y-4">
        <p role="alert" className="text-sm text-muted-foreground">
          Select the text and copy it manually.
        </p>
        <textarea
          aria-label="Text to copy"
          readOnly
          autoFocus
          onFocus={(e) => e.currentTarget.select()}
          value={text}
          rows={Math.min(10, text.split("\n").length + 1)}
          className="w-full resize-y break-all rounded-md border bg-background px-3 py-1.5 font-mono text-xs focus:outline-none focus:ring-1 focus:ring-ring"
        />
        <div className="flex justify-end">
          <button
            type="button"
            onClick={close}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Close
          </button>
        </div>
      </div>
    </Modal>
  );
}
