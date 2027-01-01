// A date box with a day and no time or year, or a number box holding "12-",
// hands the page an empty value, which reads as left blank: a save then clears
// what is stored (#6918). Only ``validity.badInput`` tells the two apart.

const BOXES = ["date", "datetime-local", "number"]
  .map((type) => `[role="dialog"] input[type="${type}"]`)
  .join(",");

function nameOf(box: HTMLInputElement): string {
  const label =
    box.getAttribute("aria-label") ?? box.labels?.[0]?.textContent?.trim();
  return label ? `“${label}”` : "A date or number box";
}

/**
 * What to say about an unfinished box in the open dialog, or null.
 *
 * A row with its own small Add button marks its box with ``data-unadded``
 * while it holds something: the dialog's Save would drop it (#6919).
 */
export function incompleteBoxMessage(): string | null {
  const unadded = document.querySelector('[role="dialog"] [data-unadded]');
  if (unadded) return unadded.getAttribute("data-unadded");
  for (const box of document.querySelectorAll<HTMLInputElement>(BOXES)) {
    if (!box.validity.badInput) continue;
    const what =
      box.type === "number"
        ? "is not a number. Correct it, or clear the box."
        : box.type === "date"
          ? "is not a complete date. Fill in all of it, or clear the box."
          : "is not a complete date and time. Fill in all of it, or clear the box.";
    return `${nameOf(box)} ${what}`;
  }
  return null;
}

/** For the top of a dialog's save: its error line says what is unfinished. */
export function assertBoxesComplete(): void {
  const message = incompleteBoxMessage();
  if (message) throw new Error(message);
}
