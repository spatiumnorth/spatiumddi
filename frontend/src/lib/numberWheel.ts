/**
 * The mouse wheel over a focused number box steps its value instead of
 * scrolling, so a TTL typed as 3600 is saved as 3599 (#6915). Chromium and
 * Firefox leave a read-only box alone, so the box is read-only while the
 * wheel event is handled: the page scrolls, and the box keeps its value and
 * its focus (a blur would run the handlers of fields that save on leaving).
 *
 * One listener for the document covers every number box, the ones drawn
 * later and the custom fields with a computed type.
 */
export function keepNumbersOnWheel(doc: Document = document): () => void {
  const onWheel = (e: WheelEvent) => {
    const el = e.target;
    if (
      !(el instanceof HTMLInputElement) ||
      el.type !== "number" ||
      el !== doc.activeElement ||
      el.readOnly
    ) {
      return;
    }
    el.readOnly = true;
    // After the browser's own handling of this event.
    setTimeout(() => {
      el.readOnly = false;
    }, 0);
  };
  const options = { capture: true, passive: true };
  doc.addEventListener("wheel", onWheel, options);
  return () => doc.removeEventListener("wheel", onWheel, options);
}
