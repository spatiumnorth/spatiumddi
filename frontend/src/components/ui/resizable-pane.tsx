import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
  type RefObject,
} from "react";
import { ChevronDown } from "lucide-react";

import { useMediaQuery } from "@/hooks/useMediaQuery";
import { cn } from "@/lib/utils";

/** Narrowest a pane may be dragged to: 12rem at the 16px root size. */
export const PANE_MIN_WIDTH = 192;
/** Widest a pane may be dragged to: 40rem, or half the viewport if smaller —
 *  the detail pane beside it must stay usable. */
export const PANE_MAX_WIDTH = 640;
const KEY_STEP = 16;
const KEY_STEP_LARGE = 64;
const STORAGE_PREFIX = "spatium.paneWidth.";

export function clampPaneWidth(width: number, viewportWidth: number): number {
  const max = Math.max(
    PANE_MIN_WIDTH,
    Math.min(PANE_MAX_WIDTH, Math.floor(viewportWidth / 2)),
  );
  return Math.min(max, Math.max(PANE_MIN_WIDTH, Math.round(width)));
}

function readStored(id: string): number | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_PREFIX + id);
    if (raw === null) return null;
    const n = Number(raw);
    return Number.isFinite(n) ? n : null;
  } catch {
    // Private window / blocked storage: fall back to the default width.
    return null;
  }
}

function writeStored(id: string, width: number | null) {
  try {
    if (width === null) window.localStorage.removeItem(STORAGE_PREFIX + id);
    else window.localStorage.setItem(STORAGE_PREFIX + id, String(width));
  } catch {
    // Not persisting is harmless; the width still applies this session.
  }
}

/**
 * Width state for a resizable side pane (#3196): clamped, persisted per
 * `storageKey` in localStorage, reset to `defaultWidth` on demand. Nothing is
 * stored until the user actually resizes, so the default stays whatever the
 * page ships.
 */
export function useResizableWidth(storageKey: string, defaultWidth: number) {
  const vw = () => (typeof window === "undefined" ? 1280 : window.innerWidth);
  const [width, setWidthState] = useState<number>(() => {
    const stored = readStored(storageKey);
    // Absolute bounds only: the viewport cap is applied at render, so a
    // preference larger than this window allows survives the window growing.
    return clampPaneWidth(stored ?? defaultWidth, Infinity);
  });
  const [viewport, setViewport] = useState<number>(vw);

  useEffect(() => {
    const onResize = () => setViewport(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  // The latest width, so a drag can be persisted once when it ends instead
  // of writing localStorage on every pointermove.
  const latest = useRef(width);
  const setWidth = useCallback(
    (next: number, persist = true) => {
      const clamped = clampPaneWidth(next, window.innerWidth);
      latest.current = clamped;
      setWidthState(clamped);
      if (persist) writeStored(storageKey, clamped);
    },
    [storageKey],
  );
  const persist = useCallback(
    () => writeStored(storageKey, latest.current),
    [storageKey],
  );
  const reset = useCallback(() => {
    const clamped = clampPaneWidth(defaultWidth, Infinity);
    latest.current = clamped;
    setWidthState(clamped);
    writeStored(storageKey, null);
  }, [storageKey, defaultWidth]);

  const max = clampPaneWidth(Number.MAX_SAFE_INTEGER, viewport);
  return {
    // Re-clamp on render so a shrunken window never leaves the pane too wide.
    width: clampPaneWidth(width, viewport),
    min: PANE_MIN_WIDTH,
    max,
    setWidth,
    persist,
    reset,
  };
}

/**
 * Phone-width state for a pane (#6063, #6207). Below `md`, where the main
 * sidebar becomes a drawer, the pane folds away behind a button above the
 * detail pane. From `md` up `narrow` is false and nothing here has an effect.
 *
 * The page calls `pick()` when an item is chosen in the pane, gives the pane
 * `fold={fold}`, spreads `detailProps` on the detail pane beside it and adds
 * `detailClassName` to its classes.
 */
export function useFoldingPane(
  /** Accessible name of the current item, or null with nothing selected. */
  current: string | null,
  /** Where focus goes after a pick; the detail pane itself by default. */
  focusRef?: RefObject<HTMLElement | null>,
) {
  // The exact complement of Tailwind's `md`, and false where there is no
  // `matchMedia`, so the wide layout is the fallback.
  const narrow = useMediaQuery("not all and (min-width: 768px)");
  const [open, setOpen] = useState(false);
  const detailRef = useRef<HTMLDivElement>(null);
  const focusDetail = useRef(false);
  useEffect(() => {
    // After a pick from the folded pane: the detail pane is showing again,
    // so move focus there.
    if (open || !focusDetail.current) return;
    focusDetail.current = false;
    (focusRef ?? detailRef).current?.focus();
  }, [open, focusRef]);

  const covering = narrow && open;
  return {
    narrow,
    open,
    setOpen,
    current,
    pick() {
      // Not open: the item was chosen elsewhere, so leave focus alone.
      if (!covering) return;
      focusDetail.current = true;
      setOpen(false);
    },
    detailProps: {
      ref: detailRef,
      tabIndex: narrow ? -1 : undefined,
      // Named after the item, so the focus moved there after a pick says
      // where it landed.
      role: narrow && current ? "region" : undefined,
      "aria-label": narrow ? (current ?? undefined) : undefined,
      // Hidden rather than unmounted under the open pane, so unsaved input
      // survives.
      hidden: covering,
    },
    detailClassName: cn(
      narrow && "min-h-0 min-w-0 focus:outline-none",
      covering && "hidden",
    ),
  };
}

export type FoldingPane = ReturnType<typeof useFoldingPane>;

interface ResizablePaneProps {
  /** Unique per page; the localStorage key suffix. */
  storageKey: string;
  /** Width in px used until the user drags — the pane's old fixed width. */
  defaultWidth: number;
  /** Accessible name of the drag handle, e.g. "Resize IP spaces tree". */
  label: string;
  /** Classes for the pane itself (border, background, overflow, flex). */
  className?: string;
  as?: "div" | "aside";
  /** Folds the pane away below `md`; from `useFoldingPane`. */
  fold?: FoldingPane;
  /** With `fold`: what the toggle button calls the current item. */
  foldName?: string;
  /** Top of the pane. Below `md` it stays above the toggle button. */
  header?: ReactNode;
  children: ReactNode;
}

/**
 * A left-hand tree pane with a draggable right edge. Below `md` there is no
 * handle: with `fold` the pane takes the full width and opens from a button,
 * without it the pane renders at `defaultWidth`.
 */
export function ResizablePane({
  storageKey,
  defaultWidth,
  label,
  className,
  as: Tag = "div",
  fold,
  foldName,
  header,
  children,
}: ResizablePaneProps) {
  const isDesktop = useMediaQuery("(min-width: 768px)");
  const { width, min, max, setWidth, persist, reset } = useResizableWidth(
    storageKey,
    defaultWidth,
  );
  const drag = useRef<{ startX: number; startWidth: number } | null>(null);
  const [dragging, setDragging] = useState(false);

  // The handle unmounts when the window narrows below `md`; a drag in
  // progress at that moment can never see its pointerup, so drop it here
  // rather than leave the body cursor stuck on col-resize.
  if (dragging && !isDesktop) setDragging(false);

  const finishDrag = useCallback(() => {
    if (!drag.current) return;
    drag.current = null;
    setDragging(false);
    persist();
  }, [persist]);

  // Col-resize cursor + no text selection for the length of a drag, even when
  // the pointer is over other elements. Restored when the drag ends, when the
  // pane unmounts mid-drag, and when the window loses focus (alt-tab during a
  // drag may never deliver the pointerup).
  useEffect(() => {
    if (!dragging) return;
    const { cursor, userSelect } = document.body.style;
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
    window.addEventListener("blur", finishDrag);
    return () => {
      window.removeEventListener("blur", finishDrag);
      // Unmounted, or narrowed below `md`, mid-drag: pointerup will never
      // arrive, so end the drag as it would have (no setState: the handle
      // is going away or `dragging` was already cleared).
      if (drag.current) {
        drag.current = null;
        persist();
      }
      document.body.style.cursor = cursor;
      document.body.style.userSelect = userSelect;
    };
  }, [dragging, finishDrag, persist]);

  function onPointerDown(e: ReactPointerEvent<HTMLDivElement>) {
    if (e.button !== 0) return;
    e.preventDefault();
    e.currentTarget.setPointerCapture?.(e.pointerId);
    drag.current = { startX: e.clientX, startWidth: width };
    setDragging(true);
  }
  function onPointerMove(e: ReactPointerEvent<HTMLDivElement>) {
    if (!drag.current || !dragging) return;
    setWidth(drag.current.startWidth + e.clientX - drag.current.startX, false);
  }
  function endDrag(e: ReactPointerEvent<HTMLDivElement>) {
    if (!drag.current) return;
    if (e.currentTarget.hasPointerCapture?.(e.pointerId))
      e.currentTarget.releasePointerCapture(e.pointerId);
    finishDrag();
  }
  function onKeyDown(e: ReactKeyboardEvent<HTMLDivElement>) {
    const step = e.shiftKey ? KEY_STEP_LARGE : KEY_STEP;
    let next: number | null = null;
    if (e.key === "ArrowLeft") next = width - step;
    else if (e.key === "ArrowRight") next = width + step;
    else if (e.key === "Home") next = min;
    else if (e.key === "End") next = max;
    if (next === null) return;
    e.preventDefault();
    setWidth(next);
  }

  const contentId = useId();
  const toggleRef = useRef<HTMLButtonElement>(null);
  const folding = fold?.narrow ? fold : null;

  function onFoldKeyDown(e: ReactKeyboardEvent<HTMLDivElement>) {
    if (e.key !== "Escape" || !folding?.open || e.defaultPrevented) return;
    // A dialog or menu opened from the pane is portalled out of it, but its
    // events still bubble through here; its Escape is its own.
    if (!e.currentTarget.contains(e.target as Node)) return;
    e.preventDefault();
    folding.setOpen(false);
    toggleRef.current?.focus();
  }

  // One element tree at every width, so crossing `md` does not remount the
  // pane's children (and drop their expand / scroll state).
  return (
    <div
      className={cn(
        "flex flex-shrink-0",
        folding && "flex-col border-b bg-card",
        folding?.open && "min-h-0 flex-1 flex-shrink",
      )}
      style={folding ? undefined : { width: isDesktop ? width : defaultWidth }}
      onKeyDown={folding ? onFoldKeyDown : undefined}
    >
      {folding && header}
      {folding && (
        <div className={cn("px-4 py-2", folding.open && "border-b")}>
          <button
            ref={toggleRef}
            type="button"
            aria-expanded={folding.open}
            aria-controls={contentId}
            onClick={() => folding.setOpen(!folding.open)}
            className="flex w-full items-center gap-2 rounded-md border bg-background px-3 py-2 text-left text-sm hover:bg-accent"
          >
            <span className="min-w-0 flex-1 break-words">
              <span className="text-muted-foreground">{foldName}:</span>{" "}
              <span className="font-medium">
                {folding.current ?? "none selected"}
              </span>
            </span>
            <ChevronDown
              className={cn(
                "h-4 w-4 flex-shrink-0",
                folding.open && "rotate-180",
              )}
              aria-hidden="true"
            />
          </button>
        </div>
      )}
      <Tag
        id={fold ? contentId : undefined}
        hidden={folding ? !folding.open : undefined}
        className={cn(
          "min-w-0 flex-1",
          className,
          folding && "min-h-0 border-r-0",
          folding && !folding.open && "hidden",
        )}
      >
        {!folding && header}
        {children}
      </Tag>
      {!folding && isDesktop && (
        // In flow beside the pane's border rather than overlapping it, so the
        // grab strip never covers the tree's scrollbar or the detail pane.
        <div
          role="separator"
          aria-orientation="vertical"
          aria-label={label}
          aria-valuenow={width}
          aria-valuemin={min}
          aria-valuemax={max}
          tabIndex={0}
          title="Drag to resize, double-click to reset"
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={endDrag}
          onPointerCancel={endDrag}
          onLostPointerCapture={endDrag}
          onDoubleClick={reset}
          onKeyDown={onKeyDown}
          className={cn(
            "w-1.5 flex-shrink-0 cursor-col-resize touch-none",
            "hover:bg-primary/30 focus-visible:bg-primary/40 focus-visible:outline-none",
            dragging && "bg-primary/40",
          )}
        />
      )}
    </div>
  );
}
