import type {
  Active,
  Announcements,
  DndContextProps,
  Over,
} from "@dnd-kit/core";

/** Screen-reader support for the console's dnd-kit contexts (#5406).
 *
 *  The sensors are a PointerSensor plus a KeyboardSensor, so the library's
 *  stock instructions ("press the space bar to pick up…") are true; what the
 *  stock announcements get wrong is the names, which read the internal id
 *  ("Draggable item subnet:<uuid> was moved over droppable area
 *  block-drop:<uuid>"). `labelOf` returns what the operator sees for a
 *  draggable or droppable (a CIDR, a site name); an unknown item is spoken as
 *  `fallback` rather than as its id. */
export function dndAccessibility(
  labelOf: (item: Active | Over) => string | undefined,
  fallback: string,
): NonNullable<DndContextProps["accessibility"]> {
  const name = (item: Active | Over | null) =>
    (item && labelOf(item)) || fallback;
  const announcements: Announcements = {
    onDragStart: ({ active }) => `Picked up ${name(active)}.`,
    onDragOver: ({ active, over }) =>
      over
        ? `${name(active)} is over ${name(over)}.`
        : `${name(active)} is not over a drop target.`,
    onDragEnd: ({ active, over }) =>
      over
        ? `${name(active)} was dropped on ${name(over)}.`
        : `${name(active)} was dropped.`,
    onDragCancel: ({ active }) =>
      `Dragging was cancelled. ${name(active)} was not moved.`,
  };
  return { announcements };
}
