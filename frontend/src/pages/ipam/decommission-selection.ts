import type { HostFootprintItem } from "@/lib/api";

/** The rows a commit sends: ticked explicit rows, plus the rows that ride
 *  along with a ticked address. Exported for the test. */
export function selectedItems(
  items: HostFootprintItem[],
  ticked: Set<string>,
): HostFootprintItem[] {
  return items.filter((i) =>
    i.implicit_with ? ticked.has(i.implicit_with) : ticked.has(i.id),
  );
}
