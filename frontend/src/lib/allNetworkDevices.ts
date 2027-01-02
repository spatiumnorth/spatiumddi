import {
  networkApi,
  type NetworkDeviceListQuery,
  type NetworkDeviceRead,
} from "@/lib/api";

// The route answers 500 rows at most.
const PAGE = 500;

/** Every network device the filters let through, not only one page (#6757):
 *  for the export and for pickers. */
export async function allNetworkDevices(
  filters: Omit<NetworkDeviceListQuery, "page" | "page_size"> = {},
): Promise<NetworkDeviceRead[]> {
  const items: NetworkDeviceRead[] = [];
  for (let page = 1; ; page++) {
    const res = await networkApi.listDevices({
      ...filters,
      page,
      page_size: PAGE,
    });
    items.push(...res.items);
    if (res.items.length === 0 || items.length >= res.total) return items;
  }
}
