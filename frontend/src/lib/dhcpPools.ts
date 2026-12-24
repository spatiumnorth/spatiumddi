/** A DHCP pool as integer bounds. */
export interface PoolBounds {
  type: string;
  startInt: number;
  endInt: number;
}

/** Pool types a DHCP server does not lease from, even inside a dynamic pool. */
const WITHHELD = ["excluded", "reserved"];

/**
 * The pool that decides what `[start, end]` is, or undefined when no pool
 * covers it. An excluded or reserved range inside a dynamic pool wins: the
 * server does not lease from it (#6198), so the addresses are not DHCP-owned.
 */
export function poolCovering<T extends PoolBounds>(
  pools: T[],
  start: number,
  end: number = start,
): T | undefined {
  const covering = pools.filter((p) => p.startInt <= start && end <= p.endInt);
  return covering.find((p) => WITHHELD.includes(p.type)) ?? covering[0];
}
