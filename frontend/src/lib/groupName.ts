/** A table cell for a stored server group: its name, "(current group)" when
 *  the list cannot name it (not readable, or the read failed), "…" while the
 *  list loads and a dash for none. */
export function groupName(
  groupId: string | null | undefined,
  list: { isLoading: boolean; data?: { id: string; name: string }[] },
): string {
  if (!groupId) return "—";
  const found = list.data?.find((g) => g.id === groupId);
  if (found) return found.name;
  return list.isLoading ? "…" : "(current group)";
}
