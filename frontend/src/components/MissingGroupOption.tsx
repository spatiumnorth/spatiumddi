/** The `<option>` for a stored server group when the list cannot hold it (the
 *  role may not read it, or the read failed), so the select does not draw its
 *  empty choice over a group the row has (#6389). Nothing is shown while the
 *  list is still loading. */
export function MissingGroupOption({
  groupId,
  list,
}: {
  groupId: string | null | undefined;
  list: { isLoading: boolean; data?: { id: string }[] };
}) {
  if (!groupId || list.isLoading) return null;
  if (list.data?.some((g) => g.id === groupId)) return null;
  return <option value={groupId}>(current group)</option>;
}
