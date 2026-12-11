import { usePermissions } from "@/hooks/usePermissions";

/**
 * #5099 — a DHCP server in no group cannot show group-scoped settings.
 * Attaching it to a group is the server's Edit, which (like its route,
 * `PUT /dhcp/servers/{id}`) takes a superadmin, so only a superadmin is
 * told to do it.
 */
export function UngroupedServerNote({ what }: { what: string }) {
  const { isSuperadmin } = usePermissions();
  return (
    <p className="p-6 text-center text-sm text-muted-foreground">
      {isSuperadmin
        ? `${what} are configured on the server group — attach this server to a group first.`
        : `${what} are configured on the server group, and this server is in none. A superadmin can attach it to a group.`}
    </p>
  );
}
