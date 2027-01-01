import { ListReadError } from "@/components/ui/list-read-error";
import type { DHCPServerDenyEntries } from "@/lib/api";

function ReadState({ server }: { server: DHCPServerDenyEntries }) {
  if (!server.read_at) {
    return <span>not read yet: Sync leases on the server reads it</span>;
  }
  return (
    <span>
      Deny list {server.enabled ? "on" : "off"}, read{" "}
      {new Date(server.read_at).toLocaleString()}
    </span>
  );
}

/**
 * Deny entries on each Windows DHCP server that SpatiumDDI does not treat as
 * its own (#6180). Read-only: SpatiumDDI never changes or removes them.
 */
export function ServerDenyEntries({
  servers,
  error,
}: {
  servers: DHCPServerDenyEntries[];
  error: unknown;
}) {
  if (error) {
    return (
      <div className="rounded-lg border p-3 text-sm">
        <ListReadError error={error} what="the other entries on the servers" />
      </div>
    );
  }
  if (servers.length === 0) return null;
  return (
    <section className="space-y-2">
      <div>
        <h3 className="text-sm font-semibold">Other entries on the server</h3>
        <p className="text-xs text-muted-foreground">
          Windows DHCP Deny list entries that SpatiumDDI does not recognise as
          its own: added on the server, or left by a release before 1.1.2 and no
          longer matching a block, such as one deleted before the upgrade.
          SpatiumDDI leaves them alone. A block turns the Deny list on, so these
          are enforced too. Remove them on the Windows server.
        </p>
      </div>
      {servers.map((server) => (
        <div key={server.server_id} className="rounded-lg border">
          <div className="flex flex-wrap items-baseline gap-x-2 border-b bg-muted/30 px-3 py-2 text-xs">
            <span className="font-medium">{server.server_name}</span>
            <span className="text-muted-foreground">
              <ReadState server={server} />
            </span>
          </div>
          {server.error && (
            <p
              role="alert"
              className="break-words px-3 py-2 text-xs text-destructive"
            >
              The last sync failed, so this may be out of date: {server.error}
            </p>
          )}
          {server.entries.length === 0 ? (
            server.read_at && (
              <p className="px-3 py-2 text-xs text-muted-foreground">
                No other entries.
              </p>
            )
          ) : (
            <table className="w-full table-fixed text-xs">
              <thead>
                <tr className="border-b">
                  <th className="w-40 px-3 py-2 text-left font-medium">MAC</th>
                  <th className="px-3 py-2 text-left font-medium">
                    Description
                  </th>
                </tr>
              </thead>
              <tbody>
                {server.entries.map((e) => (
                  <tr
                    key={e.mac_address}
                    className="border-b align-top last:border-0"
                  >
                    <td className="break-all px-3 py-2 font-mono">
                      {e.mac_address}
                    </td>
                    <td className="break-words px-3 py-2 text-muted-foreground">
                      {e.description || "—"}
                      {e.also_blocked && (
                        <span className="mt-0.5 block text-amber-700 dark:text-amber-400">
                          Also blocked here. Removing the block leaves this
                          entry.
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      ))}
    </section>
  );
}
