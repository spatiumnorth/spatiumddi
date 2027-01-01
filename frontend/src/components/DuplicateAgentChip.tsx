/**
 * Chip for a DNS (#2044) or DHCP (#3143) server that two live agent
 * processes are polling as.
 *
 * A cloned VM or a copied agent state directory keeps the same agent_id, so
 * two agents share one server row. The control plane serves only the most
 * recent one and refuses the other, which keeps answering from its last
 * cached configuration while heartbeating normally — nothing else on the row
 * looks wrong. A second machine under the same server name (#7220) is the
 * other case: the first is served and the second gets no configuration.
 * Renders nothing unless an episode is current; the same reading
 * raises the `dns_agent_duplicate_instance` / `dhcp_agent_duplicate_instance`
 * alert.
 */
export function DuplicateAgentChip({
  server,
  kind = "DNS",
  className = "",
}: {
  server: {
    duplicate_agent?: boolean;
    duplicate_agent_since?: string | null;
    duplicate_agent_ip?: string | null;
  };
  /** Which agent family the server row belongs to, for the tooltip. */
  kind?: "DNS" | "DHCP";
  className?: string;
}) {
  if (!server.duplicate_agent) return null;
  const where = server.duplicate_agent_ip
    ? ` The refused agent last asked from ${server.duplicate_agent_ip}.`
    : "";
  const since = server.duplicate_agent_since
    ? `\n\nSince ${new Date(server.duplicate_agent_since).toLocaleString()}.`
    : "";
  const title =
    `A second ${kind} agent is claiming this server. Only one is served; the other is refused.` +
    where +
    "\n\nA cloned VM or a copied agent state directory keeps the same agent_id: the refused agent keeps serving a configuration that no longer changes. Stop it, or clear its state directory so it registers as a server of its own." +
    "\n\nA second machine given the same server name gets no configuration at all: give it a name of its own, and clear its agent state directory if it has run as this server before." +
    since;
  return (
    <span
      className={`inline-flex items-center rounded bg-rose-500/15 px-1.5 py-0.5 text-[11px] font-medium text-rose-700 dark:text-rose-400 ${className}`}
      title={title}
    >
      Duplicate agent
    </span>
  );
}
