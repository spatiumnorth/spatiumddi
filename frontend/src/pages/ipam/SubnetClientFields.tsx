import { Field, inputCls } from "@/pages/dhcp/_shared";

/** A subnet's own client settings (#7218), in New and Edit Subnet. */
export function SubnetClientFields({
  domainName,
  dnsServers,
  onDomainNameChange,
  onDnsServersChange,
}: {
  domainName: string;
  dnsServers: string;
  onDomainNameChange: (next: string) => void;
  onDnsServersChange: (next: string) => void;
}) {
  return (
    <div className="space-y-3">
      <Field
        label="Domain name"
        hint="Sent to DHCPv4 clients (option 15) and DHCPv6 clients (domain search) by scopes that set none of their own, and in IPv6 router advertisements."
      >
        <input
          className={inputCls}
          value={domainName}
          onChange={(e) => onDomainNameChange(e.target.value)}
          placeholder="e.g. floor1.example.net"
        />
      </Field>
      <Field
        label="DNS servers (router advertisement only)"
        hint="Only the IPv6 addresses are used, in router advertisements. DHCP clients are not sent these: set DNS Servers on the scope."
      >
        <input
          className={inputCls}
          value={dnsServers}
          onChange={(e) => onDnsServersChange(e.target.value)}
          placeholder="e.g. 2001:db8::53"
        />
      </Field>
    </div>
  );
}
