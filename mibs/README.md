# SpatiumDDI MIBs

SNMP MIB modules for SpatiumDDI, written in SMIv2 (RFC 2578, 2579, 2580) and
reviewed against the RFC 4181 checklist.

| File | Module | What it holds |
|---|---|---|
| `SPATIUM-SMI.mib` | `SPATIUM-SMI` | The root of the Spatium North Inc. enterprise subtree: product identities (`sysObjectID` values), the MIB registration arc, agent capabilities and an experimental arc. No managed objects. |
| `SPATIUMDDI-MIB.mib` | `SPATIUMDDI-MIB` | The managed objects and notifications: platform and A/B slot state, roles and their health, host-config apply status, DNS and DHCP status and counters, per-scope and per-pool DHCP occupancy, DHCP HA state. |

Both are rooted at `1.3.6.1.4.1.67298`, the Private Enterprise Number IANA
assigned to Spatium North Inc. One file per module, named after the module.

```
1.3.6.1.4.1.67298                spatium
  .1  spatiumProducts            sysObjectID values
      .1 spatiumDdiAppliance
      .2 spatiumDdiDnsNode
      .3 spatiumDdiDhcpNode
      .4 spatiumDdiControlPlane
  .2  spatiumMibs
      .1 spatiumDdiMIB           Objects(1) / Notifications(2) / Conformance(3)
  .3  spatiumAgentCapabilities
  .4  spatiumExperimental
```

These files only *define* the data. Serving it over SNMP (the AgentX
subagent, #2150) and sending the notifications (#2151) are separate pieces of
work, under the umbrella #2155.

## Rules

The OIDs are permanent once a release carries them: management stations,
dashboards and alert rules key on them.

1. **Never renumber or reuse an OID.** Not even one that was never served. A
   number that has been published is spent.
2. **Never change an object's syntax or semantics.** That includes the
   meaning of an enumeration value, its units, and the instance that
   identifies a table row. A different meaning is a new object with a new
   number.
3. **Retire, do not delete.** Set `STATUS deprecated`, keep it a release or
   more, then `STATUS obsolete`. The definition stays in the file for good.
4. **Add, do not edit.** New objects take the next free number under their
   parent. New enumeration values may be appended to an existing `INTEGER`
   type; existing values keep their number and meaning.
5. **Every change bumps `LAST-UPDATED` and adds a `REVISION`** (with a
   `DESCRIPTION` saying what changed) to the module it touched. The newest
   `REVISION` equals `LAST-UPDATED`.
6. New objects join an `OBJECT-GROUP` (a new group gets a new number and an
   entry in the compliance statement); new notifications join the
   `NOTIFICATION-GROUP`. A released group's membership is not narrowed.
7. Descriptors start `spddi` (objects) or `spatium` (identities and
   notifications), contain no hyphen, and are at most 32 characters. Every
   object has a `DESCRIPTION` that states its units.
8. Never use the documentation PEN 32473 in these files.

## Licence

Each module carries an Apache-2.0 header plus a notice that it may be freely
copied and redistributed unmodified, so monitoring systems (LibreNMS,
Observium, Zabbix, Nagios, Net-SNMP) can bundle them.

## Validating

```
make mibs-check
```

runs `scripts/mibs_check.sh` in a container (Alpine, because its `libsmi`
package carries the IETF and IANA MIBs the modules import):

- `scripts/lint_mibs.py`: the PEN is 67298 and the arcs match the tree above;
- `smilint -l 6 -s`: zero findings. One check is ignored,
  `module-name-suffix`, because `SPATIUM-SMI` is an SMI-style root module
  like `SNMPv2-SMI`, not a `*-MIB`;
- RFC 4181 descriptor rules libsmi does not enforce (no hyphen, at most 32
  characters);
- `snmptranslate -Tp`: Net-SNMP loads the modules and prints the tree;
- `mibdump` (pysmi): a second, unrelated compiler accepts them.

CI runs the same thing as the "MIBs — Validate" job, and `make ci` includes it.
