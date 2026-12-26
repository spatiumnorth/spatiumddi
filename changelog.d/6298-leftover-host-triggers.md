### Fixed

- Appliance: a host setting (timezone, console mode, SNMP, NTP, LLDP, syslog, SSH, resolver, APT, removable storage, network interfaces, firewall) is no longer stuck for good when an earlier boot left its trigger file behind, which a node hit by a missed trigger kept after the reboot of an upgrade. The supervisor now writes the wanted value over such a file, or removes it when nothing is to change. A cluster join or leave left that way is removed, and written anew only when it is still wanted (#6298).
