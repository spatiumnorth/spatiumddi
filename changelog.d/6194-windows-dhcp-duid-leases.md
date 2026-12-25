### Fixed

- Windows DHCP: leases of clients that identify themselves with a DUID or another id that is not a MAC (the `systemd-networkd` default on many Linux hosts) are now imported and shown in IPAM, keyed on that id, instead of being left out in silence while their address read as free. A reservation keyed on such an id is still not imported, but the sync now names it in its warnings ([#6194](https://github.com/spatiumnorth/spatiumddi/issues/6194)).
