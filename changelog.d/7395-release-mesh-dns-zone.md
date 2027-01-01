### Fixed

- **Unbinding the DNS group from a NetBird instance or a Tailscale tenant
  releases its zone (#7395).** The zone stayed locked, with the names of the
  last sync, although the refusal named unbinding as the way out. The zone and
  its records now stay and can be edited and deleted, also when another group
  is chosen or the mesh changes its domain. A zone left locked before is
  released by the next sync, or by saving the instance or tenant. Binding the
  same group again leaves a released zone alone; delete it to have it made
  anew. When no machine of the mesh has a name any more, its old names are
  taken out of the zone.
