### Fixed

- **The BIND9 → PowerDNS migration recipe uses the zone Move ([#5143](https://github.com/spatiumnorth/spatiumddi/issues/5143)).**
  Step 3 of the recipe in `docs/deployment/TOPOLOGIES.md` told operators
  to switch a zone's `group_id`, which the zone edit does not accept, and
  to promote the step-2 secondary copy, which is a separate zone with its
  own ID. It now has them delete the copy and **Move** the original zone
  to the PowerDNS group, so the zone keeps its ID and records. It also says
  plainly that BIND may stop answering for a few seconds during the switch.
  The rollback is the same Move in reverse.
