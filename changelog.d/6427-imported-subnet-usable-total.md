### Fixed

- A subnet imported from NetBox or phpIPAM now counts its usable addresses, as
  a subnet made by hand does. The import had stored the whole range, so a full
  /29 read 6 of 8 (75%) and never reached the utilization warnings. Subnets
  imported before this fix are corrected by the first hourly utilization recount
  after the upgrade, and can then start raising utilization alerts (#6427).
