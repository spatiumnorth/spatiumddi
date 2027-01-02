### Fixed

- A block or subnet imported from phpIPAM shows one "Imported from phpIPAM"
  chip in its header, with the details in its tooltip and a × that removes them,
  as a NetBox import does. The header had listed the raw `phpipam_id`,
  `phpipam_is_pool` and `phpipam_is_full` keys as if they were your own fields
  (#6432).
