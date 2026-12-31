### Fixed

- **Two VRFs of one name stay two when they are imported (#7157).** NetBox
  and phpIPAM allow several VRFs of one name, such as a `MGMT` for every
  tenant. The import put them into one IP space, so hosts of one tenant
  were stored in another tenant's subnet. Each VRF now gets a VRF and an IP
  space of its own. The oldest keeps the name, the others get their route
  distinguisher behind it (`MGMT (65010:2)`), and the preview says so. The
  networks of a VRF called `Global` are no longer mixed with those that are
  in no VRF, and with the tenant filter a prefix in a VRF that is not the
  tenant's no longer ends up in `Global`. After an earlier import that
  joined two VRFs, import again: the second one gets its own IP space. The
  hosts it left in the first one's subnet have to be deleted by hand. When
  the Copilot imports, its proposal and its result now show the preview's
  warnings too.
