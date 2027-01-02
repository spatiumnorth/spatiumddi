### Fixed

- **Sync DNS says a deleted address was deleted (#6690).** For the stale
  records of an address deleted with Mark as Orphan, the reason claimed it was
  no longer inside any managed subnet, which was not true.
