### Fixed

- A prefix delegation pool that Kea cannot load (overlapping another delegation or address pool, or with an excluded prefix outside its first delegated prefix) is now refused when you save it. A stored one is left out of the Kea configuration instead of stopping the whole configuration (#6542).
