### Fixed

- Editing a network device with `null` for a field that must have a value, such
  as its name or address, answered "Internal Server Error". It now answers 422
  and names the field (#6519).
