### Fixed

- **A pairing code typed with other digit characters is refused, not a
  server error (#6454).** Eight digits from another script, or full-width
  digits, made an appliance's registration answer 500. It now answers 422,
  "Pairing code must be 8 decimal digits."
