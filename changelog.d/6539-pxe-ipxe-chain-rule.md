### Fixed

- **PXE chain rules answer iPXE, so chainloading works (#6539).** A rule of
  the kind `ipxe_chain` matched like any other, so iPXE was offered its own
  binary again and looped, or the firmware was sent the script URL. A chain
  rule now answers iPXE (user class `iPXE`) and nobody else, and the other
  rules of that profile give iPXE no boot file. A first-stage and a chain
  rule for the same vendor class and architecture are accepted. A profile
  that used a chain rule to serve firmware stops doing so: make that rule
  `first_stage`.
