### Added

- A git backup destination over HTTPS takes a private CA certificate (`ca_bundle`, PEM), so
  a self-hosted server signed by your own CA works without changing the image. Verification
  stays on, and there is no option to turn it off. Saving refuses anything that is not a
  certificate, a private key included. Changing or clearing the field asks for the token
  again. (#5701)
  Screenshot: none — one more field in the existing backup destination form
