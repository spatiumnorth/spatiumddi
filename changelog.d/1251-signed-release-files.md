### Security

- **The files of a GitHub release are signed, and carry an SBOM for every
  image (#1251).** The appliance ISO, the slot images and the API contract
  come with signed checksums (`SHA256SUMS`, `SHA256SUMS.sigstore.json`) and
  build provenance (`provenance.intoto.jsonl`), beside the SPDX SBOM of each
  container image. The ISO had no checksum at all. Nothing is published when
  a signature is missing or does not verify. How to check a download is in
  `docs/deployment/RELEASE_VERIFICATION.md`.
