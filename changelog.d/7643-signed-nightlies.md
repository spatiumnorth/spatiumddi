### Security

- **Nightly pre-releases are signed.** Like a release, each one carries
  `SHA256SUMS`, a keyless signature of it (`SHA256SUMS.sigstore.json`) and
  build provenance (`provenance.intoto.jsonl`), plus `BUILT-FROM` with the
  branch and commit that were built. A nightly that cannot be signed is not
  published (#7643).
