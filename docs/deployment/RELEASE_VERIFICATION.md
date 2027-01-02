# Verifying a release

Every container image and the Helm chart of a SpatiumDDI release, from 1.1.0
on, is signed and carries attestations. So are the files of a release that has
a `SHA256SUMS.sigstore.json` among its downloads: the appliance ISO, the slot
images and `openapi.json` ([#1251](https://github.com/spatiumnorth/spatiumddi/issues/1251)).
All of it is **keyless** (Sigstore, using the GitHub Actions OIDC identity of
the release workflow). There is no project signing key to distribute or
rotate: you check that the signature was made by the `release.yml` workflow of
the `spatiumnorth/spatiumddi` repository, run for a release tag.

| What | Signature | SBOM (SPDX) | Build provenance |
|---|---|---|---|
| Every image `ghcr.io/spatiumnorth/<image>:<version>` | yes | signed attestation, and `sbom-<image>.spdx.json` in the release | yes |
| The `-ubi` variants `<image>:<version>-ubi` | yes | signed attestation | yes |
| Helm chart `oci://ghcr.io/spatiumnorth/charts/spatiumddi` | yes | no (YAML only; each image has its own) | yes |
| The files of the GitHub release | yes, through `SHA256SUMS` | | yes |

The images are signed after the Trivy gate and before `:latest` moves, and it
is the image **digest** that is signed, not the tag. A release is not created
if anything in this table could not be made or did not verify; the `-ubi`
variants are signed in a job of their own.

The provenance is [SLSA](https://slsa.dev/spec/v1.0/levels) Build Level 2: it
is made and signed by GitHub's hosted build service, not by a script of ours.
We do not claim Level 3.

**The appliance does not check these signatures itself.** An upgrade checks
the slot image against its `.sha256`, which shows that the download is whole
and not who made it. To be sure of the second, verify the file as below and
upload it under Fleet → Upgrade images.

You need [cosign](https://github.com/sigstore/cosign) 2.x or newer. The
GitHub CLI is optional, for the provenance check.

```bash
VERSION=1.1.2                       # the release tag, without a leading v
IMAGE=ghcr.io/spatiumnorth/spatiumddi-api
IDENTITY='^https://github.com/spatiumnorth/spatiumddi/\.github/workflows/release\.yml@refs/tags/.+$'
ISSUER=https://token.actions.githubusercontent.com
```

## Signature

```bash
cosign verify "$IMAGE:$VERSION" \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
```

For a UBI image use `"$IMAGE:$VERSION-ubi"`. To pin the exact release tag
instead of any release tag, use `--certificate-identity
"https://github.com/spatiumnorth/spatiumddi/.github/workflows/release.yml@refs/tags/$VERSION"`.
A tag can be moved by whoever controls the registry; to be certain what you run,
resolve it once, verify, and deploy by digest (`$IMAGE@sha256:...`).

## SBOM

```bash
cosign verify-attestation "$IMAGE:$VERSION" --type spdxjson \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  | jq -r '.payload' | base64 -d | jq '.predicate' > sbom.spdx.json
```

## Build provenance

```bash
gh attestation verify "oci://$IMAGE:$VERSION" --owner spatiumnorth
```

## Files of a GitHub release

Put the files you want beside `SHA256SUMS`, `SHA256SUMS.sigstore.json` and
`provenance.intoto.jsonl`, all from the same release. First the signature of
the checksums, then the files against them:

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
sha256sum --check --ignore-missing SHA256SUMS
```

Both must succeed: `Verified OK`, and `OK` beside every file you downloaded.
The provenance of one file:

```bash
gh attestation verify spatiumddi-appliance-$VERSION-amd64.iso \
  --repo spatiumnorth/spatiumddi --bundle provenance.intoto.jsonl
```

## Helm chart

The chart has the version of the release.

```bash
CHART=ghcr.io/spatiumnorth/charts/spatiumddi:$VERSION
cosign verify "$CHART" \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
gh attestation verify "oci://$CHART" --owner spatiumnorth
```

## Notes

- Verification contacts Sigstore's public transparency log and trust root
  (`rekor.sigstore.dev`, `tuf-repo-cdn.sigstore.dev`) **from the machine you
  run it on**. SpatiumDDI itself makes no new outbound connection; signing runs
  only in the release pipeline. See [PRIVACY](../PRIVACY.md).
- Air-gapped clusters: `cosign verify` supports an offline bundle and a
  private trust root; see the cosign documentation.
