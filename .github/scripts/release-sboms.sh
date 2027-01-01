#!/usr/bin/env bash
# release-sboms.sh DIRECTORY IDENTITY REF...
#
# Save the SBOM of each image (REF = name@sha256:...) as
# DIRECTORY/sbom-<image>.spdx.json. It is read from the signed attestation on
# the image (#1251) and not made again, so the file is the SBOM that was
# signed. IDENTITY is the workflow that must have signed it. A missing, empty
# or wrongly signed one ends the script, and with it the release.
set -euo pipefail

directory=$1 identity=$2
shift 2
for ref in "$@"; do
    name=${ref%@*}
    out="$directory/sbom-${name##*/}.spdx.json"
    cosign verify-attestation "$ref" --type spdxjson \
        --certificate-identity "$identity" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        | jq -rs 'first.payload' | base64 -d | jq .predicate > "$out"
    jq -e '(.spdxVersion | startswith("SPDX-")) and (.packages | length > 0)' "$out" > /dev/null \
        || { echo "::error::no usable SBOM on $ref"; exit 1; }
    echo "ok: $out, $(jq '.packages | length' "$out") packages"
done
