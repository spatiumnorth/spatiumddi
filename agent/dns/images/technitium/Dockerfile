# syntax=docker/dockerfile:1.7
# SpatiumDDI Technitium DNS Server container — DnsServerApp + spatium-dns-agent.
# Multi-arch: linux/amd64, linux/arm64 (non-negotiable #11).
#
# Unlike bind9/powerdns (Alpine + an apk-packaged daemon binary), Technitium
# ships no Alpine package and no binary release assets at all (its GitHub
# releases carry release NOTES only — verified empirically, zero attached
# assets). The only reproducible, versioned, multi-arch artifact Technitium
# publishes is its own official Docker image
# (``docker.io/technitium/dns-server``, Ubuntu 24.04 + .NET 10 aspnet
# runtime). So this image builds FROM that upstream image and layers the
# agent on top, rather than trying to fetch+extract a build artifact that
# doesn't exist. This means the image is glibc/Ubuntu-based, not Alpine —
# an intentional, documented deviation from the other two DNS images.
#
# Pin the exact upstream tag (not :latest) for reproducible builds — bump
# deliberately, the same way the pdns/bind package versions are pinned.
#
# Pinned by DIGEST as well as tag. Unlike bind9/powerdns — whose bases are
# distro images from a first-party registry and whose daemons come from
# apk with its own signature chain — this runtime is a third-party Docker
# Hub account's image, and it lands in the appliance ISO's baked image set
# on every install. A tag is mutable: a retag upstream would silently
# change what ships in a release without any diff here. The digest is the
# image INDEX (multi-arch manifest list), so buildx still selects
# amd64/arm64 per platform (non-negotiable #11).
#
# To bump: set the new tag, then
#   docker buildx imagetools inspect technitium/dns-server:<tag> \
#     --format '{{.Manifest.Digest}}'
# and paste the result below. Both must move together — a mismatched pair
# fails the pull outright rather than silently preferring one.
ARG TECHNITIUM_VERSION=15.6.2
ARG TECHNITIUM_DIGEST=sha256:eb48ac5c135f4ab936b536f74f853d53e15ab39ef37fdbc9598a089b90d9f245
ARG PYTHON_VERSION=3.12

# Builder matches the RUNTIME's libc family (glibc/Debian), not Alpine —
# spatium_dns_agent depends on `cryptography`, which ships compiled wheels;
# building on Alpine would resolve musllinux wheels that don't load on the
# Ubuntu-based Technitium runtime.
FROM python:${PYTHON_VERSION}-slim-bookworm AS agent-build
WORKDIR /src
COPY agent/dns/pyproject.toml /src/pyproject.toml
COPY agent/dns/spatium_dns_agent /src/spatium_dns_agent
RUN pip install --prefix=/install --no-cache-dir .

FROM technitium/dns-server:${TECHNITIUM_VERSION}@${TECHNITIUM_DIGEST} AS runtime

# `dig` already ships in the upstream image (dnsutils, installed for
# troubleshooting) — reused here for the HEALTHCHECK. Add python3 for the
# agent + su-exec-equivalent (gosu — Debian/Ubuntu's su-exec) to drop
# privileges, and libcap2-bin for setcap.
#
# `aspnetcore-runtime-10.0` (which pulls in `dotnet-runtime-10.0`) is
# installed explicitly to pick up Ubuntu's patched runtime — the upstream
# `technitium/dns-server:15.4.0` image ships .NET 10.0.9 (installed via
# Microsoft's own binary layout under /usr/share/dotnet, not tracked by
# apt), which carries five HIGH CVEs (CVE-2026-47302/50524/50528/50651/
# 57108, fixed in 10.0.10 — caught by `make trivy IMAGE=technitium`).
# Ubuntu's noble-updates/security repo already ships the fixed 10.0.10
# package (confirmed — no need for the Microsoft apt repo the base image
# registers for libmsquic). `dotnet` resolves the highest installed
# runtime satisfying an app's version range at launch, so installing
# apt's copy alongside the vendored one is sufficient — verified via
# `dotnet --list-runtimes` before/after. Bump this alongside
# TECHNITIUM_VERSION and re-run `make trivy IMAGE=technitium`.
#
# `apt-get upgrade` runs BEFORE the install for the same reason every
# Alpine image in this repo runs `apk upgrade`: the upstream base is
# pinned by digest, so nothing else in this file can ever patch the
# packages it shipped with. `APT_SNAPSHOT` is what lets the upgrade
# actually execute — BuildKit keys a layer on its RUN text, so a
# `type=gha` cache serves this whole layer, package set included, from
# whenever it was first built until that text changes. Same knob as
# `APK_SNAPSHOT` in the Alpine images. See #1088, where the api image
# having neither published 34 HIGH/CRITICAL findings whose fixes had
# been on the mirrors for days.
#
# WHICH BUILDS HONOUR IT, because it is not "CI" as a whole:
#   nightly.yml   passes the date tag — the layer rebuilds once a night.
#   release.yml   uses no layer cache at all, so it always rebuilds.
#   build-dns-images.yml (the PR-time Trivy lane) passes NOTHING and
#     caches on `type=gha`, so what it scans can be an old package set.
#     Arming it needs more than a build-arg: that lane runs Trivy with a
#     bare `exit-code: 1` and no trivy-gate.sh, so a fix announced ahead
#     of its mirror would hard-fail every PR with nothing a rebuild could
#     do — the failure the gate exists to prevent. Both halves together,
#     or neither.
# Local builds default to `dev`.
ARG APT_SNAPSHOT=dev
RUN echo "apt snapshot ${APT_SNAPSHOT}" >/dev/null \
 && apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends \
      python3 gosu libcap2-bin tini aspnetcore-runtime-10.0 \
 && apt-get clean -y \
 && rm -rf /var/lib/apt/lists/* \
    # The apt package replaces /usr/bin/dotnet's target with its own host
    # at /usr/lib/dotnet/dotnet (confirmed: `dotnet --list-runtimes`
    # post-install shows ONLY 10.0.10, from /usr/lib/dotnet/shared/... —
    # the vendored copy at /usr/share/dotnet is no longer reachable through
    # the active dotnet binary at all, not merely superseded in a version
    # search). Remove it outright: leaving the orphaned 10.0.9 files on
    # disk serves no purpose (they're dead weight, ~200MB) and is exactly
    # what Trivy's .NET scanner keys on (it reads shared-framework
    # directories directly, not `dotnet --list-runtimes`) — so the CVEs it
    # flags stay flagged even though nothing loads those files. Verified
    # DnsServerApp.dll starts fine post-removal.
 && rm -rf /usr/share/dotnet \
    # The upstream image runs `dotnet DnsServerApp.dll` as root (no
    # unprivileged user is created upstream). Grant CAP_NET_BIND_SERVICE to
    # the shared dotnet host binary so the unprivileged `spatium` user this
    # image adds can still bind :53 — this container runs nothing else, so
    # scoping the capability to `dotnet` system-wide is acceptable here.
 && setcap cap_net_bind_service=+ep "$(readlink -f "$(command -v dotnet)")" \
    # 10003:10003, outside the host's system-account range: on the appliance
    # /var/lib/spatium-dns-agent and /etc/dns are hostPaths on the host (101/102
    # were host system accounts' ids). Existing state is re-owned by the
    # entrypoint's ``chown -R`` on the first start after an upgrade.
 && groupadd -g 10003 spatium \
 && useradd -u 10003 -g spatium -M -s /usr/sbin/nologin spatium \
 && mkdir -p /var/lib/spatium-dns-agent /etc/dns /var/log/technitium \
 && chown -R spatium:spatium /var/lib/spatium-dns-agent /etc/dns /var/log/technitium

# #5568 — replace the Microsoft.Bcl.Cryptography Technitium bundles.
#
# Technitium 15.6.2 ships Microsoft.Bcl.Cryptography 10.0.2 in its application
# directory (a NuGet dependency of Microsoft.IdentityModel.Tokens), which Trivy
# flags HIGH: CVE-2026-128145, fixed in 10.0.16. It is not part of the .NET
# runtime the apt package above patches, and Technitium has not shipped a
# release that moves it, so fetch the fixed package from nuget.org at BUILD time
# (never at runtime), verify a pinned sha512 of the .nupkg, and overwrite the
# bundled DLL. The sha512 is the value nuget.org publishes for the package
# (catalog `packageHash`, base64) in hex; it is arch-neutral, so one pin serves
# amd64 and arm64.
#
# Trivy reads DnsServerApp.deps.json, not the DLL, so the entry there is moved
# to the new version too (package version, assembly/file version, sha512, path).
# Nothing in Technitium references this assembly by version (on net10.0 the
# types forward into the shared framework), so the higher assembly version
# binds without a redirect.
#
# TO DROP: when TECHNITIUM_VERSION ships Microsoft.Bcl.Cryptography >= 10.0.16.
# The step refuses to run against any other bundled version, so a Technitium
# bump fails the build here until this block is reviewed and removed (or the
# ARGs re-pinned) instead of silently downgrading or skipping.
ARG BCL_CRYPTO_VERSION=10.0.16
ARG BCL_CRYPTO_FILE_VERSION=10.0.1626.57010
ARG BCL_CRYPTO_SHA512=5063759ff00818efd431826b74353f5808893118d250602d27e6b76e59acfcf9306cf2c29f721f262b081a751be68b4f9904c8bdf9934833e9245b54d0a35a8a
ARG BCL_CRYPTO_REPLACES=10.0.2
RUN python3 - <<'PY'
import base64, hashlib, io, json, os, sys, urllib.request, zipfile

app = "/opt/technitium/dns"
dll = os.path.join(app, "Microsoft.Bcl.Cryptography.dll")
deps_path = os.path.join(app, "DnsServerApp.deps.json")
new = os.environ.get("BCL_CRYPTO_VERSION", "")
old = os.environ.get("BCL_CRYPTO_REPLACES", "")
want = os.environ.get("BCL_CRYPTO_SHA512", "")
assert new and old and want
name = "Microsoft.Bcl.Cryptography"
old_key, new_key = f"{name}/{old}", f"{name}/{new}"

if not os.path.isfile(dll):
    sys.exit(f"{dll} is missing: Technitium moved the assembly. If TECHNITIUM_VERSION now ships "
             f"{name} >= {new}, delete this whole #5568 block; otherwise re-point it.")
deps = json.load(open(deps_path))
if old_key not in deps["libraries"]:
    have = [k for k in deps["libraries"] if k.startswith(name + "/")]
    sys.exit(f"Technitium bundles {have}, not {old_key}. If that is >= {new}, delete this whole "
             f"#5568 block (and the BCL_CRYPTO_* ARGs, versions.json entry); if it is a "
             f"different vulnerable version, re-pin BCL_CRYPTO_REPLACES / _SHA512 / _FILE_VERSION.")

url = f"https://api.nuget.org/v3-flatcontainer/{name.lower()}/{new}/{name.lower()}.{new}.nupkg"
blob = urllib.request.urlopen(url, timeout=60).read()
got = hashlib.sha512(blob).hexdigest()
if got != want:
    sys.exit(f"{url}: sha512 {got} != pinned {want}")
member = f"lib/net10.0/{name}.dll"
data = zipfile.ZipFile(io.BytesIO(blob)).read(member)
tmp = dll + ".new"
open(tmp, "wb").write(data)
os.replace(tmp, dll)

pkg_hash = "sha512-" + base64.b64encode(bytes.fromhex(got)).decode()
lib = deps["libraries"].pop(old_key)
lib.update(sha512=pkg_hash, path=f"{name.lower()}/{new}", hashPath=f"{name.lower()}.{new}.nupkg.sha512")
deps["libraries"][new_key] = lib
for target in deps["targets"].values():
    entry = target.pop(old_key, None)
    if entry is not None:
        rt = entry["runtime"].pop(member)
        # .NET servicing keeps 10.0.0.<patch> as the assembly version.
        rt.update(assemblyVersion="10.0.0." + new.split(".")[2],
                  fileVersion=os.environ["BCL_CRYPTO_FILE_VERSION"])
        entry["runtime"][member] = rt
        target[new_key] = entry
    for pkg in target.values():
        deps_of = pkg.get("dependencies", {})
        if deps_of.get(name) == old:
            deps_of[name] = new
json.dump(deps, open(deps_path, "w"), indent=2)
print(f"replaced {old_key} with {new_key}")
PY

COPY --from=agent-build /install /usr/local
COPY agent/dns/images/technitium/entrypoint.sh /usr/local/bin/spatium-dns-entrypoint
COPY agent/dns/images/spatium-dns-ready.sh /usr/local/bin/spatium-dns-ready
RUN chmod +x /usr/local/bin/spatium-dns-entrypoint /usr/local/bin/spatium-dns-ready
RUN test -x "$(command -v dig)" && dig -v >/dev/null  # #5596: spatium-dns-ready needs dig; a missing one fails the build

# Override the upstream ENTRYPOINT/CMD entirely — the agent launches
# DnsServerApp.dll itself as a supervised subprocess (same pattern as the
# PowerDNS driver launching pdns_server directly), so this image never
# hits the base image's own entrypoint. tini as PID 1, matching bind9/
# powerdns, so signals + the dotnet child process reap correctly.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/spatium-dns-entrypoint"]
CMD []

ARG PYTHON_VERSION
ENV AGENT_DRIVER=technitium \
    AGENT_STATE_DIR=/var/lib/spatium-dns-agent \
    PYTHONPATH=/usr/local/lib/python${PYTHON_VERSION}/site-packages \
    LOG_LEVEL=INFO

# #1037 — prove PYTHONPATH matches THIS image's interpreter, at build time.
# Unlike the Alpine agents, PYTHON_VERSION here has to match TWO things: the
# `python:${PYTHON_VERSION}-slim-bookworm` builder above (which resolves the
# compiled `cryptography` wheel) and the python3 inside the upstream
# `technitium/dns-server` image, which is whatever Ubuntu release it is built
# on. Today both are 3.12 — by coincidence, not by construction. The next
# TECHNITIUM_DIGEST bump onto a newer Ubuntu silently breaks the pair: the
# wheels stay cp312, the interpreter does not, and the agent dies at runtime
# with no build-time signal (#672's shape on the one image #1037 first missed).
#
# The version EQUALITY check is the load-bearing half, and an import alone is
# not enough here — verified: building with `--build-arg PYTHON_VERSION=3.13`
# moves the builder AND PYTHONPATH together, so the import still succeeds even
# though the runtime interpreter is 3.12. (It succeeds because `cryptography`
# and `pydantic-core` ship abi3 wheels, which load across 3.x — so the import
# cannot see the skew that a pure-cp3XX dependency would trip over.) Compare
# the interpreter to the arg directly instead.
RUN set -eu; \
    have="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"; \
    if [ "$have" != "${PYTHON_VERSION}" ]; then \
        echo "PYTHON_VERSION=${PYTHON_VERSION} but this image ships python $have." >&2; \
        echo "The technitium base moved Python: bump PYTHON_VERSION (and versions.json)." >&2; \
        exit 1; \
    fi; \
    python3 -c "import spatium_dns_agent, cryptography"

VOLUME ["/var/lib/spatium-dns-agent", "/etc/dns", "/var/log/technitium"]
EXPOSE 53/udp 53/tcp

# Unlike bind9/powerdns, Technitium REFUSES CHAOS-class queries entirely
# (confirmed empirically — "id.server CH TXT" / "version.bind CH TXT" both
# come back REFUSED, not answered) so the usual id.server liveness probe
# doesn't apply here. Query the RFC 6761 reserved "invalid." TLD instead —
# Technitium answers it locally and instantly (NXDOMAIN, no recursion
# attempted) regardless of any configured zone state, which is exactly the
# "is the daemon actually listening and answering on :53" signal a
# healthcheck needs. #5596 -- spatium-dns-ready also requires the agent's
# .ready marker, stamped once this boot's zones + blocking have applied.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
  CMD /usr/local/bin/spatium-dns-ready ready

# #1182 — the version the agent reports: the release tag from release.yml,
# the nightly stamp from nightly.yml. A build that passes nothing reports
# "dev". Last, so a new version only rebuilds this layer.
ARG APP_VERSION=dev
ENV SPATIUM_AGENT_VERSION=${APP_VERSION}

# #3913 — image metadata the OCI spec and Red Hat's preflight expect, plus the
# project licence texts at /licenses. ``release`` is the image build number,
# not the product version; ``version`` follows APP_VERSION from release.yml.
ARG IMAGE_RELEASE=1
COPY LICENSE NOTICE /licenses/
LABEL name="dns-technitium" \
      vendor="Spatium North Inc." \
      version="${APP_VERSION:-dev}" \
      release="${IMAGE_RELEASE}" \
      summary="SpatiumDDI managed Technitium DNS server" \
      description="Technitium DNS server with the SpatiumDDI agent, configured by the SpatiumDDI control plane." \
      maintainer="Spatium North Inc. <https://www.spatiumddi.com/>" \
      url="https://www.spatiumddi.com/" \
      org.opencontainers.image.title="dns-technitium" \
      org.opencontainers.image.vendor="Spatium North Inc." \
      org.opencontainers.image.url="https://www.spatiumddi.com/" \
      org.opencontainers.image.source="https://github.com/spatiumnorth/spatiumddi" \
      org.opencontainers.image.documentation="https://www.spatiumddi.com/" \
      org.opencontainers.image.licenses="Apache-2.0"
