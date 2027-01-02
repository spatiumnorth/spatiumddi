# ── Stage 1: build dependencies ───────────────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /build

# System dev deps for compiled Python packages: asyncpg (libpq), python3-saml
# (libxml2 + xmlsec).
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    pkg-config \
    libxml2-dev \
    libxmlsec1-dev \
    libxmlsec1-openssl \
    && rm -rf /var/lib/apt/lists/*

# Copy only the dependency manifest first so this layer is cached independently
# of source code changes. ``requirements.txt`` is the pinned set (#3693): without
# it ``pip install .`` took whatever PyPI held the day this layer was last
# invalidated, so two builds of one commit shipped different packages (redis
# 6.4.0 vs 8.1.0 cost ~25 % of /health/ready throughput). Editing it
# invalidates the layer, which is the point.
COPY pyproject.toml requirements.txt ./

# Create a minimal stub package so hatchling can resolve metadata without
# needing the full source tree, then install runtime deps only.
RUN mkdir -p app && touch app/__init__.py && \
    pip install --no-cache-dir --prefix=/install -c requirements.txt .

# #2895 — the machine-made Python third-party notice list, served by the About
# page. Generated here, from the packages the runtime image actually receives
# (the ``/install`` prefix above), and copied into the runtime stage as one
# static text file. ``pip-licenses`` itself lives in a throwaway venv and never
# reaches the runtime image. It blanks PYTHONPATH before it asks the interpreter
# named by ``--python`` for its search path, so ``/opt/py-install`` is a
# two-line wrapper that puts ``/install`` back; the builder's own pip /
# setuptools / wheel are left out (the runtime removes pip, #1392).
# ``--with-system`` is required, not cosmetic: without it pip-licenses drops
# the names of its OWN dependencies (prettytable, wcwidth, …) from the report
# even when they come from the inspected interpreter, so ``wcwidth`` — a real
# runtime dependency — went missing from the list. A list that is short looks
# exactly like a clean pass, so the build fails unless every distribution in
# ``/install`` (bar the excluded four) is named in it.
ARG PIP_LICENSES_VERSION=5.5.5
RUN python -m venv /opt/pip-licenses \
    && /opt/pip-licenses/bin/pip install --no-cache-dir "pip-licenses==${PIP_LICENSES_VERSION}" \
    && printf '#!/bin/sh\nPYTHONPATH=/install/lib/python3.12/site-packages exec /usr/local/bin/python "$@"\n' > /opt/py-install \
    && chmod +x /opt/py-install \
    && mkdir -p /install/share/spatiumddi \
    && /opt/pip-licenses/bin/pip-licenses --python=/opt/py-install \
         --format=plain-vertical --with-system --with-urls --with-authors \
         --with-license-file --no-license-path \
         --ignore-packages pip setuptools wheel spatiumddi \
         --output-file=/install/share/spatiumddi/third-party-python.txt \
    && python -c "import importlib.metadata as m, re, sys; n = lambda s: re.sub(r'[-_.]+', '-', s).lower(); listed = {n(l.strip()) for l in open(sys.argv[1], encoding='utf-8')}; want = {n(d.metadata['Name']) for d in m.distributions(path=[sys.argv[2]])} - {'pip', 'setuptools', 'wheel', 'spatiumddi'}; miss = sorted(want - listed); assert len(want) > 50 and not miss, f'third-party-python.txt is missing {miss} ({len(want)} installed)'" \
         /install/share/spatiumddi/third-party-python.txt /install/lib/python3.12/site-packages


# ── Stage 2: runtime ──────────────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    NMAP_PRIVILEGED=1
    # NMAP_PRIVILEGED=1 — Debian's nmap does an early getuid()==0 check
    # for SYN scans + ``-O`` OS detection and bails before consulting the
    # process's actual capabilities. This env var (or ``--privileged``)
    # tells nmap to trust that it has the necessary raw-socket privilege
    # via Linux capabilities (granted by the setcap-on-nmap line below).
    # Without it operators get "TCP/IP fingerprinting requires root
    # privileges" even though CAP_NET_RAW is in the process's effective
    # set. The cap itself is still required — env var alone doesn't help.

WORKDIR /app

# Runtime system deps: libpq5 for asyncpg, libxmlsec1 for python3-saml,
# iputils-ping for the DNS pool ICMP health-check (the binary ships
# with cap_net_raw+ep on Debian, so it works as the non-root app user).
# traceroute + mtr-tiny + dnsutils (dig) + whois back the built-in
# network-tools surface (#58); they're invoked via the server-perspective
# nettools runner. mtr-tiny needs CAP_NET_RAW for ICMP probes — the api
# container doesn't grant it, so mtr falls back to UDP probes (still a
# usable report). ping reuses the existing cap_net_raw+ep iputils binary.
# libcap2-bin gives us setcap so we can grant nmap CAP_NET_RAW —
# without it ``nmap -O`` (and any SYN scan) bails with
# "TCP/IP fingerprinting requires root privileges" when invoked by
# the non-root app user. The cap is in Docker's default bounding set
# so this works without needing cap_add at the compose / k8s layer.
# libnfs14 backs the ``nfs`` backup destination (#971). Runtime shared
# library only — the driver binds it through ctypes, so there is no
# ``libnfs-dev`` and no compile step in the builder stage. Dynamic
# linking is also what keeps the LGPL-2.1 obligation to the simple case;
# see docs/THIRD_PARTY.md and the root NOTICE.
# fonts-dejavu-core: Greek, Cyrillic and other alphabets in the network
# handbook PDF (#6031), which reportlab's built-in Helvetica does not draw.
# git + openssh-client back the ``git`` backup destination (#3211): the
# driver runs the git binary as a subprocess (GPL-2.0, executed not linked;
# see docs/THIRD_PARTY.md and the root NOTICE).
# Add the official PostgreSQL apt repo so we can pin
# ``postgresql-client-16`` (Debian trixie's default repos only carry
# client-17). We need the client major to match the postgres SERVER
# version we ship in compose/k8s — pg_dump 17 emits
# ``SET transaction_timeout = 0;`` and ``\restrict`` directives that
# a postgres-16 server rejects on replay. When we eventually bump
# the postgres image to 17, bump this pin in lockstep.
#
# ``apt-get upgrade`` runs BEFORE the installs so the base image's own
# packages — perl-base, gzip, libpcre2, libsqlite3, libssh2, everything
# ``python:3.12-slim`` brought with it — are patched against the current
# Debian index rather than frozen at whatever the base image was baked
# with. Without it those packages can only ever be fixed by upstream
# rebuilding python:3.12-slim, which is not a schedule we control: the
# nightly of 2026-09-14 refused to publish the api image on 34 HIGH /
# CRITICAL findings (7 CVEs across perl, 2 libpcre2, 2 libsqlite3, 1
# gzip, 1 libssh2) whose fixes had been sitting on deb.debian.org the
# whole time. Every Alpine image in this repo has run ``apk upgrade``
# for exactly this reason; the two Debian-family ones did not.
#
# ``APT_SNAPSHOT`` is what makes that upgrade actually run in CI, and it
# is not optional decoration. BuildKit keys a layer on its RUN text, so
# the ``type=gha`` cache the nightly uses serves this whole layer —
# package set included — from whenever it was first built, until the
# text changes. That is why the same nightly also reported ``perl`` at
# 5.40.1-6 when the index had offered 5.40.1-6+deb13u1 for days: the
# layer had not executed in weeks. The nightly passes its date tag so
# the layer is rebuilt once a night against the current index
# (everything above it still caches); local builds default to ``dev``.
# Same knob, same reasoning as ``APK_SNAPSHOT`` in the Alpine images —
# see agent/supervisor/images/supervisor/Dockerfile for the full story.
ARG APT_SNAPSHOT=dev
RUN echo "apt snapshot ${APT_SNAPSHOT}" >/dev/null \
    && apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
    ca-certificates wget gnupg \
    && install -d /usr/share/postgresql-common/pgdg \
    && wget -qO /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc \
        https://www.postgresql.org/media/keys/ACCC4CF8.asc \
    && echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt $(. /etc/os-release && echo $VERSION_CODENAME)-pgdg main" \
        > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    libxml2 \
    libxmlsec1-openssl \
    nmap \
    tcpdump \
    iputils-ping \
    traceroute \
    mtr-tiny \
    dnsutils \
    whois \
    libcap2-bin \
    postgresql-client-16 \
    libnfs14 \
    git \
    openssh-client \
    fonts-dejavu-core \
    && setcap cap_net_raw,cap_net_bind_service+eip /usr/bin/nmap \
    # issue #59 — grant tcpdump CAP_NET_RAW so the non-root app user can
    # capture (server vantage). cap_net_admin is NOT granted; we run
    # non-promiscuous by default so cap_net_raw alone suffices. Assert the
    # cap landed so a wrong binary path fails the build instead of
    # silently relying on a privileged container.
    && setcap cap_net_raw+eip /usr/bin/tcpdump \
    && getcap /usr/bin/tcpdump | grep -q cap_net_raw \
    && rm -rf /var/lib/apt/lists/*

# Non-root user. Pre-create + chown the on-volume paths so the
# matching named volumes inherit app-user ownership on first attach.
# Docker only propagates the underlying directory's mode/owner to a
# fresh volume when the path exists on the image; without these
# mkdirs the api / worker hit EACCES on the first write attempt.
#
#   /var/lib/spatiumddi/backups      — issue #117 (backup archive volume)
#   /var/lib/spatiumddi/certs        — issue #134 Phase 4b.2 (appliance TLS
#                                      cert volume, shared with the frontend
#                                      nginx container at /etc/nginx/certs)
#   /var/lib/spatiumddi/slot-images  — #170 follow-up (air-gap appliance
#                                      slot-image upload storage)
#   /var/lib/spatiumddi/pcaps        — issue #59 (packet-capture .pcap
#                                      artifacts; shared api+worker volume)
#
# The user is created BEFORE the COPYs so we can use BuildKit's
# ``--chown=app:app`` flag and avoid a trailing ``chown -R /app``
# pass — that rewrite would materialise a duplicate copy of every
# file in a new layer (~550 MB doubled). Setting ownership at COPY
# time keeps the source layer authoritative.
RUN useradd --no-create-home --shell /bin/false app \
    && mkdir -p /var/lib/spatiumddi/backups /var/lib/spatiumddi/certs /var/lib/spatiumddi/slot-images /var/lib/spatiumddi/pcaps \
    && chmod 0700 /var/lib/spatiumddi/pcaps \
    && chown app:app /app \
    && chown -R app:app /var/lib/spatiumddi \
    # #3852 — OpenShift's restricted SCC runs this image as a random uid in
    # group 0, never as ``app``, and the chart mounts nothing over these paths
    # there. Group 0 + the owner's bits (pcaps stays closed to others) keeps
    # them writable to that uid; ``app`` still owns them everywhere else.
    && chgrp -R 0 /var/lib/spatiumddi \
    && chmod -R g=u /var/lib/spatiumddi

COPY --from=builder /install /usr/local

# The base image's pip is removed (#1392): nothing at runtime runs it, and
# it is not a Debian package, so ``apt-get upgrade`` can never patch it and
# every scan at default severity reports its CVEs. A production image also
# has no business carrying a package installer. The ``dev`` stage below puts
# it back with ``ensurepip``. This runs AFTER the builder COPY, and asserts,
# so a dependency that ever pulls pip in transitively cannot quietly put it
# back into /usr/local.
RUN python -m pip uninstall -y --root-user-action=ignore pip \
    && ! python -c "import pip" 2>/dev/null

COPY --chown=app:app . .

# The build's own version stamp (#2111): a nightly passes
# ``0.0.0-nightly-YYYYMMDD+<sha>`` so /version can report the same string
# its agents do, not just the image tag. Empty for a release or local build.
ARG APP_VERSION=
ENV APP_VERSION=${APP_VERSION}


# #3913 — image metadata the OCI spec and Red Hat's preflight expect, plus the
# project licence texts at /licenses. ``release`` is the image build number,
# not the product version; ``version`` follows APP_VERSION from release.yml.
ARG IMAGE_RELEASE=1
COPY legal/LICENSE legal/NOTICE /licenses/
LABEL name="spatiumddi-api" \
      vendor="Spatium North Inc." \
      version="${APP_VERSION:-dev}" \
      release="${IMAGE_RELEASE}" \
      summary="SpatiumDDI API, worker, beat and migrate image" \
      description="FastAPI control plane for the SpatiumDDI DDI (DNS, DHCP, IPAM) platform. The same image runs the API, Celery worker, Celery beat and the migration job." \
      maintainer="Spatium North Inc. <https://www.spatiumddi.com/>" \
      url="https://www.spatiumddi.com/" \
      org.opencontainers.image.title="spatiumddi-api" \
      org.opencontainers.image.vendor="Spatium North Inc." \
      org.opencontainers.image.url="https://www.spatiumddi.com/" \
      org.opencontainers.image.source="https://github.com/spatiumnorth/spatiumddi" \
      org.opencontainers.image.documentation="https://www.spatiumddi.com/" \
      org.opencontainers.image.licenses="Apache-2.0"

USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health/live')"

# --no-proxy-headers: uvicorn must NOT rewrite request.client /
# request.url.scheme from forwarding headers itself. It used to, with
# --forwarded-allow-ips=* (#626), which let any caller that reached the
# api directly choose its own address (#1221). The app's
# TrustedProxyMiddleware (app/core/request_meta.py) needs the real TCP
# peer, and applies X-Real-IP / X-Forwarded-Proto only when that peer is
# in TRUSTED_PROXY_CIDRS, so audit rows still record the end user's IP
# behind nginx rather than the nginx container's.
#
# --timeout-graceful-shutdown (#2944): without it uvicorn waits for every
# in-flight request, so one started just before a stop can outlast the
# orchestrator's grace period and the kill lands before lifespan shutdown
# (which disposes the after-commit hooks' engine, #2782). 20 s must stay BELOW
# every grace period that stops this image: 30 s in k8s/base, the chart and the
# compose files' api ``stop_grace_period`` (Docker's own default is 10 s, so
# compose sets it). tests/test_api_graceful_shutdown.py pins the ordering.
# ``python -m spatium_uvicorn`` is uvicorn's own CLI with the default bind
# address changed from one IPv4 literal to every address family the container
# has (#2308) — IPv4-only, dual-stack and IPv6-only clusters all work. ``--host``
# is deliberately absent; API_BIND_HOST (or --host) pins one. Full story in
# spatium_uvicorn.py: ``--host ::`` is IPv6-only under uvicorn, not dual-stack.
CMD ["python", "-m", "spatium_uvicorn", "app.main:app", "--port", "8000", "--workers", "1", "--no-proxy-headers", "--timeout-graceful-shutdown", "20"]


# ── Stage 3: dev (used by docker-compose.dev.yml) ─────────────────────────────
# Adds the ``[dev]`` extras (pytest + pytest-asyncio + pytest-xdist +
# pytest-cov + pytest-split) on top of the runtime stage so ``make test`` can run pytest
# inside the api container without bloating the production image. The dev
# compose's ``build.target: dev`` selects this stage.
#
# ⚠️  This is the LAST stage, so ``docker build`` with no ``--target`` lands
# HERE, not on ``runtime``. Nothing in this file can prevent that — every
# ship path must pin the stage explicitly, and all of them do:
# ``.github/workflows/release.yml`` (``target: runtime``), the appliance bake
# in ``Makefile`` (``--target runtime``), and ``trivy-scheduled.yml``. That
# was not always true: until #732 release.yml had no ``target:``, so every
# published api image shipped the test tooling below. If you append a stage
# after this one, you inherit the same trap.
#
# We install as root (the runtime stage's USER app would block site-packages
# writes), then switch back to ``app`` so the runtime CMD stays unchanged.
FROM runtime AS dev
USER root
# The runtime stage removed pip (#1392); ``--default-pip`` restores the plain
# ``pip`` command too, which ``make ci-backend-lint`` execs into this image.
RUN python -m ensurepip --default-pip \
    && python -m pip install --no-cache-dir --root-user-action=ignore \
        -c requirements.txt \
        "pytest>=8.3.0" \
        "pytest-asyncio>=0.24.0" \
        "pytest-cov>=6.0.0" \
        "pytest-split>=0.9.0" \
        "pytest-xdist>=3.6.0"
USER app
