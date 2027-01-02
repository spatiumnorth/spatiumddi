# ── Stage 1: build ────────────────────────────────────────────────────────────
# ``--platform=$BUILDPLATFORM`` forces the build stage to run natively on
# the host architecture (typically amd64) instead of emulated under QEMU
# for each ``--platform`` target. The output is a ``dist/`` tree of
# static JS / CSS / HTML — platform-independent — which the final nginx
# stage then wraps for both amd64 and arm64. Prevents the npm bug
# (https://github.com/npm/cli/issues/4828) where a lockfile generated
# on one platform lacks the ``@rollup/rollup-linux-arm64-musl`` optional
# dep needed when ``npm install`` runs on emulated arm64-musl — which
# was the failure mode on the 2026.04.22-1 release build.
FROM --platform=$BUILDPLATFORM node:24.22.2-alpine AS builder

WORKDIR /app

# The build context is the REPO ROOT (not ``frontend/``): the About page serves
# NOTICE and LICENSE (#2895), and a file outside the context cannot be copied.
# They stay single-sourced at the root; the Vite build copies them into
# ``dist-legal/`` (see ``legalFiles`` in vite.config.ts). The
# ``Dockerfile.dockerignore`` beside this file is an allowlist (frontend/,
# NOTICE, LICENSE) so nothing else at the root, a developer's .env included,
# is sent to the builder. BuildKit only — the legacy builder ignores a
# per-Dockerfile ignore file and would upload the whole repo.
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm install --prefer-offline

COPY frontend/ .
COPY NOTICE LICENSE ./legal/
RUN npm run build


# ── Stage 2: serve via nginx ──────────────────────────────────────────────────
FROM nginx:1.31.11-alpine AS runtime

# Refresh the Alpine package set against the current index before copying
# anything in. The nginx-alpine tag is rebuilt on nginx's cadence, not on
# Alpine's, so between rebuilds its baked libssl / libcrypto / libexpat
# drift behind the fixed versions — the same reason the gobgp image runs
# this, and the same reason a stale GitHub Actions layer cache would
# otherwise serve packages Trivy flags. This image has no per-PR Trivy
# gate, and the weekly trivy-scheduled.yml superset that nominally covers
# it has been dying at the backend image before reaching it — so in
# practice it went unscanned, and the first scan in 2026.09.04-1 found
# four HIGH CVEs (CVE-2026-14456 in libssl3 / libcrypto3, CVE-2026-66046
# and CVE-2026-76641 in libexpat), all already fixed upstream. It is now
# in the Makefile's TRIVY_IMAGES, so `make trivy IMAGE=frontend` catches
# the next set.
# ``APK_SNAPSHOT`` is what makes that upgrade actually run in CI. BuildKit
# keys a layer on its RUN text, so a ``type=gha`` cache serves this whole
# layer — package set included — from whenever it was first built, until
# the text changes. The nightly passes its date tag so the layer is
# rebuilt once a night against the current index; local builds default
# to ``dev``. Full story: agent/supervisor/images/supervisor/Dockerfile.
ARG APK_SNAPSHOT=dev
RUN echo "apk snapshot ${APK_SNAPSHOT}" >/dev/null \
 && apk upgrade --no-cache

# #3852 — OpenShift (and any PodSecurity-restricted cluster that assigns a
# random UID) runs this image as an arbitrary uid in group 0, never as the
# ``nginx`` user. Everything nginx or its entrypoint WRITES must therefore be
# owned by group 0 and group-writable: the temp dirs under /var/cache/nginx
# (``client_temp`` is created at startup), the rendered conf.d, and /run (the
# pid file; /var/run is a symlink to it). A no-op for the usual root start.
RUN chgrp -R 0 /var/cache/nginx /etc/nginx/conf.d /run \
 && chmod -R g=u /var/cache/nginx /etc/nginx/conf.d /run

COPY --from=builder /app/dist /usr/share/nginx/html
# #2895 — NOTICE, LICENSE and the npm notice list, OUTSIDE the web root: they
# are for signed-in users only, and nginx serves them at /legal/ behind an
# auth_request to the api (default.conf.template, and the chart's TLS config).
# Kept out of /usr/share/nginx/html so no other location can hand them out.
COPY --from=builder /app/dist-legal /usr/share/spatiumddi/legal
# Issue #176: the API upstream + DNS resolver are now templated so the
# same image works on Docker Compose (defaults below) and Kubernetes
# (Helm chart overrides API_UPSTREAM_HOST to ``{{ fullname }}-api`` via
# env). The official nginx image's entrypoint renders
# /etc/nginx/templates/*.template → /etc/nginx/conf.d/* via envsubst.
COPY frontend/default.conf.template /etc/nginx/templates/default.conf.template
# Replacement for the upstream 15-local-resolvers.envsh — ours
# respects an operator-supplied NGINX_LOCAL_RESOLVERS so the resolver
# IP can be pinned via env var. See the script's header comment.
COPY frontend/15-local-resolvers.envsh /docker-entrypoint.d/15-local-resolvers.envsh
# Renders FRONTEND_TRUSTED_PROXY_CIDRS into nginx's set_real_ip_from lines + the
# X-Forwarded-Proto trust map (#1868). Unset = trust no proxy.
COPY frontend/16-trusted-proxies.envsh /docker-entrypoint.d/16-trusted-proxies.envsh
# Renders the ``listen [::]`` lines + the resolver's ``ipv6=off`` from whether the
# container has IPv6 at all (#2308), so one image serves IPv4-only, dual-stack
# and IPv6-only clusters.
COPY frontend/17-ipv6.envsh /docker-entrypoint.d/17-ipv6.envsh
# Resolves the listen port from FRONTEND_HTTP_PORT (default 80) so the same
# image can bind an unprivileged port where the pod may not use :80 (#3852).
# Numbered below 17 because that script renders the ``listen [::]`` line.
COPY frontend/14-http-port.envsh /docker-entrypoint.d/14-http-port.envsh
# In Kubernetes, puts the api Service's cluster address into the config in place
# of its name, so nginx needs no DNS to reach the api (#7661). The second one
# gives the name back when the Service was made again and has another address.
# Docker Compose keeps the name.
COPY frontend/18-api-address.envsh /docker-entrypoint.d/18-api-address.envsh
COPY frontend/41-api-address-watch.sh /docker-entrypoint.d/41-api-address-watch.sh
# Reloads nginx in place when the mounted TLS certificate changes, so a new
# Web UI certificate never needs the frontend pods replaced (#1173). Without a
# mounted certificate (Docker Compose) it exits and watches nothing.
COPY frontend/40-tls-reload-watch.sh /docker-entrypoint.d/40-tls-reload-watch.sh

# Sensible defaults that keep Docker Compose working without operator
# config — Compose's service-discovery puts the api at ``api:8000``.
# Helm chart, Kustomize manifests, or operators on a custom platform
# override these at deploy time.
ENV API_UPSTREAM_HOST=api \
    API_UPSTREAM_PORT=8000

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD wget -qO- "http://127.0.0.1:${FRONTEND_HTTP_PORT:-80}/nginx-health" || exit 1

# #3913 — image metadata the OCI spec and Red Hat's preflight expect, plus the
# project licence texts at /licenses. ``release`` is the image build number,
# not the product version; ``version`` follows APP_VERSION from release.yml.
ARG APP_VERSION=dev
ARG IMAGE_RELEASE=1
COPY LICENSE NOTICE /licenses/
LABEL name="spatiumddi-frontend" \
      vendor="Spatium North Inc." \
      version="${APP_VERSION:-dev}" \
      release="${IMAGE_RELEASE}" \
      summary="SpatiumDDI web UI" \
      description="nginx serving the SpatiumDDI React web UI and reverse-proxying the API." \
      maintainer="Spatium North Inc. <https://www.spatiumddi.com/>" \
      url="https://www.spatiumddi.com/" \
      org.opencontainers.image.title="spatiumddi-frontend" \
      org.opencontainers.image.vendor="Spatium North Inc." \
      org.opencontainers.image.url="https://www.spatiumddi.com/" \
      org.opencontainers.image.source="https://github.com/spatiumnorth/spatiumddi" \
      org.opencontainers.image.documentation="https://www.spatiumddi.com/" \
      org.opencontainers.image.licenses="Apache-2.0"
