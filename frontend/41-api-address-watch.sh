#!/bin/sh
# Give nginx the api Service's name back when the Service was made again
# (spatiumddi #7661).
#
# 18-api-address.envsh put the Service's cluster address into the config in
# place of its name. That address is right for as long as the Service exists.
# One that is deleted and made again has another, this container still knows
# the old one, and every request to the api would hang until the pod is
# restarted.
#
# So this looks the name up every 10 s, as often as nginx did, but beside nginx
# and never in front of a request. An answer without the address renders the
# config with the name and reloads nginx, and the watch ends: nginx follows the
# name itself from there, as it did before #7661, until the container starts
# again and gets the new address. No answer changes nothing. Then it is DNS that
# is away, which is what the address is for.
#
# The image's entrypoint runs this before it starts nginx, so it forks the
# watcher and returns at once. Where the name stayed in the config (Docker
# Compose, for one) there is nothing to watch, and it only exits.
#
# SPATIUM_API_ADDRESS_INTERVAL (seconds) and SPATIUM_ENVSUBST_SCRIPT exist for
# backend/tests/test_frontend_api_address_7661.py; the defaults are the image's.

set -eu

_me="41-api-address-watch"
_name="${SPATIUM_API_NAME:-}"
_address="${SPATIUM_API_ADDRESS:-}"
_every="${SPATIUM_API_ADDRESS_INTERVAL:-10}"
_render="${SPATIUM_ENVSUBST_SCRIPT:-/docker-entrypoint.d/20-envsubst-on-templates.sh}"

if [ -z "$_name" ] || [ -z "$_address" ]; then
    exit 0
fi

_watch() {
    set +e
    while sleep "$_every"; do
        # ``ahosts``: both addresses of a dual-stack Service. The dot at the end
        # of the name keeps the pod's search domains out of it.
        _now=$(getent ahosts "$_name." 2>/dev/null | awk '{ print $1 }')
        if [ -z "$_now" ] || printf '%s\n' "$_now" | grep -qxF "$_address"; then
            continue
        fi
        if API_UPSTREAM_HOST="$_name" "$_render" >/dev/null && nginx -s reload; then
            echo "$_me: the api Service is no longer at $_address; nginx looks its name up again"
            return 0
        fi
    done
}

_watch </dev/null &
