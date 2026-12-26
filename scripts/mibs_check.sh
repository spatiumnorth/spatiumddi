#!/bin/sh
# Validate the SpatiumDDI MIB modules under mibs/ (#2149).
#
# Runs inside an Alpine container (see `make mibs-check` and CI's "MIBs —
# Validate" job), which is where libsmi ships the IETF / IANA MIBs the modules
# import. Three independent toolchains must accept the modules:
#
#   smilint  -l 6 -s   libsmi, strictest level; ZERO output is the bar
#   snmptranslate -Tp  Net-SNMP loads the modules and prints the tree
#   mibdump            pysmi compiles them (a second, unrelated parser)
#
# Every step runs; the script exits non-zero if any of them did.
set -u

ROOT="${1:-$(pwd)}"
MIBS="$ROOT/mibs"
MODULES="SPATIUM-SMI SPATIUMDDI-MIB"
LIBSMI_PATH="/usr/share/libsmi/mibs/ietf:/usr/share/libsmi/mibs/iana:$MIBS"
rc=0

echo "→ lint_mibs.py (PEN + OID tree)"
python3 "$ROOT/scripts/lint_mibs.py" "$ROOT" || rc=1

echo "→ smilint -l 6 -s"
# SPATIUM-SMI is named for what it is, an SMI-style root module like
# SNMPv2-SMI and RFC1155-SMI, so libsmi's "module name should match *-MIB"
# (module-name-suffix) is the one finding ignored. Nothing else is.
out="$(SMIPATH="$LIBSMI_PATH" smilint -l 6 -s -m -i module-name-suffix $MODULES 2>&1)" || true
# smilint exits 0 even with findings; the bar is "no output at all".
if [ -n "$out" ]; then
  echo "$out"
  rc=1
fi

echo "→ RFC 4181 descriptors (no hyphen, at most 32 octets)"
# libsmi does not flag a hyphen in an SMIv2 descriptor, and RFC 4181 section
# 4.6.2 forbids it.
bad="$(grep -hE '^[a-z][A-Za-z0-9-]* +(MODULE-IDENTITY|OBJECT-IDENTITY|OBJECT-TYPE|NOTIFICATION-TYPE|OBJECT-GROUP|NOTIFICATION-GROUP|MODULE-COMPLIANCE|OBJECT IDENTIFIER)' "$MIBS"/*.mib \
  | awk '{ if ($1 ~ /-/ || length($1) > 32) print "bad descriptor: " $1 }')"
if [ -n "$bad" ]; then
  echo "$bad"
  rc=1
fi

echo "→ snmptranslate -Tp"
# Net-SNMP resolves SPATIUM-SMI through SPATIUMDDI-MIB's IMPORTS.
if ! snmptranslate -M "+$MIBS" -m +SPATIUMDDI-MIB -Tp .1.3.6.1.4.1.67298; then
  rc=1
fi

echo "→ mibdump (pysmi)"
# Every source is local: a module that only compiles because mibdump borrowed
# an import from the network would prove nothing offline.
dest="$(mktemp -d)"
if ! mibdump --mib-source "$MIBS" --mib-source /usr/share/snmp/mibs \
    --destination-directory "$dest" --no-python-compile $MODULES >"$dest/log" 2>&1; then
  cat "$dest/log"
  rc=1
fi
for m in $MODULES; do
  if ! grep -q "^Created/updated MIBs:.*$m" "$dest/log"; then
    echo "mibdump did not compile $m"
    cat "$dest/log"
    rc=1
  fi
done
grep -q "^Failed MIBs: *$" "$dest/log" && grep -q "^Missing source MIBs: *$" "$dest/log" || {
  cat "$dest/log"
  rc=1
}

[ "$rc" -eq 0 ] && echo "MIBS OK" || echo "MIBS FAILED"
exit "$rc"
