#!/bin/sh
# Patch 004 — drop the live installer's login banner and root hash from
# installs made before the installer scrubbed them.
#
# Until now the installer carried the live session's /etc/motd (its
# log-capture banner, with the session's root password) and its root hash
# into the installed system, and snapshotted both into /usr/lib/etc.image,
# the lower layer of every slot's /etc overlay. `passwd -l root` ran after
# the overlay was mounted, so the lock sits in the upper layer only.
#
# For each reachable /etc layer this patch
#   * replaces a motd carrying the "LIVE INSTALL MODE" marker with the
#     image's own (/usr/share/spatiumddi/motd), and
#   * replaces root's hash with the locked entry `!*` when the merged /etc
#     has root locked. The merged /etc is done last: `passwd -l` left it as
#     `!` followed by the live hash, so a `!`-prefixed hash there that equals
#     a hash one of the copied layers held becomes `!*` too, and `passwd -u`
#     can never bring the live password back. An operator's own locked
#     password (a hash no copied layer holds) stays as it is. When the operator set a root password on purpose
#     (merged /etc unlocked, real hash), a layer holding some other real
#     hash gets the operator's hash instead; nothing is ever locked then.
#
# Layers: the merged /etc; the running slot's own /etc and etc.image (the
# root filesystem bind-mounted without the overlay on top); the other slot
# (by partition label, mounted for the duration). A layer that cannot be
# reached or written is logged in one line and skipped; that is never a
# failure, so it cannot hold back the slot commit.
#
# Idempotent. Env overrides exist for the tests.

set -u

MERGED_ETC=${SPATIUM_MERGED_ETC:-/etc}
IMAGE_MOTD=${SPATIUM_IMAGE_MOTD:-/usr/share/spatiumddi/motd}
MARKER='LIVE INSTALL MODE'

say() { echo "live-banner-root-lock: $*"; }

root_locked() {
    # Field 2 of root's shadow line starts with ! or *
    [ -f "$1/shadow" ] && grep -q '^root:[!*]' "$1/shadow" 2>/dev/null
}

# LOCK=1: merged root is locked, lock the layers too. Otherwise, when the
# operator set a root password (a real hash in the merged /etc), a layer
# holding a DIFFERENT real hash can only be the live session's: it is
# overwritten with the operator's hash, never with a lock.
OPHASH=
LIVE_HASHES=
SLOT_SKIPPED=0
if root_locked "$MERGED_ETC"; then
    LOCK=1
else
    LOCK=0
    OPHASH=$(sed -n 's/^root:\(\$[^:]*\):.*/\1/p' "$MERGED_ETC/shadow" 2>/dev/null | head -n 1)
fi

# fix_etc DIR — one /etc-shaped directory.
fix_etc() {
    _d=$1
    [ -d "$_d" ] || { say "skip $_d: not reachable"; return 0; }
    if [ -f "$_d/motd" ] && grep -q "$MARKER" "$_d/motd" 2>/dev/null; then
        if [ -f "$IMAGE_MOTD" ] && cp "$IMAGE_MOTD" "$_d/motd.new" 2>/dev/null \
            && mv -f "$_d/motd.new" "$_d/motd" 2>/dev/null; then
            say "$_d/motd restored to the image's own"
        else
            rm -f "$_d/motd.new" 2>/dev/null
            say "skip $_d/motd: could not replace it"
        fi
    fi
    # `passwd -l` keeps the previous file as shadow-, with root unlocked.
    if [ "$LOCK" -eq 1 ] && [ -f "$_d/shadow-" ] \
        && grep -q '^root:[^!*]' "$_d/shadow-" 2>/dev/null; then
        if sed -i 's/^root:[^:]*:/root:!*:/' "$_d/shadow-" 2>/dev/null; then
            say "$_d/shadow-: root locked"
        else
            say "skip $_d/shadow-: could not write it"
        fi
    fi
    if [ "$LOCK" -eq 1 ] && [ -f "$_d/shadow" ] \
        && grep -q '^root:[^!*]' "$_d/shadow" 2>/dev/null; then
        _h=$(sed -n 's/^root:\(\$[^:]*\):.*/\1/p' "$_d/shadow" 2>/dev/null | head -n 1)
        [ -n "$_h" ] && LIVE_HASHES="$LIVE_HASHES
$_h"
        if sed -i 's/^root:[^:]*:/root:!*:/' "$_d/shadow" 2>/dev/null; then
            say "$_d/shadow: root locked"
        else
            say "skip $_d/shadow: could not write it"
        fi
    fi
    if [ -n "$OPHASH" ] && [ -f "$_d/shadow" ] \
        && grep -q '^root:\$' "$_d/shadow" 2>/dev/null \
        && ! grep -qF "root:$OPHASH:" "$_d/shadow" 2>/dev/null; then
        if sed -i "s|^root:[^:]*:|root:$OPHASH:|" "$_d/shadow" 2>/dev/null; then
            say "$_d/shadow: root set to the operator's hash"
        else
            say "skip $_d/shadow: could not write it"
        fi
    fi
    return 0
}

# fix_merged — the merged /etc, after every copied layer: fix_etc, then a
# `!`-prefixed live hash (what `passwd -l` made of it) becomes `!*`.
fix_merged() {
    fix_etc "$MERGED_ETC"
    [ "$LOCK" -eq 1 ] && [ -f "$MERGED_ETC/shadow" ] || return 0
    # A slot that could not be read (a mirrored install has no plain
    # partition label) may have held the live hash, so a `!`-prefixed hash
    # cannot be told from it: lock it as `!*`. Root stays locked either way;
    # an operator who locked a password of their own sets a new one.
    if [ "$SLOT_SKIPPED" -eq 1 ] && grep -q '^root:!\$' "$MERGED_ETC/shadow" 2>/dev/null; then
        if sed -i 's/^root:[^:]*:/root:!*:/' "$MERGED_ETC/shadow" 2>/dev/null; then
            say "$MERGED_ETC/shadow: a slot was not readable, locked hash replaced with !*"
        else
            say "skip $MERGED_ETC/shadow: could not write it"
        fi
        return 0
    fi
    [ -n "$LIVE_HASHES" ] || return 0
    _old=$IFS; IFS='
'
    for _h in $LIVE_HASHES; do
        IFS=$_old
        if grep -qF "root:!$_h:" "$MERGED_ETC/shadow" 2>/dev/null; then
            if sed -i 's/^root:[^:]*:/root:!*:/' "$MERGED_ETC/shadow" 2>/dev/null; then
                say "$MERGED_ETC/shadow: locked live hash replaced with !*"
            else
                say "skip $MERGED_ETC/shadow: could not write it"
            fi
            break
        fi
    done
    IFS=$_old
    return 0
}

# fix_tree ROOT — ROOT/etc and ROOT/usr/lib/etc.image.
fix_tree() {
    fix_etc "$1/etc"
    fix_etc "$1/usr/lib/etc.image"
}

if [ -n "${SPATIUM_LAYER_TREES:-}" ]; then
    # Test hook: colon-separated roots replace the live discovery;
    # SPATIUM_SLOT_SKIPPED=1 stands in for a slot that could not be read.
    SLOT_SKIPPED=${SPATIUM_SLOT_SKIPPED:-0}
    OLDIFS=$IFS; IFS=:
    for _t in $SPATIUM_LAYER_TREES; do
        IFS=$OLDIFS
        fix_tree "$_t"
    done
    IFS=$OLDIFS
    fix_merged
    exit 0
fi

fix_etc /usr/lib/etc.image

_tmp=$(mktemp -d 2>/dev/null) || { say "skip slots: no temp dir"; exit 0; }
# rmdir, never a recursive remove: rm descends into a mount that failed to unmount, and
# the mounts here are the running root and the other slot.
trap 'umount "$_tmp/self" 2>/dev/null; umount "$_tmp/other" 2>/dev/null
      rmdir "$_tmp/self" "$_tmp/other" "$_tmp" 2>/dev/null' EXIT
mkdir -p "$_tmp/self" "$_tmp/other"

# Running slot's own /etc: the root filesystem without the overlay on /etc.
if mount --bind / "$_tmp/self" 2>/dev/null; then
    fix_etc "$_tmp/self/etc"
else
    say "skip the running slot's own /etc: bind mount failed"
fi

# The other slot, by partition label. A software-RAID slot has no such
# label on a plain partition, and is skipped by the same test.
_here=$(findmnt -n -o SOURCE / 2>/dev/null || true)
_here=$(readlink -f "$_here" 2>/dev/null || echo "$_here")
for _l in root_A root_B; do
    _dev=$(readlink -f "/dev/disk/by-partlabel/$_l" 2>/dev/null || true)
    if [ -z "$_dev" ] || [ ! -b "$_dev" ]; then
        SLOT_SKIPPED=1
        continue
    fi
    [ "$_dev" = "$_here" ] && continue
    # A member of a software mirror is never mounted on its own: a write would
    # reach one half of the mirror only. The slot counts as not readable.
    if [ "$(blkid -o value -s TYPE "$_dev" 2>/dev/null)" = linux_raid_member ]; then
        say "skip $_l: $_dev is a mirror member"
        SLOT_SKIPPED=1
        continue
    fi
    if mount "$_dev" "$_tmp/other" 2>/dev/null; then
        fix_tree "$_tmp/other"
        umount "$_tmp/other" 2>/dev/null || say "skip: could not unmount $_dev"
    else
        say "skip $_l: could not mount $_dev"
        SLOT_SKIPPED=1
    fi
done
fix_merged
exit 0
