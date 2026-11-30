"""The live installer's login banner and root hash stay off installed systems.

Installer: ``_copy_live_root`` skips ``/etc/motd``, ``_scrub_live_session``
restores the image's motd and locks root in the target's own /etc, and it
runs before the Phase 8a-2 snapshot. Host patch 004 cleans up existing
installs: banner motds are replaced, root is locked only where the merged
/etc has it locked.
"""

from __future__ import annotations

import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

from _installer_source import SRC, extract_fn as _extract

BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="bash required")

PATCH = (
    Path(__file__).parent.parent
    / "mkosi.extra/usr/lib/spatiumddi/host-patches/004-live-banner-root-lock.sh"
)
LIVE_HASH = "$6$salt$livehash"
BANNER = "\nLIVE INSTALL MODE - log-capture credentials:\n  Password: abc\n"
IMAGE = "SpatiumDDI Appliance - useful commands\n"


def _shadow(root_field: str) -> str:
    return f"root:{root_field}:19000:0:99999:7:::\nadmin:$6$x$y:19000:0:99999:7:::\n"


def test_copy_excludes_motd():
    body = _extract("_copy_live_root")
    assert '--exclude="/etc/motd"' in body


def test_scrub_runs_after_copy_before_snapshot():
    copy = SRC.index("        _copy_live_root \\")
    scrub = SRC.index("        _scrub_live_session\n")
    snap = SRC.index('cp -a "$MOUNT/etc/." "$MOUNT/usr/lib/etc.image/"')
    assert copy < scrub < snap


def test_scrub_locks_root_and_restores_motd(tmp_path):
    mnt = tmp_path / "mnt"
    (mnt / "etc").mkdir(parents=True)
    (mnt / "usr/share/spatiumddi").mkdir(parents=True)
    (mnt / "etc/shadow").write_text(_shadow(LIVE_HASH))
    (mnt / "etc/motd").write_text(BANNER)
    (mnt / "usr/share/spatiumddi/motd").write_text(IMAGE)
    script = textwrap.dedent(
        f"""
        set -e
        INSTALL_LOG="{tmp_path}/log"; MOUNT="{mnt}"
        log() {{ echo "$*" >> "$INSTALL_LOG"; }}
        {_extract("_scrub_live_session")}
        _scrub_live_session
        """
    )
    p = subprocess.run([BASH, "-c", script], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    shadow = (mnt / "etc/shadow").read_text()
    assert shadow.startswith("root:!*:19000")
    assert LIVE_HASH not in shadow
    assert "admin:$6$x$y" in shadow
    assert (mnt / "etc/motd").read_text() == IMAGE


def _run_patch(tmp: Path, merged_root: str, layers: dict[str, tuple[str, str]]):
    """layers: name -> (motd, root shadow field), each a tree with etc/."""
    merged = tmp / "merged"
    merged.mkdir()
    (merged / "shadow").write_text(_shadow(merged_root))
    img = tmp / "image-motd"
    img.write_text(IMAGE)
    trees = []
    for name, (motd, field) in layers.items():
        d = tmp / name / "etc"
        d.mkdir(parents=True)
        (d / "motd").write_text(motd)
        (d / "shadow").write_text(_shadow(field))
        trees.append(str(tmp / name))
    env = {
        "PATH": "/usr/bin:/bin",
        "SPATIUM_MERGED_ETC": str(merged),
        "SPATIUM_IMAGE_MOTD": str(img),
        "SPATIUM_LAYER_TREES": ":".join(trees),
    }
    p = subprocess.run(["sh", str(PATCH)], capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stderr
    return p


def test_patch_replaces_banner_and_locks_when_merged_root_locked(tmp_path):
    _run_patch(tmp_path, "!$6$s$h", {"a": (BANNER, LIVE_HASH)})
    d = tmp_path / "a/etc"
    assert (d / "motd").read_text() == IMAGE
    assert (d / "shadow").read_text().startswith("root:!*:")


def test_patch_leaves_operator_motd_and_locked_hash_alone(tmp_path):
    _run_patch(tmp_path, "!*", {"a": ("my own motd\n", "!$6$s$h")})
    d = tmp_path / "a/etc"
    assert (d / "motd").read_text() == "my own motd\n"
    assert (d / "shadow").read_text().startswith("root:!$6$s$h:")


def test_patch_never_touches_operator_root_password(tmp_path):
    _run_patch(tmp_path, "$6$op$erator", {"a": (BANNER, "$6$op$erator")})
    d = tmp_path / "a/etc"
    assert (d / "shadow").read_text().startswith("root:$6$op$erator:")
    assert (d / "motd").read_text() == IMAGE  # the banner itself still goes


def test_patch_skips_unreachable_layer(tmp_path):
    p = _run_patch(tmp_path, "!*", {"a": (BANNER, LIVE_HASH)})
    # a tree with no usr/lib/etc.image is logged and skipped, not an error
    assert "skip" in p.stdout


def test_patch_gives_layers_the_operator_hash_not_the_live_one(tmp_path):
    _run_patch(tmp_path, "$6$op$erator", {"a": (IMAGE, LIVE_HASH), "b": (IMAGE, "*")})
    assert (tmp_path / "a/etc/shadow").read_text().startswith("root:$6$op$erator:")
    assert (tmp_path / "b/etc/shadow").read_text().startswith("root:*:")  # untouched


def test_patch_second_run_changes_nothing(tmp_path):
    _run_patch(tmp_path, "!*", {"a": (BANNER, LIVE_HASH)})
    d = tmp_path / "a/etc"
    before = ((d / "motd").read_bytes(), (d / "shadow").read_bytes())
    _run_patch_again(tmp_path)
    assert ((d / "motd").read_bytes(), (d / "shadow").read_bytes()) == before


def _run_patch_again(tmp: Path):
    env = {
        "PATH": "/usr/bin:/bin",
        "SPATIUM_MERGED_ETC": str(tmp / "merged"),
        "SPATIUM_IMAGE_MOTD": str(tmp / "image-motd"),
        "SPATIUM_LAYER_TREES": str(tmp / "a"),
    }
    p = subprocess.run(["sh", str(PATCH)], capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stderr


def test_patch_cleanup_never_recurses_into_mounts():
    # The temp dir holds the running root and the other slot as mounts; a
    # failed umount followed by rm -rf would delete them.
    body = PATCH.read_text()
    assert "rm -rf" not in body


def test_patch_replaces_locked_live_hash_in_merged_etc(tmp_path):
    # An upgraded install: `passwd -l` left the merged /etc as `!` + the live
    # hash, which a copied layer still holds unlocked. `passwd -u` would bring
    # the live password back, so the merged field becomes `!*` too.
    _run_patch(tmp_path, "!$6$live$h", {"a": (BANNER, "$6$live$h")})
    assert (tmp_path / "merged/shadow").read_text().startswith("root:!*:")
    assert (tmp_path / "a/etc/shadow").read_text().startswith("root:!*:")


def test_patch_keeps_operator_locked_hash_in_merged_etc(tmp_path):
    # A locked hash no copied layer holds is the operator's own: left as it is.
    _run_patch(tmp_path, "!$6$mine$h", {"a": (BANNER, "$6$live$h")})
    assert (tmp_path / "merged/shadow").read_text().startswith("root:!$6$mine$h:")



def _run_raw(tmp: Path, merged_root: str, tree_files: dict[str, str], **extra: str):
    """tree_files: relative path under tmp/a -> content; merged shadow given."""
    merged = tmp / "merged"
    merged.mkdir()
    (merged / "shadow").write_text(_shadow(merged_root))
    img = tmp / "image-motd"
    img.write_text(IMAGE)
    for rel, text in tree_files.items():
        f = tmp / "a" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    (tmp / "a" / "etc").mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": "/usr/bin:/bin",
        "SPATIUM_MERGED_ETC": str(merged),
        "SPATIUM_IMAGE_MOTD": str(img),
        "SPATIUM_LAYER_TREES": str(tmp / "a"),
        **extra,
    }
    p = subprocess.run(["sh", str(PATCH)], capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stderr
    return p


def test_patch_locks_shadow_backup_too(tmp_path):
    # `passwd -l` leaves the previous file as shadow-, with root unlocked.
    _run_raw(tmp_path, "!*", {"etc/shadow-": _shadow("$6$live$h")})
    assert (tmp_path / "a/etc/shadow-").read_text().startswith("root:!*:")


def test_patch_unreadable_slot_locks_merged_hash(tmp_path):
    # A mirrored install: the other slot cannot be read, so the live hash is
    # unknown and a `!`-prefixed hash in the merged /etc becomes `!*`.
    _run_raw(tmp_path, "!$6$live$h", {}, SPATIUM_SLOT_SKIPPED="1")
    assert (tmp_path / "merged/shadow").read_text().startswith("root:!*:")


def test_patch_readable_slots_keep_operator_locked_hash(tmp_path):
    _run_raw(tmp_path, "!$6$mine$h", {})
    assert (tmp_path / "merged/shadow").read_text().startswith("root:!$6$mine$h:")


def test_patch_never_mounts_a_mirror_member():
    # Mounting one member of a software mirror would write to half of it.
    src = PATCH.read_text()
    guard = src.index("linux_raid_member")
    assert guard < src.index('mount "$_dev"'), "the member check must come before the mount"
