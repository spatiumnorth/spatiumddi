"""#6284 — a mirror install stopped before mkfs can be run again.

Between ``mdadm --create`` and the file systems the arrays carry no label,
so the installer took them for somebody else's RAID and refused the disks.

The functions are run for real against a stubbed sysfs tree and stubbed
``lsblk`` / ``mdadm`` / ``partx``. The direction that matters most is the
refusals: an array that is not provably this installer's own unfinished one
must never be accepted.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _installer_source import SRC, extract_fn

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")

OURS = {"state": 3, "root_a": 4, "root_b": 5, "var": 6}
INCOMPLETE = "spatium-incomplete"

FNS = (
    "_disk_hazard",
    "_md_refusal",
    "_md_array_is_ours",
    "_md_array_is_unfinished_install",
    "_clear_old_member",
    "_create_mirror_arrays",
    "partition_node",
    "md_node",
)


class Rig:
    """A fake sysfs tree plus the answers of lsblk, mdadm and partx."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        for d in ("sys", "class", "detail", "label", "p2", "super"):
            (tmp / d).mkdir()

    def disk(self, name: str, p2: str = INCOMPLETE) -> None:
        (self.tmp / "sys" / name / "holders").mkdir(parents=True)
        (self.tmp / "p2" / name).write_text(p2)

    def array(
        self,
        md: str,
        name: str,
        members: list[tuple[str, int]],
        *,
        label: str = "",
        level: str = "raid1",
        inactive: bool = False,
    ) -> None:
        """``members``: (disk, partition number)."""
        for disk, num in members:
            part = self.tmp / "sys" / disk / f"{disk}{num}"
            (part / "holders" / md).mkdir(parents=True, exist_ok=True)
            (part / "partition").write_text(f"{num}\n")
            slaves = self.tmp / "sys" / md / "slaves"
            slaves.mkdir(parents=True, exist_ok=True)
            (slaves / f"{disk}{num}").mkdir()
            sb = f"MD_LEVEL={level}\nMD_NAME={name}\n"
            (self.tmp / "super" / f"{disk}{num}").write_text(sb)
        # mdadm --detail reports no level for an inactive array.
        detail = "" if inactive else f"MD_LEVEL={level}\n"
        (self.tmp / "detail" / md).write_text(f"{detail}MD_NAME={name}\n")
        (self.tmp / "label" / md).write_text(label)

    def run(self, call: str, *, mdadm: bool = True) -> subprocess.CompletedProcess[str]:
        t = self.tmp
        fns = "\n".join(extract_fn(n) for n in FNS if f"\n{n}() {{" in SRC)
        names = re.search(r"^_MD_NAMES=.*$", SRC, re.M)
        marker = re.search(r"^INSTALL_INCOMPLETE_NAME=.*$", SRC, re.M)
        assert names and marker
        mdadm_stub = f"""
mdadm() {{
    case "$1" in
        --detail) cat "{t}/detail/${{3##*/}}" ;;
        --examine) cat "{t}/super/${{@: -1:1}}" 2>/dev/null || cat "{t}/super/$(basename "${{@: -1:1}}")" 2>/dev/null ;;
        --stop) echo "stop $2" >> {t}/calls ;;
        --zero-superblock) echo "zero $2" >> {t}/calls ;;
        --create) echo "create $2" >> {t}/calls ;;
    esac
}}
"""
        script = f"""set -uo pipefail
INSTALL_LOG={t}/log
SYS_BLOCK={t}/sys
SYS_CLASS_BLOCK={t}/class
{marker.group(0)}
{names.group(0)}
log() {{ echo "$*" >> "$INSTALL_LOG"; }}
lsblk() {{ cat "{t}/label/${{@: -1:1}}" 2>/dev/null || cat "{t}/label/$(basename "${{@: -1:1}}")"; }}
partx() {{ echo "1 bios_boot"; echo "2 $(cat "{t}/p2/$(basename "${{@: -1:1}}")")"; }}
{mdadm_stub if mdadm else ""}
{fns}
{call}
"""
        path = t / "run.sh"
        path.write_text(script)
        env = None if mdadm else {"PATH": "/nonexistent"}
        return subprocess.run(
            [shutil.which("bash") or "bash", str(path)],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )

    def hazard(self, disk: str) -> str:
        r = self.run(f"_disk_hazard /dev/{disk}")
        assert r.returncode == 0, r.stderr
        return r.stdout


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def unfinished_mirror(rig: Rig, p2: str = INCOMPLETE, **kw: str) -> None:
    rig.disk("vda", p2)
    rig.disk("vdb", p2)
    # The kernel's numbers follow assembly order, not the partitions.
    for md, name in zip(("md127", "md124", "md125", "md126"), OURS):
        rig.array(md, f"any:{name}", [("vda", OURS[name]), ("vdb", OURS[name])], **kw)


# ── The bug ──────────────────────────────────────────────────────────


def test_an_interrupted_mirror_install_can_be_repeated(rig: Rig) -> None:
    unfinished_mirror(rig)
    assert rig.hazard("vda") == ""
    assert rig.hazard("vdb") == ""


def test_one_half_of_an_interrupted_mirror_is_accepted(rig: Rig) -> None:
    rig.disk("vda")
    rig.array("md127", "any:state", [("vda", 3)], inactive=True)
    assert rig.hazard("vda") == ""


def test_two_sets_of_unfinished_arrays_are_each_accepted(rig: Rig) -> None:
    unfinished_mirror(rig)
    rig.disk("vdc")
    rig.array("md10", "any:var", [("vdc", 6)])
    assert rig.hazard("vdc") == ""


# ── What must stay refused ───────────────────────────────────────────


def test_a_finished_install_without_labels_is_not_taken_for_unfinished(rig: Rig) -> None:
    unfinished_mirror(rig, p2="ESP")
    assert "software RAID array" in rig.hazard("vda")


@pytest.mark.parametrize(
    "name,num,level",
    [
        ("any:data", 6, "raid1"),  # not one of our names
        ("any:var", 3, "raid1"),  # our name on the wrong partition
        ("nas:var", 6, "raid1"),  # our name, made with another homehost
        ("var", 6, "raid1"),
        ("any:var", 6, "raid5"),
    ],
)
def test_a_foreign_array_is_refused_even_on_a_marked_disk(
    rig: Rig, name: str, num: int, level: str
) -> None:
    rig.disk("vda")
    rig.array("md0", name, [("vda", num)], level=level)
    assert "software RAID array md0" in rig.hazard("vda")


def test_a_foreign_array_with_our_name_on_a_foreign_disk_is_refused(rig: Rig) -> None:
    rig.disk("vda", p2="Linux filesystem")
    rig.disk("vdb", p2="Linux filesystem")
    rig.array("md0", "any:var", [("vda", 6), ("vdb", 6)])
    assert "software RAID array md0" in rig.hazard("vda")


def test_every_member_has_to_be_on_an_unfinished_disk(rig: Rig) -> None:
    rig.disk("vda")
    rig.disk("vdb", p2="ESP")
    rig.array("md0", "any:var", [("vda", 6), ("vdb", 6)])
    assert rig.hazard("vda") != ""
    assert rig.hazard("vdb") != ""


def test_an_array_of_a_whole_disk_is_refused(rig: Rig) -> None:
    rig.disk("vda")
    (rig.tmp / "sys" / "vda" / "holders" / "md0").mkdir()
    (rig.tmp / "sys" / "md0" / "slaves" / "vda").mkdir(parents=True)
    (rig.tmp / "detail" / "md0").write_text("MD_LEVEL=raid1\nMD_NAME=any:var\n")
    assert "software RAID array md0" in rig.hazard("vda")


@pytest.mark.parametrize("ours_first", [True, False])
def test_one_array_of_ours_does_not_cover_a_foreign_one(rig: Rig, ours_first: bool) -> None:
    rig.disk("vda", p2="ESP")
    nums = (3, 7) if ours_first else (7, 3)
    rig.array("md0", "any:state", [("vda", nums[0])], label="state")
    rig.array("md1", "nas:data", [("vda", nums[1])], label="data")
    assert "software RAID array md1" in rig.hazard("vda")


def test_without_mdadm_nothing_unlabelled_is_ours(rig: Rig) -> None:
    unfinished_mirror(rig)
    r = rig.run("_md_array_is_ours /dev/md127 && echo ours || echo no", mdadm=False)
    assert r.stdout.strip() == "no", r.stderr


def test_a_finished_mirror_is_still_recognised_by_its_labels(rig: Rig) -> None:
    rig.disk("vda", p2="ESP")
    rig.array("md127", "any:var", [("vda", 6)], label="var")
    assert rig.hazard("vda") == ""


def test_the_refusal_says_what_to_do(rig: Rig) -> None:
    rig.disk("vda", p2="x")
    rig.disk("vdb", p2="x")
    rig.array("md0", "nas:data", [("vda", 1), ("vdb", 1)])
    said = rig.hazard("vda")
    assert "name nas:data" in said
    assert "mdadm --stop /dev/md0" in said
    assert "mdadm --zero-superblock /dev/vda1 /dev/vdb1" in said


def test_the_refusal_covers_every_foreign_array_on_the_disk(rig: Rig) -> None:
    rig.disk("vda", p2="x")
    rig.array("md0", "nas:one", [("vda", 1)])
    rig.array("md1", "nas:two", [("vda", 5)])
    said = rig.hazard("vda")
    assert "mdadm --stop /dev/md0 /dev/md1" in said
    assert "mdadm --zero-superblock /dev/vda1 /dev/vda5" in said


# ── The repeat itself ────────────────────────────────────────────────


def test_old_superblocks_are_cleared_before_each_array_is_made(rig: Rig) -> None:
    """The new partitions sit where the old ones did; udev assembles the old
    superblock and ``mdadm --create`` finds the device busy."""
    (rig.tmp / "class" / "vdb3" / "holders" / "md126").mkdir(parents=True)
    (rig.tmp / "super" / "vdb3").write_text("MD_LEVEL=raid1\n")
    rig.run("TARGET_DISK=/dev/vda TARGET_DISK2=/dev/vdb\n_create_mirror_arrays")
    calls = (rig.tmp / "calls").read_text().splitlines()
    assert calls[:3] == ["stop /dev/md126", "zero /dev/vdb3", "create /dev/md/state"]


def test_a_new_partition_is_left_alone(rig: Rig) -> None:
    r = rig.run("_clear_old_member /dev/vda3")
    assert r.returncode == 0, r.stderr
    assert not (rig.tmp / "calls").exists()
