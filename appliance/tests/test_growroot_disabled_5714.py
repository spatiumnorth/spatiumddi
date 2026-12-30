"""The slot image must not let growroot rewrite the OS disk's partition table (#5714).

``cloud-initramfs-growroot`` runs in the initrd of every boot and grows the
root partition into free space right behind it. On a split install (/var on
its own disk) root_B has no p6 behind it, so the first boot of slot B grew it
over all the free space the docs promise stays unallocated. growroot does
nothing when ``/etc/growroot-disabled`` exists in the root filesystem.

    python3 -m pytest appliance/tests/test_growroot_disabled_5714.py -v
"""

from __future__ import annotations

from pathlib import Path

APPLIANCE = Path(__file__).resolve().parents[1]


def test_slot_image_ships_growroot_disabled_marker() -> None:
    marker = APPLIANCE / "mkosi.extra" / "etc" / "growroot-disabled"
    assert marker.is_file(), "growroot would grow root_B on a split install's first slot-B boot"


def test_growroot_package_still_needs_its_marker() -> None:
    # If the package is dropped from the image the marker is dead weight; if it
    # stays, the marker above is what keeps it quiet.
    conf = (APPLIANCE / "mkosi.conf").read_text()
    marker = APPLIANCE / "mkosi.extra" / "etc" / "growroot-disabled"
    if "cloud-initramfs-growroot" in conf:
        assert marker.is_file()
