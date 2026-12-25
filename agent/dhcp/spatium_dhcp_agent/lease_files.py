"""The two Kea lease files, from the one name ``KEA_LEASE_FILE`` gives (#6324).

The agent (render and lease tailer) and the entrypoint must name the same file
for kea-dhcp6, and never the one kea-dhcp4 writes: kea-dhcp6 refuses a file
with a DHCPv4 header, so a shared name had the container restart for ever. The
entrypoint therefore asks here::

    python3 -m spatium_dhcp_agent.lease_files name /var/lib/kea/dhcp.csv
    python3 -m spatium_dhcp_agent.lease_files hand-over /var/lib/kea/dhcp.csv
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path, PurePosixPath

import structlog

from .lease_repair import _first_line, _sibling, header_accepted
from .log import configure_logging

log = structlog.get_logger(__name__)

#: What the image's own kea-dhcp6.conf opens until the agent applies a config.
IMAGE_LEASE_FILE_V6 = "/var/lib/kea/kea-leases6.csv"


def lease_file_v6(v4: str | os.PathLike[str]) -> str:
    """kea-dhcp6's memfile: in the same directory as ``v4``, because Kea takes
    lease files from one directory only. ``leases4`` in the file name becomes
    ``leases6``; a name without it gets ``-v6`` before its extension
    (``dhcp.csv`` → ``dhcp-v6.csv``)."""
    path = PurePosixPath(v4)
    name = path.name
    if "leases4" in name:
        name = name.replace("leases4", "leases6")
    else:
        stem, extension = os.path.splitext(name)
        name = f"{stem}-v6{extension}"
    return str(path.parent / name)


def hand_over_v6_files(v4: Path) -> None:
    """Give kea-dhcp6 a lease file it wrote under the name it used to share.

    A name without ``leases4`` anywhere was both daemons'. Usually kea-dhcp4
    wrote the file first and it stays where it is. One that begins with the
    DHCPv6 header (created anew while both were starting, say) holds
    kea-dhcp6's leases, which kea-dhcp4 must not read: it moves to the v6 name,
    with the files a lease-file cleanup left beside it."""
    if "leases4" in str(v4):
        return  # never shared
    v6 = Path(lease_file_v6(v4))
    for suffix in ("completed", "2", "1", None):
        source = _sibling(v4, suffix) if suffix else v4
        target = _sibling(v6, suffix) if suffix else v6
        try:
            if target.exists() or not source.is_file():
                continue
            line = _first_line(source)
            if header_accepted(line, 4) or not header_accepted(line, 6):
                continue
            os.rename(source, target)
        except OSError as exc:
            log.error("kea_lease_file_hand_over_failed", file=str(source), error=str(exc))
            continue
        log.warning(
            "kea_lease_file_handed_to_dhcp6",
            file=str(source),
            renamed_to=str(target),
            reason="it holds DHCPv6 leases, and kea-dhcp6 now has a name of its own",
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("name", "hand-over"))
    parser.add_argument("lease_file", help="the DHCPv4 lease file (KEA_LEASE_FILE)")
    args = parser.parse_args(argv)
    if args.command == "name":
        # Read by the entrypoint: the path and nothing else on stdout.
        print(lease_file_v6(args.lease_file))
        return 0
    configure_logging(os.environ.get("LOG_LEVEL", "INFO"))
    if str(PurePosixPath(args.lease_file)) == IMAGE_LEASE_FILE_V6:
        log.error(
            "kea_lease_file_is_dhcp6_default",
            file=args.lease_file,
            detail=(
                "KEA_LEASE_FILE names the file kea-dhcp6 opens when the container "
                "starts, so both Kea daemons use it; choose another name"
            ),
        )
    hand_over_v6_files(Path(args.lease_file))
    return 0


if __name__ == "__main__":
    sys.exit(main())
