"""Kea is started with poll(), not its default select() (#6224).

With select(), Kea 3.2.1 spins a CPU core once an interface it holds a raw
socket on goes down. The entrypoint sets ``KEA_EVENT_HANDLER_TYPE`` for both
daemons. These tests run the SHIPPED entrypoint, its fixed paths moved into a
temporary directory, with stand-ins for Kea and the agent that record what
they were started with. That a real Kea then stays idle is measured by
``scripts/kea-link-down-check.sh``, which needs Docker.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ENTRYPOINT = Path(__file__).parents[1] / "images" / "kea" / "entrypoint.sh"

# Records its view of the variable, then stays alive until the test ends it.
KEA_STUB = """#!/bin/sh
echo "${KEA_EVENT_HANDLER_TYPE:-unset}" > "$SEEN/$(basename "$0")"
exec sleep 30
"""

# Ends the entrypoint once both daemons have recorded.
AGENT_STUB = """#!/bin/sh
for _ in $(seq 100); do
    [ -s "$SEEN/kea-dhcp4" ] && [ -s "$SEEN/kea-dhcp6" ] && exit 0
    sleep 0.1
done
exit 1
"""


def _started_with(tmp_path: Path, operator_value: str | None) -> dict[str, str]:
    bin_dir = tmp_path / "bin"
    seen = tmp_path / "seen"
    bin_dir.mkdir()
    seen.mkdir()
    stubs = {
        "kea-dhcp4": KEA_STUB,
        "kea-dhcp6": KEA_STUB,
        "spatium-dhcp-agent": AGENT_STUB,
        # The root start drops privileges through these; the stubs just run.
        "su-exec": '#!/bin/sh\nshift\nexec "$@"\n',
        "setpriv": '#!/bin/sh\nwhile [ "${1#--}" != "$1" ]; do\n'
        '    case "$1" in --reuid|--regid|--inh-caps|--ambient-caps) shift ;; esac\n'
        "    shift\ndone\n"
        'exec "$@"\n',
        "chown": "#!/bin/sh\nexit 0\n",
    }
    for name, body in stubs.items():
        path = bin_dir / name
        path.write_text(body)
        path.chmod(0o755)

    script = ENTRYPOINT.read_text(encoding="utf-8")
    for fixed in ("/var/lib/spatium-dhcp-agent", "/var/lib/kea", "/run/kea", "/var/log/kea"):
        script = script.replace(fixed, f"{tmp_path}{fixed}")
    entrypoint = tmp_path / "entrypoint.sh"
    entrypoint.write_text(script)

    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "SEEN": str(seen),
        "SPATIUM_API_URL": "http://127.0.0.1:9",
        "SPATIUM_AGENT_KEY": "test",
    }
    if operator_value is not None:
        env["KEA_EVENT_HANDLER_TYPE"] = operator_value
    log = tmp_path / "entrypoint.log"
    # A file, not a pipe: a stub's ``sleep`` outlives the shell and would hold
    # a pipe open.
    with log.open("w") as out:
        subprocess.run(
            ["sh", str(entrypoint)],
            env=env,
            stdout=out,
            stderr=subprocess.STDOUT,
            timeout=60,
            check=False,
            start_new_session=True,
        )
    return {p.name: p.read_text().strip() for p in seen.iterdir()}


@pytest.mark.parametrize(
    ("operator_value", "expected"),
    [(None, "poll"), ("", "poll"), ("select", "select")],
)
def test_both_kea_daemons_are_started_with_the_event_handler(
    tmp_path: Path, operator_value: str | None, expected: str
) -> None:
    started = _started_with(tmp_path, operator_value)

    assert started == {"kea-dhcp4": expected, "kea-dhcp6": expected}
