"""No ordering cycle through ssh.socket (#5718).

``sockets.target`` is ordered Before ``basic.target`` and After every
socket unit, so a unit ordered Before ``ssh.socket`` (or a unit that is
After one of those) must not keep the default dependencies: those add
``After=basic.target`` and close the loop. systemd breaks such a loop by
deleting a job at every boot, which can drop the very unit that makes
the host keys.

    python3 -m pytest appliance/tests/test_ssh_units_no_ordering_cycle_5718.py -v
"""

from __future__ import annotations

from pathlib import Path

UNIT_DIR = (
    Path(__file__).resolve().parents[1] / "mkosi.extra" / "etc" / "systemd" / "system"
)

# Distro-provided edges (a -> b means "a starts before b").
FIXED = {
    "ssh.socket": {"sockets.target"},
    "sockets.target": {"basic.target"},
    "basic.target": {"multi-user.target"},
}


def _parse(path: Path) -> dict[str, list[str]]:
    """[Unit] keys -> every value, repeated keys accumulated.

    Not configparser: it keeps only the LAST of a repeated key, and these
    units repeat After=/Before= lines.
    """
    out: dict[str, list[str]] = {}
    in_unit = False
    for raw in path.read_text().splitlines():
        ln = raw.strip()
        if not ln or ln.startswith(("#", ";")):
            continue
        if ln.startswith("["):
            in_unit = ln == "[Unit]"
            continue
        if in_unit and "=" in ln:
            k, v = ln.split("=", 1)
            out.setdefault(k.strip(), []).extend(v.split())
    return out


def _graph() -> dict[str, set[str]]:
    g: dict[str, set[str]] = {k: set(v) for k, v in FIXED.items()}
    for path in sorted(UNIT_DIR.glob("*.service")):
        name = path.name
        u = _parse(path)
        g.setdefault(name, set())
        default = (u.get("DefaultDependencies") or ["yes"])[-1].lower()
        if default not in ("no", "false", "0"):
            g.setdefault("basic.target", set()).add(name)
        for b in u.get("Before", []):
            g[name].add(b)
        for a in u.get("After", []):
            g.setdefault(a, set()).add(name)
    return g


def _find_cycle(g: dict[str, set[str]]) -> list[str] | None:
    state: dict[str, int] = {}
    stack: list[str] = []

    def dfs(n: str) -> list[str] | None:
        state[n] = 1
        stack.append(n)
        for m in sorted(g.get(n, ())):
            if state.get(m) == 1:
                return stack[stack.index(m) :] + [m]
            if m not in state:
                c = dfs(m)
                if c:
                    return c
        stack.pop()
        state[n] = 2
        return None

    for n in sorted(g):
        if n not in state:
            c = dfs(n)
            if c:
                return c
    return None


def test_no_ordering_cycle_through_ssh_socket() -> None:
    cycle = _find_cycle(_graph())
    assert cycle is None, "ordering cycle: " + " -> ".join(cycle or [])


def test_hostkey_units_opt_out_of_basic_target() -> None:
    for name in ("spatium-ssh-hostkeys.service", "spatium-live-bootstrap.service"):
        u = _parse(UNIT_DIR / name)
        assert (u.get("DefaultDependencies") or ["yes"])[-1] == "no", name


def test_hostkeys_still_ordered_before_sshd() -> None:
    u = _parse(UNIT_DIR / "spatium-ssh-hostkeys.service")
    assert "ssh.socket" in u["Before"] and "ssh.service" in u["Before"]
    assert "spatium-live-bootstrap.service" in u["After"]


def test_hostkey_units_stop_at_shutdown() -> None:
    # DefaultDependencies=no also drops the implicit shutdown ordering;
    # without these a oneshot RemainAfterExit unit is never stopped cleanly.
    for name in ("spatium-ssh-hostkeys.service", "spatium-live-bootstrap.service"):
        u = _parse(UNIT_DIR / name)
        assert "shutdown.target" in u.get("Conflicts", []), name
        assert "shutdown.target" in u.get("Before", []), name
