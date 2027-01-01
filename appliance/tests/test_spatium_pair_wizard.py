"""The ``spatium-pair`` wizard, run as shipped with ``whiptail`` and ``kubectl``
stubbed (#6825, #6826, #6827).

What is typed is data: it is checked with the installer's own URL rule before
anything is written, and the files it goes to are parsed, never sourced.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

BIN = Path(__file__).resolve().parents[1] / "mkosi.extra/usr/local/bin"
OLD_URL = "https://old.example.test/"
NEW_URL = "https://new.example.test:8443"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("python3") is None,
    reason="bash and python3 required",
)

# Each line of the answers file is one box: "OK<tab>text", "YES", "NO", "ESC".
# A message box takes no answer. Like whiptail, the text goes to stderr.
WHIPTAIL = """#!/bin/bash
printf '%s\\n' "$@" "--end--" >> "$LAB/boxes"
case " $* " in *" --msgbox "*) exit 0 ;; esac
line=$(head -n1 "$LAB/answers"); sed -i 1d "$LAB/answers"
case "$line" in
    OK*) printf '%s' "${line#OK?}" >&2; exit 0 ;;
    YES) exit 0 ;;
    *) exit 1 ;;
esac
"""

# One pod before the restart, another one after it.
KUBECTL = """#!/bin/bash
echo "$*" >> "$LAB/kubectl"
case " $* " in
    *" rollout "*) touch "$LAB/restarted" ;;
    *" get pod "*) [ -e "$LAB/restarted" ] && echo pod/new || echo pod/old ;;
    *" logs pod/new "*) cat "$LAB/log" ;;
    *" logs pod/old "*) echo '{"event": "supervisor.register.persisted"}' ;;
esac
"""


class Lab:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.role_config = root / "etc/role-config"
        self.env = root / "etc/.env"
        self.state = root / "state/spatium-config.yaml"
        for d in ("etc", "state", "bin", "persist"):
            (root / d).mkdir()
        self.role_config.write_text(
            f"ROLE=appliance\nCONTROL_PLANE_URL={OLD_URL}\nBOOTSTRAP_PAIRING_CODE=11111111\n"
        )
        self.env.write_text(
            f"SECRET_KEY=keep\nCONTROL_PLANE_URL={OLD_URL}\nBOOTSTRAP_PAIRING_CODE=11111111\n"
        )
        self.state.write_text(
            f'hostname: "node1"\nrole: "appliance"\ncontrol_plane_url: "{OLD_URL}"\n'
            'bootstrap_pairing_code: "11111111"\nnetwork_mode: "dhcp"\n'
        )
        self.state.chmod(0o600)
        (root / "k3s.yaml").touch()
        self.log("persisted")
        script = (BIN / "spatium-pair").read_text(encoding="utf-8")
        for old, new in (
            ("/etc/spatiumddi/role-config", str(self.role_config)),
            ("/etc/spatiumddi/.env", str(self.env)),
            ("/var/lib/spatium-state/spatium-config.yaml", str(self.state)),
            ("/etc/rancher/k3s/k3s.yaml", str(root / "k3s.yaml")),
            ("/var/persist/spatium-supervisor", str(root / "persist")),
            ("PAIR_WAIT=60", "PAIR_WAIT=1"),
        ):
            script = script.replace(old, new)
        self._tool("spatium-pair", script)
        self._tool("whiptail", WHIPTAIL)
        self._tool("kubectl", KUBECTL)
        self._tool("id", "#!/bin/sh\necho 0\n")
        self._tool("sleep", "#!/bin/sh\nexec /bin/sleep 0.05\n")
        shutil.copy(BIN / "spatium-preseed-parse", root / "bin/spatium-preseed-parse")
        (root / "bin/spatium-preseed-parse").chmod(0o755)

    def _tool(self, name: str, text: str) -> None:
        path = self.root / "bin" / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)

    def log(self, event: str) -> None:
        (self.root / "log").write_text(f'{{"event": "supervisor.register.{event}"}}\n')

    def run(self, *answers: str) -> subprocess.CompletedProcess[str]:
        (self.root / "answers").write_text("".join(f"{a}\n" for a in answers))
        (self.root / "restarted").unlink(missing_ok=True)
        (self.root / "boxes").write_text("")
        return subprocess.run(
            ["bash", str(self.root / "bin/spatium-pair")],
            env={
                "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
                "LAB": str(self.root),
                "LC_ALL": "C.UTF-8",
            },
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def files(self) -> tuple[str, str, str]:
        return self.role_config.read_text(), self.env.read_text(), self.state.read_text()

    @property
    def boxes(self) -> str:
        return (self.root / "boxes").read_text()


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    return Lab(tmp_path)


@pytest.mark.parametrize(
    "typed",
    [
        "https://cp.example.test/;touch ran",
        "https://cp.example.test/;touch${IFS}ran",
        "https://cp.example.test/$(touch${IFS}ran)",
        "https://cp.example.test/`touch${IFS}ran`",
        "https://cp.example.test/\\nEXTRA=1",
        'https://cp.example.test/"',
        "ftp://cp.example.test/",
        "https://",
        "",
    ],
)
def test_a_bad_url_is_refused_and_nothing_is_written(lab: Lab, typed: str) -> None:
    before = lab.files()
    # The box comes back; Esc leaves. Then a second run reads the files again.
    # The two answers after the URL would write it, were it taken.
    assert lab.run(f"OK\t{typed}", "ESC").returncode != 0
    assert "--msgbox" in lab.boxes
    lab.run(f"OK\t{typed}", "OK\t12345678", "YES")
    lab.run("ESC")
    assert lab.files() == before
    assert not (lab.root / "ran").exists()


def test_the_files_are_parsed_not_run(lab: Lab) -> None:
    evil = f"{OLD_URL};touch {lab.root}/ran"
    for path in (lab.role_config, lab.env):
        path.write_text(path.read_text().replace(OLD_URL, evil))
    lab.run("ESC")
    assert not (lab.root / "ran").exists()
    assert evil in lab.boxes  # offered as it stands, to be corrected


def test_no_check_means_no_change(lab: Lab) -> None:
    before = lab.files()
    (lab.root / "bin/spatium-preseed-parse").write_text("#!/bin/sh\nexit 1\n")
    result = lab.run(f"OK\t{NEW_URL}", "OK\t12345678", "YES")
    assert result.returncode != 0
    assert "could not be checked" in result.stderr
    assert lab.files() == before


def test_plain_http_is_asked_about(lab: Lab) -> None:
    before = lab.files()
    lab.run("OK\thttp://lab.example.test", "NO", "ESC")
    assert lab.files() == before
    lab.run("OK\thttp://lab.example.test", "YES", "OK\t12345678", "YES")
    assert "CONTROL_PLANE_URL=http://lab.example.test\n" in lab.role_config.read_text()


@pytest.mark.parametrize("typed", ["1234-5678", "1234 5678", " 12345678 "])
def test_the_code_as_fleet_shows_it(lab: Lab, typed: str) -> None:
    result = lab.run(f"OK\t{NEW_URL}/", f"OK\t{typed}", "YES")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "BOOTSTRAP_PAIRING_CODE=12345678\n" in lab.role_config.read_text()
    assert f"{NEW_URL}/appliance" in lab.boxes


def test_all_three_files_get_the_new_values(lab: Lab) -> None:
    assert lab.run(f"OK\t{NEW_URL}", "OK\t12345678", "YES").returncode == 0
    role_config, env, state = lab.files()
    assert role_config == (
        f"ROLE=appliance\nCONTROL_PLANE_URL={NEW_URL}\nBOOTSTRAP_PAIRING_CODE=12345678\n"
    )
    assert env == (
        f"SECRET_KEY=keep\nCONTROL_PLANE_URL={NEW_URL}\nBOOTSTRAP_PAIRING_CODE=12345678\n"
    )
    assert state == (
        f'hostname: "node1"\nrole: "appliance"\ncontrol_plane_url: "{NEW_URL}"\n'
        'bootstrap_pairing_code: "12345678"\nnetwork_mode: "dhcp"\n'
    )
    assert lab.state.stat().st_mode & 0o777 == 0o600


def test_the_boot_script_reads_the_new_values_back(lab: Lab) -> None:
    lab.run(f"OK\t{NEW_URL}", "OK\t12345678", "YES")
    render = (BIN / "spatium-etc-render").read_text(encoding="utf-8")
    start = render.index("get_cfg() {")
    get_cfg = render[start : render.index("\n}\n", start) + 3]
    out = subprocess.run(
        ["sh", "-c", get_cfg + "get_cfg control_plane_url; get_cfg bootstrap_pairing_code"],
        env={"PATH": os.environ["PATH"], "CONFIG": str(lab.state)},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert out == f"{NEW_URL}\n12345678\n"


def test_the_box_offers_what_the_supervisor_uses(lab: Lab) -> None:
    lab.env.write_text(f"CONTROL_PLANE_URL={NEW_URL}\n")
    lab.run("ESC")
    assert NEW_URL in lab.boxes
    assert OLD_URL not in lab.boxes


def test_no_state_config_is_not_created(lab: Lab) -> None:
    lab.state.unlink()
    assert lab.run(f"OK\t{NEW_URL}", "OK\t12345678", "YES").returncode == 0
    assert list(lab.state.parent.iterdir()) == []


@pytest.mark.parametrize(
    ("event", "says", "ok"),
    [
        ("persisted", "accepted the code", True),
        ("code_rejected", "refused the code", False),
        ("cached", "the code was not used", False),
        ("revoked", "because it is revoked", False),
        ("throttled", "last answer: throttled", True),
        ("revoked_reregister", "not accepted yet.", True),
    ],
)
def test_the_end_says_what_the_control_plane_answered(
    lab: Lab, event: str, says: str, ok: bool
) -> None:
    lab.log(event)
    result = lab.run(f"OK\t{NEW_URL}", "OK\t12345678", "YES")
    assert says in result.stdout
    assert (result.returncode == 0) is ok
    assert "claimed" not in result.stdout
    assert ("accepted the code" in result.stdout) is (event == "persisted")
