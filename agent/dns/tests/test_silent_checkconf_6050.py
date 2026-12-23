"""named-checkconf refuses a dnssec-policy inside a view without a word (#6050).

The fake below behaves as BIND 9.20.30's ``named-checkconf`` does: a refused
policy is explained when it stands alone, and is silent once a ``view`` uses it.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.bind9 import Bind9Driver, _render_dnssec_policies

_SECRET = "c2VjcmV0LXNlY3JldC1zZWNyZXQ="


def _conf(*names: str) -> str:
    policies = _render_dnssec_policies(
        [{"name": n, "nsec3": n.startswith("salted")} for n in names]
    )
    return (
        f'key "operator" {{ algorithm hmac-sha256; secret "{_SECRET}"; }};\n'
        + policies
        + 'view "v" {\n    zone "a.test" { type primary; dnssec-policy "x"; };\n};\n'
    )


class _Checkconf:
    def __init__(self, bad: dict[str, str], whole: str = "", rc: int = 1) -> None:
        self.bad, self.whole, self.rc = bad, whole, rc
        self.alone: list[tuple[Path, str]] = []
        self.timeouts: list[float] = []

    def __call__(self, cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        path = Path(cmd[-1])
        if path.name == "named.check.conf":
            return subprocess.CompletedProcess(cmd, self.rc, stdout=self.whole, stderr="")
        text = path.read_text()
        self.alone.append((path, text))
        self.timeouts.append(kw["timeout"])
        name = re.match(r'dnssec-policy "([^"]+)"', text)
        assert name is not None
        why = self.bad.get(name.group(1))
        out = "".join(
            f"{path}:1: dnssec-policy: {line}\n" for line in (why or "").split("|") if why
        )
        return subprocess.CompletedProcess(cmd, 1 if why else 0, stdout=out, stderr="")


def _refusal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, conf: str, fake: Any) -> str:
    (tmp_path / "rendered.new").mkdir(parents=True)
    (tmp_path / "rendered.new" / "named.conf").write_text(conf)
    monkeypatch.setattr(bind9.shutil, "which", lambda _: "/x")
    monkeypatch.setattr(bind9.subprocess, "run", fake)
    with pytest.raises(RuntimeError) as ei:
        Bind9Driver(tmp_path).validate()
    # Nothing written for the check is left behind.
    assert sorted(p.name for p in (tmp_path / "rendered.new").iterdir()) == ["named.conf"]
    return str(ei.value)


def test_the_refused_policy_is_named_with_binds_reason(tmp_path, monkeypatch) -> None:
    fake = _Checkconf({"short": "key lifetime is short|failed to configure keys"})
    msg = _refusal(tmp_path, monkeypatch, _conf("good", "short", "salted"), fake)

    assert msg == (
        'named-checkconf failed: DNSSEC policy "short" is refused: '
        "dnssec-policy: key lifetime is short; dnssec-policy: failed to configure keys"
    )
    # One file per policy, holding that policy and nothing else.
    assert [t.split('"')[1] for _, t in fake.alone] == ["good", "short", "salted"]
    for path, text in fake.alone:
        assert text.startswith("dnssec-policy ") and text.endswith("\n};\n")
        assert text.count("dnssec-policy") == 1
        assert _SECRET not in text and "key " not in text.split("keys {")[0]
        assert not path.exists()
    assert all(0 < t <= 30 for t in fake.timeouts)
    assert _SECRET not in msg


def test_every_refused_policy_is_named_up_to_a_bound(tmp_path, monkeypatch) -> None:
    names = [f"p{i}" for i in range(7)]
    fake = _Checkconf({n: "no" for n in names})
    msg = _refusal(tmp_path, monkeypatch, _conf(*names), fake)

    assert [n for n in names if f'"{n}"' in msg] == names[:5]
    assert msg.endswith("and 2 more refused policies")


@pytest.mark.parametrize(
    ("names", "said"),
    [
        (("good", "fine"), "each DNSSEC policy (2) is accepted on its own"),
        ((), "the config defines no DNSSEC policy to check on its own"),
    ],
)
def test_no_policy_at_fault_says_no_reason_was_given(tmp_path, monkeypatch, names, said) -> None:
    msg = _refusal(tmp_path, monkeypatch, _conf(*names), _Checkconf({}))

    assert msg.startswith("named-checkconf failed: no output (exit status 1, command: ")
    assert f"named-checkconf gave no reason, and {said}. Check what changed last" in msg
    assert _SECRET not in msg


def test_a_check_that_hangs_keeps_the_first_report(tmp_path, monkeypatch) -> None:
    def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[-1].endswith("named.check.conf"):
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    msg = _refusal(tmp_path, monkeypatch, _conf("a", "b"), run)

    assert "exit status 1" in msg
    assert "2 of 2 DNSSEC policies could not be checked on their own" in msg


@pytest.mark.parametrize(
    ("whole", "rc", "expected"),
    [
        ("named.conf:20: undefined ACL 'x'\n", 1, "named.conf:20: undefined ACL 'x'"),
        # Killed by a signal: nothing was refused, so nothing is checked again.
        ("", -9, None),
    ],
)
def test_other_failures_are_reported_as_before(tmp_path, monkeypatch, whole, rc, expected) -> None:
    fake = _Checkconf({"x": "bad"}, whole=whole, rc=rc)
    msg = _refusal(tmp_path, monkeypatch, _conf("x"), fake)

    check = tmp_path / "rendered.new" / "named.check.conf"
    expected = expected or f"no output (exit status {rc}, command: named-checkconf {check})"
    assert msg == f"named-checkconf failed: {expected}"
    assert fake.alone == []
