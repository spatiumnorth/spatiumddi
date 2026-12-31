"""#7110: a copy of Redis that has the password already follows a master that has none yet.

When a password is set on Redis while it runs (``redis.auth.enabled``), the pods are replaced one
after the other. The first ones have the password, and the master has none until its own turn
comes. The copies sent it ``AUTH <password>``. Redis takes that for a mistake when it has no
password, so they had no master for the rest of the restart, and the Sentinels, who hear of the
copies from the master, did not know them. In the end one copy could stay behind for good, as the
copy of another copy. Or the Sentinels chose a copy that had been without a master for a minute,
and what was written to Redis in that minute was gone.

A master with that password and one without any both take ``AUTH default <password>``. A copy sends
it when its ``redis.conf`` has ``masteruser`` too.

#7123: another password restarts Redis and everybody who logs in there. They read it when they
start. The chart changed the Secret alone, so nothing restarted, and the old password stayed in use.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_chart_redis_password.py -v
"""

from __future__ import annotations

import hashlib
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "charts" / "spatiumddi"
MANIFEST = ROOT / "k8s" / "ha" / "redis-sentinel.yaml"
PASSWORD = "s3cret"

needs_helm = pytest.mark.skipif(
    shutil.which("helm") is None and not os.environ.get("CI"), reason="helm not installed"
)


def _template(source: str) -> str:
    """``redis.conf`` of a pod, but for what the init container fills in."""
    text = MANIFEST.read_text() if source == "manifest" else subprocess.run(
        ["helm", "template", "rel", str(CHART), "--set", "redis.kind=sentinel",
         "--set", f"redis.auth.enabled={str(source == 'chart').lower()}",
         "-s", "templates/redis-sentinel.yaml"],
        capture_output=True, text=True, check=True).stdout
    (found,) = [d for d in yaml.safe_load_all(text) if d and d["kind"] == "ConfigMap"]
    return next(text for name, text in found["data"].items() if name.startswith("redis.conf"))


def _settings(conf: str) -> dict[str, str]:
    return dict(ln.split(None, 1) for ln in conf.splitlines() if ln.strip() and ln[0] != "#")


def _lets_in(master_has: str | None, copy: dict[str, str]) -> bool:
    """``authCommand`` in ``acl.c`` of Redis 8.10.2, for the AUTH that this copy sends."""
    password, user = copy.get("masterauth"), copy.get("masteruser")
    if password is None:
        return master_has is None
    if master_has is None:
        return user == "default"  # who needs no password may give any, but not without a name
    return password == master_has and user in (None, "default")


@needs_helm
@pytest.mark.parametrize("source", ["chart", "manifest"])
def test_a_copy_gets_in_before_and_after_the_master_has_the_password(source):
    copy = _settings(_template(source))
    assert copy["masterauth"] == copy["requirepass"] == "__PASSWORD__"
    assert _lets_in("__PASSWORD__", copy)
    assert _lets_in(None, copy), (
        "a master that has no password yet refuses this copy: "
        "\"AUTH <password> called without any password configured for the default user\"")


@needs_helm
def test_without_a_password_a_copy_sends_none():
    assert not {"requirepass", "masterauth", "masteruser"} & set(_settings(_template("no auth")))


@needs_helm
@pytest.mark.skipif(shutil.which("redis-server") is None or shutil.which("redis-cli") is None,
                    reason="redis-server not installed")
def test_with_two_real_servers(tmp_path):
    ports = {}
    for name in ("master", "copy"):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            ports[name] = s.getsockname()[1]
    running: dict[str, subprocess.Popen] = {}

    def start(name: str, source: str, *more: str) -> None:
        (tmp_path / name).mkdir(exist_ok=True)
        conf = _template(source).replace("__PASSWORD__", PASSWORD)
        conf = "\n".join([conf.replace("__POD_FQDN__", "127.0.0.1"), "bind 127.0.0.1",
                          f"port {ports[name]}", f"dir {tmp_path / name}", *more, ""])
        running[name] = subprocess.Popen(["redis-server", "-"], stdin=subprocess.PIPE,
                                         stdout=subprocess.DEVNULL, text=True)
        running[name].stdin.write(conf)
        running[name].stdin.close()

    def follows() -> bool:
        until = time.monotonic() + 20
        while time.monotonic() < until:
            said = subprocess.run(
                ["redis-cli", "-p", str(ports["copy"]), "INFO", "replication"], text=True,
                capture_output=True, env={**os.environ, "REDISCLI_AUTH": PASSWORD}).stdout
            if "master_link_status:up" in said:
                return True
            time.sleep(0.2)
        return False

    try:
        start("master", "no auth")
        start("copy", "chart", f"replicaof 127.0.0.1 {ports['master']}")
        assert follows(), "the master has no password yet"
        running["master"].terminate()
        running["master"].wait(20)
        start("master", "chart")
        time.sleep(1)
        assert follows(), "the master has the password"
    finally:
        for server in running.values():
            server.terminate()
            server.wait(20)


# #7123
CHECKSUM = "checksum/redis-password"
KEY = "k" * 64
READERS = {"redis", "api", "worker", "beat"}


def _annotations(password: str = PASSWORD, *sets: str, kind: str = "sentinel",
                 key: str = KEY) -> dict[str, dict[str, str]]:
    """The annotations of every pod template, by component."""
    values = [f"redis.kind={kind}", "redis.auth.enabled=true", f"redis.auth.password={password}",
              f"auth.secretKey={key}", *sets]
    out = subprocess.run(["helm", "template", "rel", str(CHART),
                          *(arg for value in values for arg in ("--set", value))],
                         capture_output=True, text=True, check=True).stdout
    return {d["metadata"]["labels"]["app.kubernetes.io/component"]:
            d["spec"]["template"]["metadata"].get("annotations") or {}
            for d in yaml.safe_load_all(out) if d and d["kind"] in ("Deployment", "StatefulSet")}


@needs_helm
@pytest.mark.parametrize("kind", ["sentinel", "standalone"])
def test_another_password_restarts_redis_and_all_who_log_in_there(kind):
    before, same, after = (_annotations(p, kind=kind) for p in ("one", "one", "two"))
    assert before == same and READERS < set(before)
    assert {name for name in before if before[name] != after[name]} == READERS


@needs_helm
def test_a_short_password_cannot_be_guessed_from_the_hash():
    """Whoever may list pods sees it, so the install's secret key is hashed with the password."""
    (one,), (other,) = ({a[CHECKSUM] for name, a in _annotations(key=key).items()
                         if name in READERS} for key in (KEY, "j" * 64))
    assert one != other
    assert hashlib.sha256(PASSWORD.encode()).hexdigest() not in (one, other)


@needs_helm
@pytest.mark.parametrize("password,sets,key", [
    ("", (), KEY),
    (PASSWORD, ("redis.auth.enabled=false",), KEY),
    (PASSWORD, ("redis.auth.existingSecret=mine",), KEY),
    (PASSWORD, (), ""),
    (PASSWORD, (), "tooshort"),
    (PASSWORD, ("auth.existingSecret=mine",), KEY),
], ids=["generated", "no-password", "own-secret", "no-key", "short-key", "key-not-in-use"])
def test_no_hash_is_shown_that_can_be_guessed_or_is_of_something_else(password, sets, key):
    """A render without a cluster cannot look a secret key up (``helm template``)."""
    assert not any(CHECKSUM in a for a in _annotations(password, *sets, key=key).values())


@needs_helm
def test_an_operators_annotations_stay():
    found = _annotations(PASSWORD, *(f"{name}.podAnnotations.mine=x" for name in
                                     ("api", "worker", "beat")))
    for name in ("api", "worker", "beat"):
        assert found[name]["mine"] == "x" and CHECKSUM in found[name]
