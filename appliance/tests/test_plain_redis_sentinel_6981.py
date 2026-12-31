"""#6981: the manifest without Helm starts its Redis pods the way the chart does.

``k8s/ha/redis-sentinel.yaml`` started ``redis-0`` as the master every time, also when the
Sentinels had made another pod the master since. The chart did the same before #1442, and its
start script was mended several times after that, each time in the chart alone. Now the
manifest has that script as text in its ConfigMap, because a manifest cannot include a file.

The first two tests fail when one of the two is changed without the other. So what
``test_redis_sentinel_render_config.py`` and ``test_chart_redis_roll.py`` say of the chart's
script is true of the manifest's as well. The next ones run the manifest's own init container,
with its variables and its templates.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_plain_redis_sentinel_6981.py -v
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "charts" / "spatiumddi"
SCRIPT = CHART / "files" / "redis-sentinel-render-config.sh"
MANIFEST = ROOT / "k8s" / "ha" / "redis-sentinel.yaml"
SYNC = ROOT / "scripts" / "sync_redis_manifest.py"


def _docs(manifests: str) -> dict[str, dict]:
    return {d["kind"]: d for d in yaml.safe_load_all(manifests) if d}


def test_the_manifest_has_the_charts_start_script():
    copy = _docs(MANIFEST.read_text())["ConfigMap"]["data"].get("render-config.sh")
    assert copy == SCRIPT.read_text(), (
        "k8s/ha/redis-sentinel.yaml has a copy of the chart's "
        "files/redis-sentinel-render-config.sh, and one of the two was changed alone. Change "
        "the chart's file, and copy it with: python3 scripts/sync_redis_manifest.py")


def _starts(docs: dict[str, dict]) -> dict[str, object]:
    """All that the start script works with, and what starts after it."""
    conf, spec = docs["ConfigMap"]["data"], docs["StatefulSet"]["spec"]
    pod = spec["template"]["spec"]
    (init,), (redis, sentinel) = pod["initContainers"], pod["containers"]
    volumes = {v["name"]: "the ConfigMap" for v in pod["volumes"]}

    def lines(key: str) -> list[str]:
        return sorted(ln for ln in conf.get(key, "").splitlines() if ln and ln[0] != "#")

    return {
        "redis.conf.tmpl": lines("redis.conf.tmpl"),
        "sentinel.conf.tmpl": lines("sentinel.conf.tmpl"),
        "the number of pods": (conf.get("replicas"), spec["replicas"]),
        "minReadySeconds": spec.get("minReadySeconds"),
        "the name of the init container": init["name"],
        "the variables of the init container": sorted(e["name"] for e in init["env"]),
        "what is mounted": [
            sorted((m["mountPath"], volumes.get(m["name"], "data")) for m in c["volumeMounts"])
            for c in (init, redis, sentinel)],
        "the images": [c["image"] for c in (init, redis, sentinel)],
        "how Redis is started": redis["command"],
        "how its Sentinel is started": sentinel["command"],
    }


@pytest.mark.skipif(
    shutil.which("helm") is None and not os.environ.get("CI"), reason="helm not installed")
def test_all_that_the_script_works_with_is_the_same():
    chart = _starts(_docs(subprocess.run(  # with a password, which the manifest always has
        ["helm", "template", "rel", str(CHART), "--set", "redis.kind=sentinel",
         "--set", "redis.auth.enabled=true", "-s", "templates/redis-sentinel.yaml"],
        capture_output=True, text=True, check=True).stdout))
    manifest = _starts(_docs(MANIFEST.read_text()))
    for what, value in chart.items():
        assert manifest[what] == value, (
            f"{what}: k8s/ha/redis-sentinel.yaml has another one than the chart "
            "(templates/redis-sentinel.yaml with its values as they are). Change both.")


# Every other pod answers: its Sentinel names $SAYS, and heard from it a moment ago, and its
# Redis is a copy with data. With an empty $SAYS nobody does. The clock is a file that only
# the fake ``sleep`` moves on, and in the second $FROM the Sentinels choose $CHOSEN.
FAKES = {
    "redis-cli": r"""
if [ "$(cat "$CLOCK")" -ge "$FROM" ]; then SAYS="$CHOSEN"; fi
[ -n "$SAYS" ] || exit 1
case "$4 $6" in
    "26379 get-master-addr-by-name") printf '%s\n6379\n' "$SAYS.redis-headless.$NS" ;;
    "26379 MASTER") printf '%s\n' config-epoch 3 last-ok-ping-reply 400 num-slaves 2 ;;
    "6379 ") printf 'role:slave\r\nmaster_link_status:up\r\ndb1:keys=7,expires=0\r\n' ;;
esac
""",
    "sleep": 'echo $(($(cat "$CLOCK") + $1)) > "$CLOCK"\n',
    "date": 'cat "$CLOCK"\n',
}
NS = "spatiumddi.svc.cluster.local"


@pytest.fixture
def start(tmp_path):
    """Run what Kubernetes runs before Redis starts in that pod."""
    docs = _docs(MANIFEST.read_text())
    pod = docs["StatefulSet"]["spec"]["template"]["spec"]
    (init,) = pod["initContainers"]
    (config,) = [v["name"] for v in pod["volumes"] if "configMap" in v]
    volumes = {config: tmp_path / "config", "data": tmp_path / "data"}
    for d in (*volumes.values(), tmp_path / "bin"):
        d.mkdir()
    for name, text in docs["ConfigMap"]["data"].items():
        (volumes[config] / name).write_text(text)
    for name, text in FAKES.items():
        (tmp_path / "bin" / name).write_text(f"#!/bin/sh\n{text}")
        (tmp_path / "bin" / name).chmod(0o755)
    command, places = init["command"], {}
    for mount in init["volumeMounts"]:
        here = volumes[mount["name"]]
        command = [word.replace(f"{mount['mountPath']}/", f"{here}/") for word in command]
        places["DATA_DIR" if mount["name"] == "data" else "TMPL_DIR"] = str(here)
    env = {e["name"]: e.get("value", "spatiumddi") for e in init["env"]}

    def run(name: str, says: str, chosen: str = "", at: int = 9999, empty: bool = False,
            password: str = "pw") -> tuple[str | None, str, int]:
        """Whose copy its Redis is, which master its Sentinel watches, and the seconds it took."""
        if not empty:
            (aof := volumes["data"] / "appendonlydir").mkdir()
            (aof / "appendonly.aof.manifest").write_text(
                "file appendonly.aof.1.incr.aof seq 1 type i\n")
            (aof / "appendonly.aof.1.incr.aof").write_text("*1")
        (clock := tmp_path / "clock").write_text("1000")
        out = subprocess.run(command, capture_output=True, text=True, timeout=60, env={
            **env, **places, "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "HOSTNAME": name, "REDIS_PASSWORD": password, "CLOCK": str(clock), "NS": NS,
            "SAYS": says, "CHOSEN": chosen, "FROM": str(1000 + at)})
        assert out.returncode == 0 and not out.stderr, out.stderr
        run.files = [(volumes["data"] / f"{of}.conf").read_text() for of in ("redis", "sentinel")]
        redis, sentinel = ([ln.split() for ln in text.splitlines()] for text in run.files)
        (watched,) = [ln[3] for ln in sentinel if ln[:2] == ["sentinel", "monitor"]]
        followed = [ln[1] for ln in redis if ln[:1] == ["replicaof"]]
        assert len(followed) < 2
        assert all(host.endswith(f".redis-headless.{NS}") for host in (watched, *followed))
        return (followed[0].split(".")[0] if followed else None, watched.split(".")[0],
                int(clock.read_text()) - 1000)

    return run


@pytest.mark.parametrize("name", ["redis-0", "redis-1", "redis-2"])
def test_a_pod_takes_its_role_from_the_sentinels(start, name):
    """``redis-1`` is the master since a failover. ``redis-0`` was a second one when it came
    back. And ``redis-1`` came back as a copy of ``redis-0``, which is its own copy."""
    follows, watches, _ = start(name, says="redis-1")
    assert follows == (None if name == "redis-1" else "redis-1")
    assert watches == "redis-1"


def test_the_old_master_follows_the_one_that_is_chosen_while_it_starts(start):
    assert start("redis-0", says="redis-0", chosen="redis-2", at=5) == ("redis-2", "redis-2", 5)


def test_redis_0_on_a_new_volume_does_not_start_as_the_master(start):
    """The others would copy its nothing."""
    assert start("redis-0", says="redis-0", chosen="redis-1", at=8, empty=True) == (
        "redis-1", "redis-1", 8)


@pytest.mark.parametrize("empty", [True, False], ids=["first-start", "power-cut"])
@pytest.mark.parametrize("name", ["redis-0", "redis-1"])
def test_redis_0_is_the_master_when_no_sentinel_runs(start, name, empty):
    follows, watches, took = start(name, says="", empty=empty)
    assert (follows, watches) == (None if name == "redis-0" else "redis-0", "redis-0")
    # After a minute without an answer. A copy with no data gives redis-0 another one.
    assert took == (120 if empty and name != "redis-0" else 60)


def test_the_names_the_password_and_the_pods_own_number_are_filled_in(start):
    start("redis-2", says="redis-1", password="a/b&c\\d")
    redis, sentinel = start.files
    assert "__" not in redis + sentinel
    assert f"\nreplica-announce-ip redis-2.redis-headless.{NS}\n" in redis
    assert f"\nsentinel announce-ip redis-2.redis-headless.{NS}\n" in sentinel
    assert "\nrequirepass a/b&c\\d\nmasterauth a/b&c\\d\n" in redis
    assert "\nrequirepass a/b&c\\d\n" in sentinel
    assert "\nsentinel failover-timeout mymaster 22000\n" in sentinel  # a second more per pod


def test_no_cpu_quota_holds_the_sentinel():
    """As in the chart (#7153)."""
    pod = _docs(MANIFEST.read_text())["StatefulSet"]["spec"]["template"]["spec"]
    (sentinel,) = [c for c in pod["containers"] if c["name"] == "sentinel"]
    assert "cpu" not in sentinel["resources"]["limits"]


def test_it_can_be_applied_over_an_older_one():
    """Kubernetes refuses a change of these fields in a StatefulSet that is there."""
    spec = _docs(MANIFEST.read_text())["StatefulSet"]["spec"]
    fixed = {k: v for k, v in spec.items() if k not in ("replicas", "template", "minReadySeconds")}
    assert fixed == {
        "serviceName": "redis-headless", "selector": {"matchLabels": {"app": "redis"}},
        "volumeClaimTemplates": [{"metadata": {"name": "data"}, "spec": {
            "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "2Gi"}}}}]}


def test_the_pods_of_an_older_one_keep_their_own_files():
    """Until its turn comes, such a pod can start again. It reads ``redis.conf`` from the
    ConfigMap ``redis-config``, and without that file it would start as a master with neither
    a password nor its data."""
    assert _docs(MANIFEST.read_text())["ConfigMap"]["metadata"]["name"] != "redis-config"


def test_one_command_copies_the_script(tmp_path):
    script, manifest = (tmp_path / p.relative_to(ROOT) for p in (SCRIPT, MANIFEST))
    for path in (script, manifest, tmp_path / "scripts" / SYNC.name):
        path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(SYNC, tmp_path / "scripts")
    script.write_text(changed := SCRIPT.read_text() + "\necho \"\\1 $1\" # ---\n")
    manifest.write_text(MANIFEST.read_text())
    subprocess.run([sys.executable, str(tmp_path / "scripts" / SYNC.name)], check=True)
    was, now = (list(yaml.safe_load_all(p.read_text())) for p in (MANIFEST, manifest))
    assert now[0]["data"].pop("render-config.sh") == changed
    del was[0]["data"]["render-config.sh"]
    assert now == was
