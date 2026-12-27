"""Of the copies a node keeps from a cluster it left, only the newest stays (#6564).

The older ones go 14 days after a newer one was found.

When a node leaves the control plane (a demote, or Replace), its Node is gone
before the claims of its database and Redis are, and k3s's volume provisioner
then has no node to delete the folders on. A node that joins again gets new
folders, and the old ones stayed on /var for good: one whole copy of the
database each time.

These tests run the real ``spatiumddi-volume-prune`` on a made-up node: its
storage folder, its /proc, its trigger files, and a stub ``kubectl`` that
answers with the cluster of the test. Most of them say when it must NOT delete:
there the 14 days are over, so that nothing but the case itself is in the way.

    python3 -m pytest appliance/tests/test_volume_prune.py -v

No k3s, no appliance required.
"""

from __future__ import annotations

import configparser
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
APPLIANCE = REPO / "appliance"
UNIT_DIR = APPLIANCE / "mkosi.extra" / "etc" / "systemd" / "system"
SCRIPT = APPLIANCE / "mkosi.extra" / "usr" / "local" / "bin" / "spatiumddi-volume-prune"

pytestmark = pytest.mark.skipif(not SCRIPT.is_file(), reason="appliance tree not present")

DAY = 86400
TWO_WEEKS = 14 * DAY
DB = "spatium-control-spatiumddi-postgresql"
REDIS = "data-spatium-control-spatiumddi-redis"
MIRROR = "spatium-control-spatiumddi-slot-image-mirror-data"

# Stands in for `k3s kubectl`: counts the calls, runs what the test wants to
# happen meanwhile, and answers with the state's items, exit code or raw text.
FAKE_KUBECTL = """
import json, pathlib, sys
state = pathlib.Path(sys.argv[1])
doc = json.loads(state.read_text())
with open(str(state) + ".calls", "a") as fh:
    fh.write(" ".join(sys.argv[2:]) + "\\n")
if doc.get("touch"):
    pathlib.Path(doc["touch"]).touch()
raw = doc.get("raw")
print(raw if raw is not None else json.dumps({"kind": "List", "items": doc["items"]}))
sys.exit(doc.get("rc", 0))
"""


def _uid(n: int) -> str:
    return f"{n:08x}-aaaa-4bbb-8ccc-{n:012x}"


class Node:
    """A member with one folder in use per claim, in a healthy cluster of three."""

    def __init__(self, tmp: Path) -> None:
        self.storage = tmp / "storage"
        self.release = tmp / "release-state"
        self.proc = tmp / "proc"
        self.record = tmp / "lib" / "volume-prune.json"
        self.log = tmp / "log" / "volume-prune.log"
        self.state = tmp / "cluster.json"
        self.fake = tmp / "kubectl.py"
        for path in (self.storage, self.release, self.proc / "1", self.proc / "sys/kernel/random"):
            path.mkdir(parents=True)
        (self.proc / "1" / "mountinfo").write_text("22 1 254:3 / / rw - ext4 /dev/vda3 rw\n")
        self.boots("a-boot")
        self.fake.write_text(FAKE_KUBECTL)
        self.answer: dict = {}
        self.items: list[dict] = [
            {
                "kind": "Cluster",
                "metadata": {"name": DB},
                "spec": {"instances": 3},
                "status": {"readyInstances": 3},
            }
        ]
        for n in (1, 2, 3):
            self.claim(f"{DB}-{n}", 100 + n)
            self.claim(f"{REDIS}-{n - 1}", 200 + n)
        self.claim(MIRROR, 300)
        # This node is the third: copies 3 and 2 are the ones on its disk.
        self.db = self.folder(f"{DB}-3", 103, age=0)
        self.redis = self.folder(f"{REDIS}-2", 203, age=0)

    def boots(self, boot_id: str) -> None:
        (self.proc / "sys/kernel/random/boot_id").write_text(f"{boot_id}\n")
        self.uptime = 0

    def claim(self, name: str, uid: int, **pod) -> None:
        """A bound claim, its volume, and the Ready pod that uses it."""
        volume = f"pvc-{_uid(uid)}"
        path = f"/var/lib/rancher/k3s/storage/{volume}_spatium_{name}"
        self.items += [
            {
                "kind": "PersistentVolume",
                "metadata": {"name": volume},
                "spec": {"hostPath": {"path": path}},
            },
            {
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": name, "uid": _uid(uid)},
                "spec": {"volumeName": volume},
                "status": {"phase": "Bound"},
            },
            {
                "kind": "Pod",
                "metadata": {"name": f"pod-of-{name}"},
                "spec": {"volumes": [{"persistentVolumeClaim": {"claimName": name}}]},
                "status": {"conditions": [{"type": "Ready", "status": "True"}]},
            },
        ]

    def item(self, kind: str, name: str) -> dict:
        return next(i for i in self.items if i["kind"] == kind and i["metadata"]["name"] == name)

    def comes_back(self, uid: int, age: int) -> Path:
        """The node leaves and joins again: a new claim and a new folder for its
        copy of the database. Returns the folder it had."""
        name, left = f"{DB}-3", self.db
        self.items = [i for i in self.items if name not in json.dumps(i)]
        self.claim(name, uid)
        self.db = self.folder(name, uid, age)
        return left

    def folder(
        self, claim: str, uid: int, age: int, *, ns: str = "spatium", pgdata=("global/pg_control",)
    ) -> Path:
        """A folder last written to ``age`` hours before some day in the past."""
        path = self.storage / f"pvc-{_uid(uid)}_{ns}_{claim}"
        files = [path / "dump.rdb"]
        if "postgresql" in claim:
            files = [path / "pgdata" / name for name in ("PG_VERSION", *pgdata)]
        when = 1_700_000_000 - age * 3600
        for file in files:
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(b"x" * 4096)
        for made in (*path.rglob("*"), path):
            os.utime(made, (when, when))
        return path

    def run(self, *args: str, after: int = 600) -> subprocess.CompletedProcess[str]:
        """The timer's next look, ``after`` so many seconds."""
        self.uptime += after
        (self.proc / "uptime").write_text(f"{self.uptime}.25 99999.99\n")
        self.state.write_text(json.dumps({"items": self.items, **self.answer}))
        res = subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            env={
                **os.environ,
                "SPATIUM_K3S_STORAGE_DIR": str(self.storage),
                "SPATIUM_RELEASE_STATE": str(self.release),
                "SPATIUM_PROC": str(self.proc),
                "SPATIUM_VOLUME_PRUNE_RECORD": str(self.record),
                "SPATIUM_VOLUME_PRUNE_LOG": str(self.log),
                "SPATIUM_KUBECTL": f"{sys.executable} {self.fake} {self.state}",
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert res.returncode == 0, res.stderr
        return res

    def days(self) -> dict[str, int | None]:
        """What the record says, in its order: ``{folder: seconds it has been one
        that goes}``, None for one in use and for the old one that stays."""
        return {f["folder"]: f["old_for_s"] for f in json.loads(self.record.read_text())["folders"]}

    def set_days(self, old_for: int) -> None:
        """Say in the record that all that go have been such for so many seconds."""
        doc = json.loads(self.record.read_text())
        for seen in doc["folders"]:
            if seen["old_for_s"] is not None:
                seen["old_for_s"] = old_for
        self.record.write_text(json.dumps(doc))

    def two_weeks(self) -> None:
        """A first look at what is on the disk, and 14 days of looks after it."""
        self.record.unlink(missing_ok=True)
        self.run()
        self.set_days(TWO_WEEKS)
        for left in (self.log, Path(f"{self.state}.calls")):
            left.unlink(missing_ok=True)

    def calls(self) -> int:
        calls = Path(f"{self.state}.calls")
        return len(calls.read_text().splitlines()) if calls.exists() else 0


@pytest.fixture
def node(tmp_path: Path) -> Node:
    return Node(tmp_path)


@pytest.fixture
def twice(node: Node) -> Node:
    """The node left and came back twice, two weeks ago: two old folders of each."""
    node.old_db = [node.folder(f"{DB}-3", 11, age=48), node.folder(f"{DB}-3", 12, age=24)]
    node.old_redis = [node.folder(f"{REDIS}-2", 21, age=48), node.folder(f"{REDIS}-2", 22, age=24)]
    node.two_weeks()
    return node


def _all_there(node: Node) -> bool:
    return all(p.exists() for p in (node.db, node.redis, *node.old_db, *node.old_redis))


def test_the_newest_old_copy_stays_and_the_older_ones_go(twice: Node) -> None:
    out = twice.run().stdout
    assert twice.db.exists() and twice.redis.exists(), "never the folder in use"
    assert [p.exists() for p in twice.old_db] == [False, True]
    assert [p.exists() for p in twice.old_redis] == [False, True]
    assert twice.old_db[0].name in out and twice.old_db[0].name in twice.log.read_text()
    # And the next run has nothing left to do.
    before = twice.log.read_text()
    twice.run()
    assert twice.log.read_text() == before and twice.old_db[1].exists()


def test_a_node_that_carries_many_from_before_keeps_one(node: Node) -> None:
    """An install that is upgraded to this release, without a leave. The ids of
    the folders say nothing about their age."""
    old = [node.folder(f"{DB}-{n}", 60 - n, age=100 - n) for n in range(1, 8)]
    node.two_weeks()
    node.run()
    assert [p.exists() for p in old] == [False] * 6 + [True]
    assert node.db.exists()


def test_a_node_that_never_left_asks_nobody(node: Node) -> None:
    node.run()
    assert node.calls() == 0
    assert node.db.exists() and node.redis.exists()


def test_one_old_copy_stays(node: Node) -> None:
    old = node.folder(f"{DB}-3", 11, age=24)
    node.two_weeks()
    node.run()
    assert old.exists() and node.db.exists()


# ── the 14 days (the review of #6648) ───────────────────────────────


def test_the_first_look_deletes_nothing_and_says_when(node: Node) -> None:
    """An install that is upgraded with several old copies on its disk. The one
    its owner needs may not be the newest, and he has not read of it yet."""
    old = [node.folder(f"{DB}-3", n, age=100 - n) for n in (11, 12, 13)]
    assert "goes in 14 days" in node.run("--dry-run").stdout
    node.run()
    assert all(p.exists() for p in old)
    log = node.log.read_text().splitlines()
    assert [old[n].name in log[n] and "goes in 14 days" in log[n] for n in (0, 1)] == [True, True]
    assert len(log) == 2 and all(f"stays: {old[2].name}" in line for line in log)
    # Once a day in the log, not at every look.
    node.run()
    assert node.log.read_text().splitlines() == log
    node.set_days(DAY - 600)
    node.run()
    assert "goes in 13 days" in node.log.read_text().splitlines()[-1]


def test_not_a_look_before_the_14_days_are_over(twice: Node) -> None:
    twice.set_days(TWO_WEEKS - 601)
    assert "goes in 1 day." in twice.run("--dry-run", after=0).stdout
    twice.run()
    assert _all_there(twice)
    twice.run(after=1)
    assert [p.exists() for p in twice.old_db] == [False, True]


def test_the_days_begin_when_a_newer_old_copy_is_found(node: Node) -> None:
    """The second review of #6648. A node leaves and comes back, and only weeks
    later somebody notices that rows are missing. While they try things, the
    node leaves once more. The copy with the rows is not the newest any more,
    and now it is needed."""
    node.run()
    rows = node.comes_back(401, age=0)
    node.run()
    node.run()
    assert node.days()[rows.name] is None, "it stays, so it has no days that run"
    node.set_days(TWO_WEEKS)
    newer = node.comes_back(402, age=0)
    node.run()
    assert rows.exists() and node.days()[rows.name] == 0
    assert rows.name in node.log.read_text() and "goes in 14 days" in node.log.read_text()
    node.set_days(TWO_WEEKS - 601)
    node.run()
    assert rows.exists()
    node.run(after=1)
    assert [p.exists() for p in (rows, newer, node.db)] == [False, True, True]


def test_the_one_that_comes_to_stay_has_no_days_any_more(twice: Node) -> None:
    """The newest was renamed, to keep it for longer."""
    older, newest = twice.old_db
    newest.rename(f"{newest}.keep")
    twice.run()
    assert older.exists() and twice.days()[older.name] is None
    left = twice.comes_back(401, age=0)
    twice.run()
    assert older.exists() and left.exists() and twice.days()[older.name] == 0


def test_only_time_in_which_the_node_ran_and_looked_counts(node: Node) -> None:
    """No date is in it, so no clock can shorten it: a node that starts in 1970
    and is moved to today by a time server has gained nothing."""
    old, _newer = (node.folder(f"{DB}-3", n, age=100 - n).name for n in (11, 12))
    node.run()
    assert node.days()[old] == 0, "it counts from when it is first seen"
    node.run()
    assert node.days()[old] == 600
    node.boots("the-next-boot")
    node.run(after=1500)
    assert node.days()[old] == 600, "who knows how long it was off"
    node.run(after=3600)
    assert node.days()[old] == 4200
    node.run(after=30 * DAY)
    assert node.days()[old] == 4200, "nobody looked for a month"


def test_a_look_that_gets_no_answer_does_not_count(node: Node) -> None:
    old, _newer = (node.folder(f"{DB}-3", n, age=100 - n).name for n in (11, 12))
    node.run()
    node.answer = {"rc": 1}
    for _ in range(3):
        node.run(after=1800)
    node.answer = {}
    node.run(after=1800)
    assert node.days()[old] == 0


def _record(old: Path, old_for: object = TWO_WEEKS, uptime: object = 600, **other) -> str:
    """A record that lets the folder go now, but for what the test puts in."""
    seen = {"folder": old.name, "changed": old.lstat().st_ctime_ns, "old_for_s": old_for}
    return json.dumps({"boot": "a-boot", "uptime": uptime, "folders": [seen | other]})


@pytest.mark.parametrize(
    "record",
    [
        lambda _folder: None,
        lambda _folder: "",
        lambda _folder: "not json",
        lambda _folder: "[]",
        lambda _folder: '{"boot": "a-boot", "uptime": 600}',
        lambda _folder: '{"boot": "a-boot", "uptime": 600, "folders": [{}]}',
        lambda folder: _record(folder, 10 * TWO_WEEKS),
        lambda folder: _record(folder, -1),
        lambda folder: _record(folder, str(TWO_WEEKS)),
        lambda folder: _record(folder, float("inf")),
        lambda folder: _record(folder, True),
        lambda folder: _record(folder, folder=[folder.name]),
        lambda folder: _record(folder, uptime=30 * DAY),
        lambda folder: _record(folder, uptime="600"),
        lambda folder: _record(folder, changed=folder.lstat().st_ctime_ns - 1),
    ],
    ids=[
        "none",
        "empty",
        "no-json",
        "a-list",
        "no-folders",
        "no-names",
        "too-long",
        "negative",
        "a-text",
        "infinite",
        "true",
        "name-in-a-list",
        "from-the-future",
        "a-text-for-a-time",
        "of-another-folder",
    ],
)
def test_a_record_that_cannot_be_true_starts_anew(twice: Node, record) -> None:
    old = twice.old_db[0]
    twice.record.write_text(_record(old))
    assert f"would delete {old.name}" in twice.run("--dry-run").stdout, "this one is true"
    text = record(old)
    twice.record.unlink()
    if text is not None:
        twice.record.write_text(text)
    twice.run()
    assert _all_there(twice)
    assert twice.days()[old.name] == 0


def test_another_folder_with_the_name_of_an_old_one_starts_anew(twice: Node) -> None:
    """Deleted and put back from somewhere else, between two looks."""
    old = twice.old_db[0]
    shutil.rmtree(old)
    assert twice.folder(f"{DB}-3", 11, age=48) == old
    twice.run()
    assert old.exists() and twice.days()[old.name] == 0


def test_a_record_that_cannot_be_written_deletes_nothing(twice: Node) -> None:
    twice.record.unlink()
    twice.record.parent.rmdir()
    twice.record.parent.write_text("")
    assert "could not write" in twice.run().stdout
    twice.run()
    assert _all_there(twice)


def test_a_folder_that_is_named_again_starts_anew(twice: Node) -> None:
    """The cluster was restored to a day on which that volume was in use."""
    again = twice.old_db[0]
    volume = {"kind": "PersistentVolume", "metadata": {"name": again.name.split("_")[0]}}
    twice.items.append(volume)
    twice.run()
    assert twice.days()[again.name] is None
    twice.items.remove(volume)
    left = twice.comes_back(401, age=0)
    twice.run()
    assert again.exists() and twice.days()[again.name] == 0
    assert twice.days()[left.name] is None, "what was in use until now is the newest"


def test_the_record_is_written_only_while_something_counts(node: Node) -> None:
    node.run()
    first = node.record.stat().st_mtime_ns
    assert list(node.days().values()) == [None, None]
    node.run()
    assert node.record.stat().st_mtime_ns == first, "one folder of each kind"
    node.folder(f"{DB}-3", 11, age=24)
    node.run()
    one = node.record.stat().st_mtime_ns
    node.run()
    assert node.record.stat().st_mtime_ns == one, "one that is old, and it stays"
    node.folder(f"{DB}-3", 12, age=12)
    _short_of_a_copy(node)
    node.two_weeks()
    done = node.record.stat().st_mtime_ns
    node.run()
    assert node.record.stat().st_mtime_ns == done, "and none that comes nearer to its end"


# ── which one is the newest (the review of #6648) ───────────────────


def test_a_clock_that_was_set_back_does_not_make_an_older_copy_the_newest(node: Node) -> None:
    """Each copy is last written to a year before the one it came after. The
    script saw them come one after the other, and that is what counts."""
    node.run()
    assert node.calls() == 0, "with one folder of each kind it asks nobody, and takes note"
    first = node.comes_back(401, age=24 * 365)
    node.run()
    second = node.comes_back(402, age=24 * 365 * 2)
    node.run()
    third = node.comes_back(403, age=24 * 365 * 3)
    node.run()
    node.set_days(TWO_WEEKS)
    node.run()
    assert [p.exists() for p in (first, second, third, node.db)] == [False, False, True, True]


def test_the_copy_in_use_came_last_whatever_its_last_write_says(node: Node) -> None:
    """The first look, after the clock was set back: the folder in use looks
    older than one the node left. Once it is left itself, it is the newest."""
    left = node.folder(f"{DB}-3", 11, age=-24)
    node.run()
    used = node.comes_back(401, age=-48)
    node.run()
    node.set_days(TWO_WEEKS)
    node.run()
    assert not left.exists() and used.exists() and node.db.exists()


@pytest.mark.parametrize("claim", [MIRROR, f"{REDIS}-2"], ids=["mirror", "redis"])
def test_an_empty_folder_is_not_the_one_that_stays(node: Node, claim: str) -> None:
    """The slot-image mirror came back to this node, and nothing was uploaded
    to it before it moved on. The images are in the folder before."""
    full, empty = node.folder(claim, 41, age=48), node.folder(claim, 42, age=24)
    (empty / "dump.rdb").write_bytes(b"")
    (empty / "lost+found").mkdir()
    node.two_weeks()
    node.run()
    assert full.exists() and not empty.exists()


# ── when nothing may be deleted ─────────────────────────────────────


@pytest.mark.parametrize(
    "answer",
    [
        {"rc": 1},
        {"rc": 1, "raw": ""},
        {"raw": ""},
        {"raw": "Unable to connect to the server"},
        {"raw": "[]"},
        {"raw": '{"kind": "List", "items": null}'},
        {"items": []},
    ],
    ids=["exit-1", "exit-1-no-text", "no-text", "no-json", "no-list", "null", "empty-list"],
)
def test_no_list_of_volumes_deletes_nothing(twice: Node, answer: dict) -> None:
    twice.answer = answer
    twice.run()
    assert twice.calls() == 1 and _all_there(twice)


def test_an_answer_without_volumes_deletes_nothing(twice: Node) -> None:
    twice.items = [i for i in twice.items if i["kind"] != "PersistentVolume"]
    twice.run()
    assert _all_there(twice)


def test_no_kubectl_deletes_nothing(twice: Node) -> None:
    twice.fake.unlink()
    twice.run()
    assert _all_there(twice)


@pytest.mark.parametrize("trigger", ["join", "leave", "restore"])
def test_a_join_a_leave_or_a_restore_under_way(twice: Node, trigger: str) -> None:
    (twice.release / f"cluster-{trigger}-pending").touch()
    twice.run()
    assert twice.calls() == 0 and _all_there(twice)


def test_a_leave_that_starts_while_it_looks(twice: Node) -> None:
    twice.answer = {"touch": str(twice.release / "cluster-leave-pending")}
    twice.run()
    assert twice.calls() == 1 and _all_there(twice)


def _short_of_a_copy(n: Node) -> None:
    n.item("Cluster", DB)["status"]["readyInstances"] = 2


def _status_not_there_yet(n: Node) -> None:
    n.item("Cluster", DB)["status"] = {}


def _no_number_of_copies(n: Node) -> None:
    n.item("Cluster", DB).update(spec={}, status={})


def _no_database(n: Node) -> None:
    n.items.remove(n.item("Cluster", DB))


def _only_somebody_elses_database(n: Node) -> None:
    n.item("Cluster", DB)["metadata"]["name"] = "grafana-postgresql"


def _pod_not_ready(n: Node) -> None:
    n.item("Pod", f"pod-of-{DB}-3")["status"]["conditions"][0]["status"] = "False"


def _pod_going(n: Node) -> None:
    n.item("Pod", f"pod-of-{DB}-3")["metadata"]["deletionTimestamp"] = "2026-12-25T20:00:00Z"


def _claim_not_bound(n: Node) -> None:
    n.item("PersistentVolumeClaim", f"{DB}-3")["status"]["phase"] = "Pending"


def _claim_going(n: Node) -> None:
    claim = n.item("PersistentVolumeClaim", f"{DB}-3")
    claim["metadata"]["deletionTimestamp"] = "2026-12-25T20:00:00Z"


def _joined_but_no_copy_yet(n: Node) -> None:
    """Two healthy copies on the others, and this node's own not asked for yet."""
    n.item("Cluster", DB)["spec"]["instances"] = 2
    n.item("Cluster", DB)["status"]["readyInstances"] = 2
    gone = f"{DB}-3"
    n.items = [i for i in n.items if gone not in json.dumps(i)]


@pytest.mark.parametrize(
    "change",
    [
        _short_of_a_copy,
        _status_not_there_yet,
        _no_number_of_copies,
        _no_database,
        _only_somebody_elses_database,
        _pod_not_ready,
        _pod_going,
        _claim_not_bound,
        _claim_going,
        _joined_but_no_copy_yet,
    ],
)
def test_before_the_new_copy_is_healthy_nothing_goes(twice: Node, change) -> None:
    """Redis is fine in all of these. Its folders wait for the database too."""
    change(twice)
    twice.run()
    assert twice.calls() == 1 and _all_there(twice)


def test_redis_that_is_not_ready_keeps_its_own_folders(twice: Node) -> None:
    pod = twice.item("Pod", f"pod-of-{REDIS}-2")
    pod["status"]["conditions"][0]["status"] = "False"
    twice.run()
    assert [p.exists() for p in twice.old_redis] == [True, True]
    assert [p.exists() for p in twice.old_db] == [False, True]


# ── what is never deleted ───────────────────────────────────────────


@pytest.mark.parametrize("by", ["name", "hostPath", "local"])
def test_a_folder_a_volume_names_is_never_deleted(twice: Node, by: str) -> None:
    """By its name or by its path, and whatever became of its claim."""
    path = {"path": f"/var/lib/rancher/k3s/storage/{twice.old_db[0].name}"}
    older = twice.folder(f"{DB}-3", 10, age=72)
    twice.two_weeks()
    twice.items.append(
        {
            "kind": "PersistentVolume",
            "metadata": {"name": f"pvc-{_uid(11)}" if by == "name" else "made-by-hand"},
            "spec": {} if by == "name" else {by: path},
            "status": {"phase": "Released"},
        }
    )
    twice.run()
    assert twice.old_db[0].exists()
    assert not older.exists() and twice.old_db[1].exists()


def test_the_folder_of_a_claim_without_a_volume_yet_is_never_deleted(twice: Node) -> None:
    """The provisioner makes the folder before the volume appears."""
    older = twice.folder(f"{DB}-3", 10, age=72)
    twice.two_weeks()
    twice.items.append(
        {
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "some-claim", "uid": _uid(11)},
            "spec": {},
            "status": {"phase": "Pending"},
        }
    )
    twice.run()
    assert twice.old_db[0].exists()
    assert not older.exists() and twice.old_db[1].exists()


def test_a_folder_a_process_has_mounted_is_never_deleted(twice: Node) -> None:
    """A database that still runs from the cluster the node was replaced in."""
    (twice.proc / "4711").mkdir()
    (twice.proc / "4711" / "mountinfo").write_text(
        f"901 880 254:6 /lib/rancher/k3s/storage/{twice.old_db[0].name}"
        " /var/lib/postgresql/data rw - ext4 /dev/vda6 rw\n"
    )
    twice.run()
    assert twice.old_db[0].exists() and twice.old_db[1].exists()
    assert not twice.old_redis[0].exists()


def test_a_proc_that_cannot_be_read_deletes_nothing(twice: Node) -> None:
    (twice.proc / "1" / "mountinfo").unlink()
    twice.run()
    assert _all_there(twice)


@pytest.mark.parametrize(
    "pgdata",
    [(), ("backup_label",), ("backup_label", "global/pg_control")],
    ids=["no-pg_control", "cut-off", "never-started"],
)
def test_an_interrupted_copy_is_not_the_one_that_stays(twice: Node, pgdata: tuple) -> None:
    """It is the newest, and there is nothing in it to fall back on."""
    interrupted = twice.folder(f"{DB}-3", 13, age=1, pgdata=pgdata)
    twice.two_weeks()
    twice.run()
    assert [p.exists() for p in (*twice.old_db, interrupted)] == [False, True, False]


def test_other_folders_are_not_looked_at(twice: Node) -> None:
    elsewhere = twice.storage.parent / "elsewhere"
    (elsewhere / "pgdata" / "global").mkdir(parents=True)
    (elsewhere / "pgdata" / "global" / "pg_control").write_text("x")
    link = twice.storage / f"pvc-{_uid(31)}_spatium_{DB}-3"
    link.symlink_to(elsewhere)
    others = [
        link,
        elsewhere / "pgdata" / "global" / "pg_control",
        twice.folder(f"{DB}-3", 32, age=99, ns="default"),
        twice.folder(f"{DB}-3", 33, age=98, ns="default"),
        twice.folder("somebody-elses-data", 34, age=99),
        twice.folder("somebody-elses-data", 35, age=98),
        twice.folder(f"{DB}-3.keep", 36, age=97),  # renamed, to keep it for longer
        twice.storage / f"{DB}-3",
    ]
    others[-1].mkdir()
    twice.two_weeks()
    twice.run()
    assert all(p.exists() for p in others)
    assert [p.exists() for p in twice.old_db] == [False, True]


def test_another_database_in_the_namespace_is_not_ours(twice: Node) -> None:
    """The review of #6648: a claim of another CloudNativePG cluster whose name
    ends in ``-postgresql-N`` too. Its folders are the newest here. They do not
    count, they do not go, and it does not matter how that cluster is."""
    theirs = [twice.folder("grafana-postgresql-1", n, age=60 - n) for n in (51, 52)]
    cluster = {"spec": {"instances": 3}, "status": {"readyInstances": 1}}
    twice.items.append({"kind": "Cluster", "metadata": {"name": "grafana-postgresql"}, **cluster})
    twice.two_weeks()
    twice.run()
    assert all(p.exists() for p in theirs)
    assert [p.exists() for p in twice.old_db] == [False, True]


def test_the_mirror_may_run_on_another_node(node: Node) -> None:
    old = [node.folder(MIRROR, n, age=100 - n) for n in (41, 42)]
    node.two_weeks()
    node.run()
    assert [p.exists() for p in old] == [False, True]


def test_dry_run_only_says_it(twice: Node) -> None:
    record = twice.record.read_text()
    out = twice.run("--dry-run").stdout
    assert f"would delete {twice.old_db[0].name}" in out
    assert _all_there(twice) and not twice.log.exists() and twice.record.read_text() == record


# ── the units ───────────────────────────────────────────────────────


def _unit(name: str) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str  # type: ignore[assignment,method-assign]
    parser.read(UNIT_DIR / name)
    return parser


def test_the_timer_is_on_in_every_image() -> None:
    postinst = (APPLIANCE / "mkosi.postinst").read_text()
    enabled = postinst[postinst.index("for unit in ") : postinst.index("; do\n    src=")]
    assert "spatiumddi-volume-prune.timer" in enabled
    assert _unit("spatiumddi-volume-prune.timer")["Timer"]["OnUnitActiveSec"] == "10min"


def test_the_service_never_starts_k3s() -> None:
    """A tick that lands while the join runner holds k3s stopped."""
    unit = _unit("spatiumddi-volume-prune.service")
    assert "k3s.service" in unit["Unit"]["After"]
    assert not {"Wants", "Requires", "BindsTo"} & set(unit["Unit"])
    assert unit["Service"]["ExecStart"] == "/usr/local/bin/spatiumddi-volume-prune"
