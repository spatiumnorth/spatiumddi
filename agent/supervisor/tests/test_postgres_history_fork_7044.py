"""#7044 — a copy on another history under the same timeline number is
re-cloned, although its replication slot is ``reserved``.

All three nodes were shut down and started minutes apart. Two copies each
promoted to timeline 24, at different points. The former primary came back as
a standby on its own history: ``pg_rewind`` compares the numbers only and
said "no rewind required", and the copy looped for ever. The proof that it
cannot recover is in its ``00000018.history``: another switch point than the
primary's file of the same name. A re-clone deletes the copy's data, so
everything short of that proof keeps it.

The log lines and the last line of each history file are from that cluster.
"""

from __future__ import annotations

import io
import json
import pathlib
import re

import pytest
import yaml

from spatium_supervisor import heartbeat, k8s_api

from .test_postgres_reclone_stuck_2132 import (
    CLUSTER,
    HEALTHY,
    P1,
    P2,
    P3,
    _events,
    _join_pod,
    _Kube,
    _pod,
)


def _line(stamp: str, message: str) -> str:
    record = {"error_severity": "LOG", "message": message, "backend_type": "startup"}
    body = {"level": "info", "logger": "postgres", "msg": "record", "record": record}
    return f"{stamp} {json.dumps(body)}\n"


def _refusal(stamp: str) -> str:
    return (
        f'{stamp} {{"level":"info","logger":"wal-restore","msg":"Refusing to restore future '
        'timeline history file","walName":"00000019.history","fileTimeline":25,'
        '"clusterTimeline":24}\n'
    )


def _loop(minute: str) -> str:
    """One 90 s window of the stuck copy's log."""
    return "".join(
        _refusal(f"{minute}:{s:02d}.1Z")
        + _line(f"{minute}:{s:02d}.2Z", "invalid resource manager ID 101 at 6/B00000A0")
        + _line(f"{minute}:{s:02d}.3Z", "waiting for WAL to become available at 6/B00000B8")
        for s in range(5, 45, 5)
    )


# Parents before 23 are the same in every copy of one cluster.
ANCESTORS = (
    "21\t6/8D0000A0\tno recovery target specified\n"
    "22\t6/9B0000A0\tno recovery target specified\n"
)
OWN = ANCESTORS + "23\t6/AF0000A0\tno recovery target specified\n"
PRIMARY = ANCESTORS + "23\t6/AE0A8438\tno recovery target specified\n"
SINCE = "2026-12-29T07:47:57.331521Z"
FILE_24 = "00000018.history"


class _Pg(_Kube):
    """The 2132 harness plus what each copy's pg_wal holds."""

    def __init__(self, *, files=None, primary_timeline=24, **kwargs):
        kwargs.setdefault("current", P3)
        kwargs.setdefault("pods", [_pod(P1), _pod(P2), _pod(P3)])
        kwargs.setdefault("logs", {P1: _loop("2026-12-29T07:54"), P2: HEALTHY})
        kwargs.setdefault("slots", {P1: "reserved", P2: "reserved"})
        super().__init__(**kwargs)
        self.cr["status"]["currentPrimaryTimestamp"] = SINCE
        self.cr["status"]["instancesReportedState"] = {
            self.cr["status"]["currentPrimary"]: {"timeLineID": primary_timeline}
        }
        self.files = files if files is not None else {P1: {FILE_24: OWN}, P3: {FILE_24: PRIMARY}}
        self.execs: list[tuple[str, list[str]]] = []
        self.after_exec = None

    def exec(self, namespace, pod, command):
        assert namespace == "spatium"
        self.execs.append((pod, command))
        files = self.files.get(pod)
        out: tuple[str | None, str] = (None, "container not found")
        if files is not None and command == ["ls", k8s_api._PG_WAL_DIR]:
            out = "".join(f"{n}\n" for n in ["000000180000000600000", *sorted(files)]), ""
        elif files is not None:
            assert command[0] == "cat" and command[1].startswith(k8s_api._PG_WAL_DIR + "/")
            text = files.get(command[1].rsplit("/", 1)[1])
            out = (text, "") if text is not None else (None, "No such file or directory")
        if self.after_exec:
            self.after_exec(self)
        return out


def _run(monkeypatch, kube, tracker, now):
    monkeypatch.setattr(k8s_api, "_request", kube)
    monkeypatch.setattr(k8s_api, "_cnpg_instance_status", kube.status)
    monkeypatch.setattr(k8s_api, "_exec_in_postgres", kube.exec, raising=False)
    return k8s_api.reclone_stuck_postgres_instances(tracker, now=now)


def _until_due(monkeypatch, kube):
    """The first tick sights the loop, a later one sees it still logging, and
    the loop then has held STUCK_INSTANCE_AFTER_S."""
    tracker: dict = {}
    _run(monkeypatch, kube, tracker, now=0)
    for pod in (P1, P2):
        if "Refusing" in kube.logs.get(pod, ""):
            kube.logs[pod] = _loop("2026-12-29T08:04")
    return _run(monkeypatch, kube, tracker, now=k8s_api.STUCK_INSTANCE_AFTER_S)


def test_the_stuck_former_primary_is_recloned_although_its_slot_is_reserved(monkeypatch):
    kube = _Pg()
    out = _until_due(monkeypatch, kube)
    assert out.stuck[P1]["slot"] == "reserved"
    assert kube.marked == [P1] and out.marked == [P1] and out.held == {}
    proof = out.history_forks[P1]
    assert "timeline 24" in proof
    assert "this copy left timeline 23 at 6/AF0000A0" in proof
    assert f"the primary {P3} left timeline 23 at 6/AE0A8438" in proof


@pytest.mark.parametrize("slot", ["extended", "unreserved", None])
def test_every_other_slot_state_that_held_it_yields_to_the_proof(monkeypatch, slot):
    kube = _Pg(slots={P1: slot if slot else "unset", P2: "reserved"})
    _until_due(monkeypatch, kube)
    assert kube.marked == [P1]


def test_a_difference_in_an_earlier_line_is_proof_too(monkeypatch):
    other = PRIMARY.replace("22\t6/9B0000A0", "22\t6/9A111111")
    kube = _Pg(files={P1: {FILE_24: other}, P3: {FILE_24: PRIMARY}})
    out = _until_due(monkeypatch, kube)
    assert kube.marked == [P1] and "left timeline 22 at 6/9A111111" in out.history_forks[P1]


def test_an_earlier_timeline_number_with_another_history_is_compared_with_that_number(
    monkeypatch,
):
    # The primary has moved on to 25; the copy's latest file is still of 24.
    newer = PRIMARY + "24\t6/C0000000\tno recovery target specified\n"
    kube = _Pg(
        primary_timeline=25,
        files={P1: {FILE_24: OWN}, P3: {FILE_24: PRIMARY, "00000019.history": newer}},
    )
    _until_due(monkeypatch, kube)
    assert kube.marked == [P1]


SAME = "does not differ from the primary's"


@pytest.mark.parametrize(
    "files, timeline, why",
    [
        # Cut off from the primary, or merely behind: the same file.
        ({P1: {FILE_24: PRIMARY}, P3: {FILE_24: PRIMARY}}, 24, SAME),
        # Behind a timeline: its latest file is one the primary holds too.
        (
            {
                P1: {"00000017.history": ANCESTORS},
                P3: {"00000017.history": ANCESTORS, FILE_24: PRIMARY},
            },
            24,
            SAME,
        ),
        # One list is the start of the other.
        ({P1: {FILE_24: ANCESTORS}, P3: {FILE_24: PRIMARY}}, 24, SAME),
        ({P1: {FILE_24: PRIMARY}, P3: {FILE_24: ANCESTORS}}, 24, SAME),
        # Only the reason text differs.
        (
            {P1: {FILE_24: PRIMARY.replace("no recovery", "other")}, P3: {FILE_24: PRIMARY}},
            24,
            SAME,
        ),
        # A higher timeline than the primary's, listed by the primary or not.
        (
            {P1: {"00000019.history": OWN}, P3: {"00000019.history": PRIMARY}},
            24,
            "of timeline 25 and the primary's timeline is 24",
        ),
        ({P1: {FILE_24: OWN}, P3: {FILE_24: PRIMARY}}, 0, "timeline is not reported"),
        # Unreadable, missing, empty, cut short, not a history file.
        ({P3: {FILE_24: PRIMARY}}, 24, "could not be read: container not found"),
        ({P1: {FILE_24: OWN}}, 24, f"the primary's {FILE_24} could not be read"),
        ({P1: {}, P3: {FILE_24: PRIMARY}}, 24, "no timeline history file"),
        ({P1: {FILE_24: OWN}, P3: {}}, 24, f"the primary's {FILE_24} could not be read"),
        ({P1: {FILE_24: ""}, P3: {FILE_24: PRIMARY}}, 24, "its 00000018.history is empty"),
        ({P1: {FILE_24: OWN}, P3: {FILE_24: ""}}, 24, "the primary's 00000018.history is empty"),
        ({P1: {FILE_24: OWN}, P3: {FILE_24: ANCESTORS + "23\t6/AE0A"}}, 24, "not a whole"),
        ({P1: {FILE_24: "cat: error\n"}, P3: {FILE_24: PRIMARY}}, 24, "not a whole"),
    ],
)
def test_anything_short_of_two_different_histories_keeps_the_copy(
    monkeypatch, files, timeline, why
):
    kube = _Pg(files=files, primary_timeline=timeline)
    out = _until_due(monkeypatch, kube)
    assert kube.patches == [] and out.marked == [] and out.history_forks == {}
    assert "still exists" in out.held[P1] and why in out.held[P1]


def test_the_primary_changing_between_the_two_reads_keeps_the_copy(monkeypatch):
    def switch(kube):
        kube.cr["status"]["targetPrimary"] = P2

    def switched_and_back(kube):
        kube.cr["status"]["currentPrimaryTimestamp"] = "2026-12-29T08:04:00.000000Z"

    for change in (switch, switched_and_back):
        kube = _Pg()
        kube.after_exec = change
        out = _until_due(monkeypatch, kube)
        assert kube.patches == [] and "the primary changed" in out.held[P1]


def test_an_unknown_slot_state_reads_no_history_and_keeps_the_copy(monkeypatch):
    # The primary cannot be confirmed as the primary.
    kube = _Pg(status_readable=False)
    out = _until_due(monkeypatch, kube)
    assert kube.patches == [] and kube.execs == [] and "could not be read" in out.held[P1]


@pytest.mark.parametrize(
    "extra",
    [
        {"current": P3, "target": P2},  # switchover or failover under way
        {"current": ""},  # nobody knows who the primary is
        {"pods": [_pod(P1), _pod(P2), _pod(P3, ready=False)]},
        {"pods": [_pod(P1), _pod(P2, terminating=True), _pod(P3)]},
        {"pods": [_pod(P1), _pod(P2, annotated=True), _pod(P3)]},
        {"pods": [_pod(P1), _pod(P2), _pod(P3), _join_pod()]},
    ],
)
def test_the_guards_of_every_reclone_apply(monkeypatch, extra):
    kube = _Pg(**extra)
    _until_due(monkeypatch, kube)
    assert kube.patches == [] and kube.execs == []


def test_nothing_is_read_before_the_loop_is_due_or_on_a_copy_that_does_not_loop(monkeypatch):
    kube = _Pg()
    tracker: dict = {}
    _run(monkeypatch, kube, tracker, now=0)
    kube.logs[P1] = _loop("2026-12-29T07:56")
    _run(monkeypatch, kube, tracker, now=k8s_api.STUCK_INSTANCE_AFTER_S - 30)
    assert kube.execs == [] and kube.patches == []
    # Another history, but no loop: left alone.
    healthy = _Pg(logs={P1: HEALTHY, P2: HEALTHY})
    _until_due(monkeypatch, healthy)
    assert healthy.execs == [] and healthy.patches == []


def test_the_primary_is_never_recloned_and_only_one_copy_per_tick(monkeypatch):
    loop = _loop("2026-12-29T07:54")
    kube = _Pg(
        logs={P1: loop, P2: loop, P3: loop},
        files={P1: {FILE_24: OWN}, P2: {FILE_24: OWN}, P3: {FILE_24: PRIMARY}},
    )
    out = _until_due(monkeypatch, kube)
    assert kube.marked == [P1] and out.marked == [P1] and P3 not in out.stuck


def test_the_journal_names_both_switch_points(monkeypatch):
    class _Log:
        def __init__(self):
            self.events: list = []

        def info(self, event, **kw):
            self.events.append(("info", event, kw))

        def warning(self, event, **kw):
            self.events.append(("warning", event, kw))

    kube = _Pg()
    monkeypatch.setattr(k8s_api, "_request", kube)
    monkeypatch.setattr(k8s_api, "_cnpg_instance_status", kube.status)
    monkeypatch.setattr(k8s_api, "_exec_in_postgres", kube.exec, raising=False)
    monkeypatch.setattr(heartbeat, "_stuck_postgres", {})
    monkeypatch.setattr(heartbeat, "_stuck_postgres_reported", {})
    monkeypatch.setattr(heartbeat, "_stuck_postgres_held", {})
    log = _Log()
    for minute, now in (("07:54", 0), ("07:56", 120), ("08:04", 600)):
        kube.logs[P1] = _loop(f"2026-12-29T{minute}")
        heartbeat._reclone_stuck_postgres(log, now=now)
    (reclone,) = [e for e in log.events if e[1].endswith("postgres_instance_reclone")]
    assert reclone[0] == "warning" and reclone[2]["instance"] == P1
    assert "6/AF0000A0" in reclone[2]["history_fork"]
    assert "6/AE0A8438" in reclone[2]["history_fork"]
    assert _events(log, "postgres_instance_reclone_held") == []


def test_history_files_are_parsed_as_postgres_writes_them():
    assert k8s_api.parse_timeline_history("23\t6/AE0A8438\tx\n", 24) == [(23, 0x6AE0A8438)]
    spaced = "# copied\n\n1\t0/4028F58\tno recovery target specified\n"
    assert k8s_api.parse_timeline_history(spaced, 2) == [(1, 0x4028F58)]
    assert k8s_api.parse_timeline_history("24\t6/1\tx\n", 24) is None  # not a parent
    assert k8s_api.parse_timeline_history("2\t0/1\n1\t0/2\n", 3) is None  # out of order


def _frame(payload: bytes, *, opcode: int = 2, fin: bool = True) -> bytes:
    head = bytes([(0x80 if fin else 0) | opcode])
    if len(payload) < 126:
        return head + bytes([len(payload)]) + payload
    return head + bytes([126]) + len(payload).to_bytes(2, "big") + payload


OK = _frame(b'\x03{"status":"Success"}')


def test_exec_output_is_used_only_with_the_success_status():
    long = "x" * 300
    stream = (
        _frame(b"\x01", opcode=2)
        + _frame(b"", opcode=9)
        + _frame(b"\x0123\t", fin=False)
        + _frame(b"6/1\n", opcode=0)
        + _frame(b"\x01" + long.encode())
        + OK
    )
    assert k8s_api._exec_result(io.BytesIO(stream)) == ("23\t6/1\n" + long, "")
    failed = _frame(b"\x02cat: no such file") + _frame(b'\x03{"status":"Failure"}')
    assert k8s_api._exec_result(io.BytesIO(failed)) == (None, "cat: no such file")
    closed = _frame(b"\x01half") + _frame(b"", opcode=8)
    assert k8s_api._exec_result(io.BytesIO(closed))[0] is None
    with pytest.raises(OSError):
        k8s_api._exec_result(io.BytesIO(_frame(b"\x0123\t6/AE0A8438\n")[:-4]))


def test_an_exec_that_only_pings_is_given_up(monkeypatch):
    clock = iter(range(0, 1000))
    monkeypatch.setattr(k8s_api.time, "monotonic", lambda: next(clock))
    with pytest.raises(OSError, match="did not finish in time"):
        k8s_api._exec_result(io.BytesIO(_frame(b"", opcode=9) * 50))


def _chart() -> list[dict]:
    root = pathlib.Path(__file__).resolve().parents[3]
    text = (root / "charts/spatiumddi-appliance/templates/supervisor-rbac.yaml").read_text()
    return [d for d in yaml.safe_load_all(re.sub(r"\{\{.*?\}\}", "", text, flags=re.DOTALL)) if d]


def test_the_chart_grants_the_exec_and_narrows_it_to_what_the_supervisor_runs():
    docs = _chart()
    rules = [r for d in docs if d["kind"] == "Role" for r in d["rules"]]
    assert [set(r["verbs"]) for r in rules if "pods/exec" in r["resources"]] == [{"get", "create"}]
    (policy,) = [d for d in docs if d["kind"] == "ValidatingAdmissionPolicy"]
    (binding,) = [d for d in docs if d["kind"] == "ValidatingAdmissionPolicyBinding"]
    assert binding["spec"]["policyName"] == policy["metadata"]["name"]
    assert binding["spec"]["validationActions"] == ["Deny"]
    assert "system:serviceaccount:spatium:spatium-supervisor" in str(
        policy["spec"]["matchConditions"]
    )
    expression = policy["spec"]["validations"][0]["expression"]
    assert f"'{k8s_api._PG_WAL_DIR}'" in expression
    assert f"object.container == '{k8s_api._PG_CONTAINER}'" in expression
    pod, path = re.findall(r"matches\('([^']+)'\)", expression)
    assert re.search(pod, f"{CLUSTER}-12") and not re.search(pod, "spatium-control-api-0")
    assert re.search(path, f"{k8s_api._PG_WAL_DIR}/{FILE_24}")
    assert not re.search(path, f"{k8s_api._PG_WAL_DIR}/../global/pg_control")


@pytest.mark.parametrize("failed_at, asked", [(None, ["10.0.0.7", "kube"]), (995.0, ["kube"])])
def test_the_exec_skips_this_nodes_apiserver_while_the_other_calls_do(
    monkeypatch, failed_at, asked
):
    cfg = k8s_api.KubeConfig.__new__(k8s_api.KubeConfig)
    for name, value in (("host", "kube"), ("port", 443), ("in_cluster", True)):
        object.__setattr__(cfg, name, value)
    hosts: list[str] = []

    def at(host, port, cfg, path, token):
        hosts.append(host)
        raise RuntimeError("timed out")

    monkeypatch.setenv("HOST_IP", "10.0.0.7")
    monkeypatch.setattr(k8s_api, "get_config", lambda: cfg)
    monkeypatch.setattr(k8s_api, "current_token", lambda: "t")
    monkeypatch.setattr(k8s_api.time, "monotonic", lambda: 1000.0)
    monkeypatch.setattr(k8s_api, "_local_failed_at", failed_at)
    monkeypatch.setattr(k8s_api, "_exec_at", at)
    assert k8s_api._exec_in_postgres("spatium", P1, ["ls"]) == (None, "timed out")
    assert hosts == asked
