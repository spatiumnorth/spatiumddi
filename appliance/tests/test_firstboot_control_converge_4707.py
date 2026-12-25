"""A trial slot is not committed until its control chart has applied (#4707).

firstboot committed a trial slot as soon as k3s was Ready and the images
verified. A control chart that failed to apply (the helm controller refused the
api Deployment) left the upgrade committed in a split state: the api on the
previous release, worker / beat / frontend on the new one, the trial-boot
revert spent.

``control_converged_allow_commit`` now holds the commit until the api
Deployment carries this slot's tag and an api pod on it is Ready. On timeout:

  * the slot's migrate Job has NOT run -> exit 1, trial left uncommitted (a
    reboot reverts; Fleet "Approve trial" keeps it);
  * it HAS run -> commit (a revert would put the old api on a newer schema)
    and write the "control plane not converged" flag the supervisor ships.

The real functions run under dash and bash against a stub ``k3s``.

HOW TO RUN:
    python3 -m pytest appliance/tests/test_firstboot_control_converge_4707.py -v
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

FIRSTBOOT = (
    Path(__file__).parent.parent / "mkosi.extra" / "usr" / "local" / "bin" / "spatiumddi-firstboot"
)
SHELLS = [s for s in (shutil.which("dash"), shutil.which("bash")) if s]
VER = "1.0.2"
K3S = "/usr/local/bin/k3s"


def _lines() -> list[str]:
    return FIRSTBOOT.read_text(encoding="utf-8").splitlines()


def _function(name: str) -> str:
    lines = _lines()
    i = lines.index(f"{name}() {{")
    j = lines.index("}", i + 1)
    return "\n".join(lines[i : j + 1])


def _ready_branch() -> str:
    lines = _lines()
    i = lines.index('if [ "$ready" = 1 ]; then')
    j = lines.index("fi", i + 1)
    return "\n".join(lines[i : j + 1])


STUB = """#!/bin/sh
d="$(dirname "$0")"
if [ -f "$d/cost" ]; then echo $(( $(cat "$d/clock") + $(cat "$d/cost") )) > "$d/clock"; fi
case "$*" in
  *"get deployment"*) n=$(cat "$d/dcalls" 2>/dev/null || echo 0); echo $((n + 1)) > "$d/dcalls"
      if [ "$n" -ge "$(cat "$d/after")" ]; then cat "$d/img_new"; else cat "$d/img_old"; fi ;;
  *"get pods"*"component=migrate"*) if [ -f "$d/migrate_log" ]; then echo "migrate-r2-x|$(cat "$d/img_new")|Running"; fi
      if [ -f "$d/newer_succeeded" ]; then echo "migrate-r3-y|$(cat "$d/img_new")|Succeeded"; fi ;;
  *"component=api,"*"--field-selector=status.phase=Running"*) if [ -f "$d/verdict" ]; then printf 'api-newer'; fi ;;
  *"component=worker,"*"--field-selector=status.phase=Running"*) ;;
  *" exec api-newer -- python -m app.services.upgrades.schema_rollback "*) printf 'SCHEMA_CHECK {"verdict": "%s", "snapshot": null}\n' "$(cat "$d/verdict")" ;;
  *" logs migrate-r2-x --previous=false"*) if [ -f "$d/log_previous_only" ]; then echo "waiting for postgres"; elif [ ! -f "$d/log_gone" ]; then cat "$d/migrate_log"; if [ -f "$d/log_read_once" ]; then : > "$d/log_gone"; fi; fi ;;
  *" logs migrate-r2-x --previous=true"*) if [ ! -f "$d/log_gone" ]; then cat "$d/migrate_log"; fi ;;
  *"get pods"*) n=$(cat "$d/dcalls" 2>/dev/null || echo 0)
      if [ "$n" -ge "$(cat "$d/after")" ]; then cat "$d/pods_new"; else cat "$d/pods_old"; fi ;;
  *"get jobs"*) n=$(cat "$d/dcalls" 2>/dev/null || echo 0)
      if [ -f "$d/jobs_gone_after" ] && [ "$n" -ge "$(cat "$d/jobs_gone_after")" ]; then :; else cat "$d/jobs"; fi ;;
esac
exit 0
"""


def _run(
    tmp_path,
    shell,
    *,
    after,
    trial=True,
    released=1,
    migrate=None,
    jobs_gone_after=None,
    record=False,
    cost=0,
    migrate_log=None,
    log_previous_only=False,
    look_every=60,
    log_read_once=False,
    verdict=None,
    newer_succeeded=False,
):
    """after: k3s calls before the api shows the new tag (99 = never)."""
    k3s = tmp_path / "k3s"
    k3s.write_text(STUB)
    k3s.chmod(0o755)
    img = f"ghcr.io/spatiumnorth/spatiumddi-api:{VER}"
    old = "ghcr.io/spatiumnorth/spatiumddi-api:1.0.1"
    (tmp_path / "after").write_text(str(after))
    (tmp_path / "img_new").write_text(img)
    (tmp_path / "img_old").write_text(old)
    (tmp_path / "pods_new").write_text(f"{img}|True|\n")
    (tmp_path / "pods_old").write_text(f"{old}|True|\n")
    jobs = ""
    if migrate == "succeeded":
        jobs = f"{img}|1|\n"
    elif migrate == "active":
        jobs = f"{img}||1\n"
    elif migrate == "old":
        jobs = f"{old}|1|\n"
    (tmp_path / "jobs").write_text(jobs)
    if migrate_log is not None:
        (tmp_path / "migrate_log").write_text(migrate_log)
    if log_previous_only:
        (tmp_path / "log_previous_only").touch()
    if log_read_once:
        (tmp_path / "log_read_once").touch()
    if verdict is not None:
        (tmp_path / "verdict").write_text(verdict)
    if newer_succeeded:
        (tmp_path / "newer_succeeded").touch()
    if jobs_gone_after is not None:
        (tmp_path / "jobs_gone_after").write_text(str(jobs_gone_after))
    flag = tmp_path / "flag"
    if record:
        flag.write_text("{}")
    (tmp_path / "clock").write_text("0")
    if cost:
        (tmp_path / "cost").write_text(str(cost))
    fns = "\n".join(
        _function(n)
        for n in (
            "control_converge_budget",
            "control_chart_converged",
            "control_migrate_ran",
            "control_schema_verdict",
            "control_migrate_refused",
            "control_schema_ahead",
            "record_control_not_converged",
            "control_converged_allow_commit",
        )
    )
    script = f"""set -eu
SPATIUMDDI_VERSION={VER}
FIRSTBOOT_UNIT_T0=0
CONTROL_CONVERGE_TIMEOUT_S=3
CONTROL_CONVERGE_MARGIN_S=120
CONTROL_CONVERGE_POLL_S=1
CONTROL_API_DEPLOY=api
CONTROL_NOT_CONVERGED_FILE="{flag}"
CONTROL_CHART_RELEASED={released}
CONTROL_MIGRATE_SEEN=0
CONTROL_SCHEMA_AHEAD=0
CONTROL_SCHEMA_LOOK_S={look_every}
SPATIUM_HOST_GID=$(id -g)
CONTROL_STEADY_WAIT_S=3
uptime_s() {{ echo 0; }}
sleep() {{ echo $(( $(cat "{tmp_path}/clock") + $1 )) > "{tmp_path}/clock"; }}
is_trial_boot() {{ return {0 if trial else 1}; }}
{fns.replace(K3S, str(k3s))}
control_now_s() {{ cat "{tmp_path}/clock"; }}
control_converged_allow_commit
"""
    proc = subprocess.run([shell, "-c", script], capture_output=True, text=True, check=False)
    return proc, flag, tmp_path


@pytest.mark.parametrize("shell", SHELLS)
def test_commit_is_held_while_the_chart_has_not_applied_then_released(tmp_path, shell) -> None:
    proc, flag, d = _run(tmp_path, shell, after=2)
    assert proc.returncode == 0, proc.stderr
    assert int((d / "dcalls").read_text()) >= 3, "the gate did not wait for the api to move"
    assert "Control chart applied" in proc.stdout
    assert not flag.exists()


@pytest.mark.parametrize("shell", SHELLS)
def test_commit_proceeds_at_once_when_the_chart_applied(tmp_path, shell) -> None:
    proc, flag, d = _run(tmp_path, shell, after=0)
    assert proc.returncode == 0, proc.stderr
    assert "Waiting up to" not in proc.stdout
    assert not flag.exists()


@pytest.mark.parametrize("shell", SHELLS)
def test_timeout_without_a_migrate_run_leaves_the_trial_uncommitted(tmp_path, shell) -> None:
    proc, flag, _ = _run(tmp_path, shell, after=99, migrate=None)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "trial boot: NOT committing this slot; next reboot reverts." in proc.stderr
    assert "Fleet (Approve trial, on this node's slot)" in proc.stderr
    assert not flag.exists()


@pytest.mark.parametrize("shell", SHELLS)
def test_a_previous_releases_migrate_job_does_not_count(tmp_path, shell) -> None:
    proc, flag, _ = _run(tmp_path, shell, after=99, migrate="old")
    assert proc.returncode == 1
    assert not flag.exists()


@pytest.mark.parametrize("shell", SHELLS)
def test_timeout_after_a_migrate_run_commits_and_flags(tmp_path, shell) -> None:
    proc, flag, _ = _run(tmp_path, shell, after=99, migrate="succeeded")
    assert proc.returncode == 0, proc.stderr
    assert "revert to the previous slot is unsafe" in proc.stderr
    rec = json.loads(flag.read_text())
    assert rec["version"] == VER and "did not apply" in rec["detail"] and rec["at"]


@pytest.mark.parametrize("shell", SHELLS)
def test_a_migrate_job_garbage_collected_during_the_wait_still_counts(tmp_path, shell) -> None:
    # The Job's TTL fires inside the wait: seen early, gone by the timeout.
    proc, flag, _ = _run(tmp_path, shell, after=99, migrate="succeeded", jobs_gone_after=2)
    assert proc.returncode == 0, proc.stderr
    assert json.loads(flag.read_text())["version"] == VER


CANT_LOCATE = "FAILED: Can't locate revision identified by 'e3a7c5d91f24'\n"


@pytest.mark.parametrize("previous_only", [False, True])
@pytest.mark.parametrize("shell", SHELLS)
def test_a_migrate_step_that_cannot_run_does_not_commit_the_slot(
    tmp_path, shell, previous_only
) -> None:
    """#6321: after a rollback the older release's Job is active while it
    retries. That is not a migrate that ran: a revert goes back to the release
    that fits the database, so the slot stays on trial and the record says so.
    """
    proc, flag, _ = _run(
        tmp_path, shell, after=99, migrate="active",
        migrate_log=CANT_LOCATE, log_previous_only=previous_only,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "cannot run on this database" in proc.stderr
    rec = json.loads(flag.read_text())
    assert rec["reason"] == "release-cannot-run"
    assert "cannot run on this database" in rec["detail"]
    assert "snapshot" in rec["detail"] and "older" not in rec["detail"]


@pytest.mark.parametrize("shell", SHELLS)
def test_a_refusal_seen_during_the_wait_counts_after_its_pod_is_gone(tmp_path, shell) -> None:
    """A Job out of retries takes its pod, and the log, with it (#6321)."""
    proc, flag, _ = _run(
        tmp_path, shell, after=99, migrate="active",
        migrate_log=CANT_LOCATE, look_every=1, log_read_once=True,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert json.loads(flag.read_text())["reason"] == "release-cannot-run"


@pytest.mark.parametrize("shell", SHELLS)
def test_a_migrate_step_that_is_still_running_commits_and_flags(tmp_path, shell) -> None:
    proc, flag, _ = _run(
        tmp_path, shell, after=99, migrate="active", migrate_log="Running upgrade a -> b\n"
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(flag.read_text())["reason"] == "chart-not-applied"


@pytest.mark.parametrize("shell", SHELLS)
def test_the_newer_releases_pod_answers_when_the_refused_job_is_gone(tmp_path, shell) -> None:
    """Seen on an appliance: three retries take about three minutes, then the Job
    takes its pod and log with it. The newer release's api still serves (#6321).
    """
    proc, flag, _ = _run(tmp_path, shell, after=99, migrate="active", verdict="incompatible")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert json.loads(flag.read_text())["reason"] == "release-cannot-run"


@pytest.mark.parametrize("shell", SHELLS)
def test_a_pod_that_says_compatible_outweighs_an_old_refusal(tmp_path, shell) -> None:
    """The snapshot was put back during the wait: the earlier log is stale."""
    proc, flag, _ = _run(
        tmp_path, shell, after=99, migrate="active",
        migrate_log=CANT_LOCATE, verdict="compatible",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(flag.read_text())["reason"] == "chart-not-applied"


@pytest.mark.parametrize("shell", SHELLS)
def test_an_unknown_answer_leaves_the_log_to_decide(tmp_path, shell) -> None:
    proc, flag, _ = _run(
        tmp_path, shell, after=99, migrate="active",
        migrate_log=CANT_LOCATE, verdict="unknown",
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert json.loads(flag.read_text())["reason"] == "release-cannot-run"


@pytest.mark.parametrize("shell", SHELLS)
def test_a_later_migrate_that_succeeded_outweighs_an_old_refusal(tmp_path, shell) -> None:
    proc, flag, _ = _run(
        tmp_path, shell, after=99, migrate="succeeded",
        migrate_log=CANT_LOCATE, newer_succeeded=True, look_every=999,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(flag.read_text())["reason"] == "chart-not-applied"


def test_the_appliance_render_keeps_the_migrate_job_for_an_hour() -> None:
    text = FIRSTBOOT.read_text(encoding="utf-8")
    assert "ttlSecondsAfterFinished: 3600" in text


@pytest.mark.parametrize("shell", SHELLS)
def test_a_node_that_did_not_release_the_chart_never_waits(tmp_path, shell) -> None:
    proc, flag, d = _run(tmp_path, shell, after=99, released=0)
    assert proc.returncode == 0, proc.stderr
    assert not (d / "dcalls").exists(), "a joined member / held chart must not query or wait"


@pytest.mark.parametrize("shell", SHELLS)
def test_a_steady_state_boot_is_never_delayed(tmp_path, shell) -> None:
    proc, flag, _ = _run(tmp_path, shell, after=99, trial=False)
    assert proc.returncode == 0, proc.stderr
    assert "Waiting up to" not in proc.stdout


def test_the_gate_sits_between_the_image_gate_and_the_commit() -> None:
    branch = [ln.strip() for ln in _ready_branch().splitlines()]
    gate = branch.index("control_converged_allow_commit || exit 1")
    assert branch[gate - 2] == "slot_images_allow_commit || exit 1"
    assert branch[gate + 1] == "commit_slot_if_healthy"


def test_only_a_live_chart_marks_this_node_as_the_one_to_wait() -> None:
    fn = _function("place_deferred_control_manifest")
    assert "CONTROL_CHART_RELEASED=1" in fn
    assert '[ ! -f "$CONTROL_MANIFEST_HELD" ]' in fn


@pytest.mark.parametrize("shell", SHELLS)
def test_a_steady_boot_waits_for_the_api_and_clears_the_record(tmp_path, shell) -> None:
    proc, flag, d = _run(tmp_path, shell, after=2, trial=False, record=True)
    assert proc.returncode == 0, proc.stderr
    assert "Control chart applied" in proc.stdout
    assert not flag.exists(), "the record outlived a converged api"


@pytest.mark.parametrize("shell", SHELLS)
def test_a_steady_boot_keeps_the_record_when_the_api_never_converges(tmp_path, shell) -> None:
    proc, flag, _ = _run(tmp_path, shell, after=99, trial=False, record=True)
    assert proc.returncode == 0, proc.stderr
    assert flag.exists()
    assert "NOT committing" not in proc.stderr


@pytest.mark.parametrize("shell", SHELLS)
def test_a_steady_boot_without_a_record_still_never_waits(tmp_path, shell) -> None:
    proc, flag, d = _run(tmp_path, shell, after=99, trial=False, record=False)
    assert proc.returncode == 0, proc.stderr
    assert int((d / "dcalls").read_text()) == 1, "polled with nothing to clear"


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("trial", [True, False])
def test_the_wait_is_measured_against_the_clock(tmp_path, shell, trial) -> None:
    # Budget 3 s, poll 1 s, every kubectl call costs 2 s: counting polls would
    # loop three times; the clock says stop after the first.
    proc, flag, d = _run(tmp_path, shell, after=99, trial=trial, record=True, cost=2)
    assert proc.returncode == (1 if trial else 0), proc.stderr
    assert int((d / "dcalls").read_text()) <= 2, "kept polling past the deadline"
    # ...and, on a trial boot, a few more after it: the #6321 looks for a
    # release that cannot run on the database (in the loop, then asking the api
    # and worker pods, then the migrate log).
    assert int((d / "clock").read_text()) <= 3 + 1 + 8 * 2


def test_the_wait_clock_is_monotonic_and_the_steady_wait_is_capped_by_the_unit() -> None:
    # chrony steps `date` at boot; /proc/uptime does not move with it (#4749).
    now = next(ln for ln in _lines() if ln.startswith("control_now_s()"))
    assert "uptime_s" in now
    assert now.index("uptime_s") < now.index("date +%s")  # wall clock is the fallback only
    body = _function("control_converged_allow_commit")
    steady = body.split("is_trial_boot; then")[1].split("else")[1].split("fi\n")[0]
    assert "control_converge_budget" in steady, "steady wait ignores the unit's remaining time"
