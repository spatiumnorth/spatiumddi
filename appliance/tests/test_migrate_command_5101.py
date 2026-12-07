"""Every migrate command keeps ending in the same ``alembic upgrade head`` (#5101).

The snapshot step runs first, behind ``|| true`` so nothing in it (an import
error, an unreachable database) can stop the migration, and the shell then
``exec``s the unchanged alembic command, so its exit status is the Job's.
Compose (both files), the base manifests and the umbrella chart (which the
appliance installs) all have to say so.

HOW TO RUN: python3 -m pytest appliance/tests/test_migrate_command_5101.py -v
"""

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
WANT = "python -m app.services.backup.pre_upgrade || true; exec alembic upgrade head"


@pytest.mark.parametrize(
    "name",
    [
        "docker-compose.yml",
        "docker-compose.dev.yml",
        "k8s/base/migrate-job.yaml",
        "charts/spatiumddi/templates/migrate-job.yaml",
    ],
)
def test_migrate_command_runs_snapshot_then_the_same_alembic_exec(name):
    text = (ROOT / name).read_text()
    assert WANT in text, name
    # sh -c <script>: the script is the third list item, after `sh` and `-c`.
    assert "- sh\n" in text and "- -c\n" in text


def test_chart_mounts_the_backups_hostpath_on_the_migrate_pod():
    text = (ROOT / "charts/spatiumddi/templates/migrate-job.yaml").read_text()
    assert "mountPath: /var/lib/spatiumddi/backups" in text
    assert ".Values.api.applianceHostMounts.backupsDir" in text
