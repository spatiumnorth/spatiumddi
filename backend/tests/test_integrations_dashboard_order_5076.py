"""The Integrations dashboard tab lists its panels alphabetically (#5076)."""

from app.api.v1.dashboards.integrations import _PANELS, _PANELS_BY_LABEL


def test_panels_are_listed_alphabetically_by_label() -> None:
    labels = [row[1] for row in _PANELS_BY_LABEL]
    assert labels == sorted(labels, key=str.casefold)


def test_no_panel_is_dropped_or_duplicated() -> None:
    assert sorted(_PANELS_BY_LABEL, key=lambda r: r[0]) == sorted(_PANELS, key=lambda r: r[0])
