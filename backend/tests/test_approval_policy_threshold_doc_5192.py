"""The API says what a policy threshold does, as the console does (#5192).

No gated operation passes a row count, so a ``min_count`` above 1 matches
nothing. The console's dialog says so; an API client creating the same policy
reads only the OpenAPI document, which said nothing at all. No database — the
document is generated from the route table.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.main import app


def _min_count(schema_name: str) -> dict[str, Any]:
    schemas = app.openapi()["components"]["schemas"]
    return schemas[schema_name]["properties"]["min_count"]


@pytest.mark.parametrize("schema_name", ["ApprovalPolicyCreate", "ApprovalPolicyUpdate"])
def test_min_count_says_above_one_matches_nothing(schema_name: str) -> None:
    description = _min_count(schema_name).get("description", "")
    assert "matches nothing" in description
    assert "bulk operations" not in description
