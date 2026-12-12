"""#5071 — served text must name the Certificates page, not Appliance → Fleet.

The certificate store left Appliance → Fleet for its own page under
Administration. Every string the API or the copilot serves that tells an
operator where to upload or issue a certificate must say so.
"""

from __future__ import annotations

import pytest

import app.services.ai.tools  # noqa: F401 — registers the tools
from app.services.ai.tools.base import REGISTRY
from app.services.appliance.tls import certificate_store_location
from app.services.feature_modules import MODULES

NEW_PLACE = "Administration → Certificates"
OLD_PLACES = ("Fleet → Web UI Certificate", "Fleet → TLS certificates")


def _assert_names_new_place(text: str) -> None:
    assert NEW_PLACE in text
    for old in OLD_PLACES:
        assert old not in text, f"still names {old!r}: {text}"


@pytest.mark.parametrize("appliance_mode", [True, False], ids=["appliance", "container"])
def test_certificate_store_location_names_page(appliance_mode: bool) -> None:
    _assert_names_new_place(certificate_store_location(appliance_mode))


def test_certificates_module_description_names_page() -> None:
    spec = next(m for m in MODULES if m.id == "security.certificates")
    _assert_names_new_place(spec.description)


def test_find_certificates_tool_description_names_page() -> None:
    tool = REGISTRY.get("find_certificates")
    assert tool is not None
    _assert_names_new_place(tool.description)
