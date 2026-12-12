"""#5078 — served API descriptions must name console places that exist."""

from __future__ import annotations

from app.main import app


def test_pairing_code_description_names_real_place() -> None:
    schema = app.openapi()
    desc = schema["components"]["schemas"]["SupervisorRegisterRequest"]["properties"][
        "pairing_code"
    ]["description"]
    assert "Pairing tab" not in desc
    assert "Appliance → Fleet → Pairing codes" in desc


def test_remote_access_description_names_firewall_tab() -> None:
    schema = app.openapi()
    desc = schema["components"]["schemas"]["RemoteAccessResponse"]["description"]
    assert "Fleet → Firewall" not in desc
    assert "Appliance → Firewall" in desc
