"""#5763: the api builds every route's request state before it serves.

FastAPI 0.165 builds an included router's routes the first time a request's
match walks past them, on the event loop. On an appliance api pod that held
the first request to a late route for 4 to 11 s, with the pod answering
nothing else, just after the pod turned Ready. ``build_route_state`` walks the
routes once so that no request pays for it, and the lifespan calls it before
uvicorn listens.

The counter below sees the build through Python's own hook: FastAPI reads a
dependency's ``__signature__`` (``inspect.signature``) only while it builds a
route's state, never while it serves one.
"""

from __future__ import annotations

import inspect

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient

from app.core import route_state

MODULES = 20


class _Counted:
    """A dependency that counts how often FastAPI analyses its signature."""

    def __init__(self) -> None:
        self.analysed = 0

    @property
    def __signature__(self) -> inspect.Signature:
        self.analysed += 1
        return inspect.Signature()

    def __call__(self) -> None:
        return None


def _app(dependency: _Counted) -> FastAPI:
    """The api's shape in small: modules included into /api/v1 with a shared
    dependency, each route reached only by walking past the modules before it."""
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    api = APIRouter()
    for n in range(MODULES):
        module = APIRouter()

        @module.get(f"/item{n}")
        async def item() -> dict[str, bool]:
            return {"ok": True}

        api.include_router(module, prefix=f"/m{n}", dependencies=[Depends(dependency)])
    app.include_router(api, prefix="/api/v1")
    return app


def test_a_cold_app_builds_route_state_inside_its_first_request() -> None:
    """The control: without the walk, the first request to a late route does
    the build, which is what held a new api pod silent."""
    dependency = _Counted()
    client = TestClient(_app(dependency))
    before = dependency.analysed
    assert client.get(f"/api/v1/m{MODULES - 1}/item{MODULES - 1}").status_code == 200
    assert dependency.analysed > before


def test_build_route_state_leaves_nothing_for_the_first_request() -> None:
    dependency = _Counted()
    app = _app(dependency)
    assert route_state.build_route_state(app.routes) == MODULES
    built = dependency.analysed
    client = TestClient(app)
    assert client.get(f"/api/v1/m{MODULES - 1}/item{MODULES - 1}").status_code == 200
    assert client.get("/api/v1/m0/item0").status_code == 200
    assert client.get("/api/v1/no-such-route").status_code == 404
    assert dependency.analysed == built


def test_a_second_walk_builds_nothing() -> None:
    dependency = _Counted()
    app = _app(dependency)
    route_state.build_route_state(app.routes)
    built = dependency.analysed
    assert route_state.build_route_state(app.routes) == MODULES
    assert dependency.analysed == built


def test_a_failed_build_never_stops_the_api(monkeypatch: pytest.MonkeyPatch) -> None:
    """If FastAPI's internals change under it, the api still starts; only its
    first requests are slow again."""
    import fastapi.routing

    def _boom(routes: object) -> None:
        raise RuntimeError("internals changed")

    monkeypatch.setattr(fastapi.routing, "iter_route_contexts", _boom)
    assert route_state.build_route_state(_app(_Counted()).routes) == 0


async def test_the_lifespan_builds_the_served_apps_routes_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Behavioural, not source text: run ``app.main``'s real lifespan and stop
    it at the build, which comes before any seeding touches the database."""
    from app import main as app_main
    from app.core import shutdown

    class _Stop(Exception):
        pass

    walked: list[object] = []

    def _record(routes: object) -> int:
        walked.append(routes)
        raise _Stop

    monkeypatch.setattr(app_main, "configure_logging", lambda: None)
    monkeypatch.setattr(shutdown, "install_signal_hook", lambda: True)
    monkeypatch.setattr(app_main, "build_route_state", _record)
    with pytest.raises(_Stop):
        async with app_main.lifespan(app_main.app):
            pass
    assert walked == [app_main.app.routes]
