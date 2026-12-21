"""Error fingerprint groups on the innermost app frames (#5649)."""

from celery import Celery
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.services.diagnostics.capture import (
    _compute_fingerprint,
    _format_traceback,
    _raw_traceback,
)

_MW = (
    "Traceback (most recent call last):\n"
    '  File "/usr/local/lib/python3.12/site-packages/starlette/middleware/errors.py",'
    " line 164, in __call__\n    await self.app(scope, receive, _send)\n"
    '  File "/usr/local/lib/python3.12/site-packages/fastapi/telemetry/_asgi.py",'
    " line 151, in __call__\n    await self.app(scope, receive, send)\n"
)


def _tb(*app_frames: tuple[str, int, str]) -> str:
    body = "".join(
        f'  File "/app/app/{path}", line {n}, in {fn}\n    x()\n' for path, n, fn in app_frames
    )
    return _MW + body + "ValueError: boom\n"


def test_different_routes_get_different_fingerprints() -> None:
    a = _tb(("api/v1/ipam/router.py", 10, "route_a"), ("services/a.py", 5, "do_a"))
    b = _tb(("api/v1/dns/router.py", 20, "route_b"), ("services/b.py", 7, "do_b"))
    assert _compute_fingerprint("builtins.ValueError", a) != _compute_fingerprint(
        "builtins.ValueError", b
    )


def test_same_crash_twice_is_one_fingerprint() -> None:
    a = _tb(("api/v1/ipam/router.py", 10, "route_a"), ("services/a.py", 5, "do_a"))
    assert _compute_fingerprint("builtins.ValueError", a) == _compute_fingerprint(
        "builtins.ValueError", a
    )


def test_class_still_part_of_fingerprint() -> None:
    a = _tb(("services/a.py", 5, "do_a"))
    assert _compute_fingerprint("builtins.ValueError", a) != _compute_fingerprint(
        "builtins.KeyError", a
    )


def test_no_app_frames_falls_back_to_innermost() -> None:
    assert _compute_fingerprint("builtins.ValueError", _MW) != _compute_fingerprint(
        "builtins.ValueError", ""
    )


def test_line_number_does_not_change_fingerprint() -> None:
    a = _tb(("services/a.py", 5, "do_a"))
    b = _tb(("services/a.py", 99, "do_a"))
    assert _compute_fingerprint("builtins.ValueError", a) == _compute_fingerprint(
        "builtins.ValueError", b
    )


def test_chained_exception_uses_the_final_exceptions_frames() -> None:
    chained = (
        _tb(("services/cause.py", 1, "cause_fn")).replace("ValueError: boom\n", "KeyError: 'k'\n")
        + "\nDuring handling of the above exception, another exception occurred:\n\n"
        + _tb(("services/final.py", 2, "final_fn"))
    )
    plain = _tb(("services/final.py", 2, "final_fn"))
    assert _compute_fingerprint("builtins.ValueError", chained) == _compute_fingerprint(
        "builtins.ValueError", plain
    )


def test_exception_group_prefix_is_tolerated() -> None:
    grouped = _MW + '  | File "/app/app/services/a.py", line 5, in do_a\n  |   x()\n'
    plain = _tb(("services/a.py", 5, "do_a"))
    assert _compute_fingerprint("builtins.ValueError", grouped) == _compute_fingerprint(
        "builtins.ValueError", plain
    )


def test_innermost_frames_survive_the_storage_cap() -> None:
    # Python collapses recursion, so build a long traceback of distinct frames.
    filler = "".join(
        f'  File "/app/app/services/f{i}.py", line 1, in fn{i}\n    x()\n' for i in range(400)
    )
    raw = _MW + filler + _tb(("services/last.py", 3, "last_fn"))[len(_MW) :]
    assert len(raw) > 16 * 1024
    try:
        raise ValueError("x")
    except ValueError as exc:
        assert "truncated" in _format_traceback(exc, raw)
    assert _compute_fingerprint("builtins.ValueError", raw) != _compute_fingerprint(
        "builtins.ValueError", raw[: 16 * 1024]
    )
    same = _MW + filler + _tb(("services/last.py", 3, "last_fn"))[len(_MW) :]
    assert _compute_fingerprint("builtins.ValueError", raw) == _compute_fingerprint(
        "builtins.ValueError", same
    )


def _api_fingerprints() -> list[str]:
    app = FastAPI()
    seen: list[str] = []

    @app.exception_handler(Exception)
    async def _h(request, exc):  # type: ignore[no-untyped-def]
        from fastapi.responses import JSONResponse

        seen.append(_compute_fingerprint("builtins.ValueError", _raw_traceback(exc)))
        return JSONResponse({}, status_code=500)

    @app.get("/a")
    async def route_a() -> None:
        raise ValueError("a")

    @app.get("/b")
    async def route_b() -> None:
        raise ValueError("b")

    client = TestClient(app, raise_server_exceptions=False)
    for path in ("/a", "/b", "/a"):
        client.get(path)
    return seen


def test_real_asgi_routes_get_distinct_fingerprints() -> None:
    a1, b, a2 = _api_fingerprints()
    assert a1 != b
    assert a1 == a2


def test_real_celery_tasks_get_distinct_fingerprints() -> None:
    capp = Celery("t5649")

    @capp.task(name="t.one")
    def one() -> None:
        raise ValueError("1")

    @capp.task(name="t.two")
    def two() -> None:
        raise ValueError("2")

    def fp(task: object) -> str:
        res = task.apply(throw=False)  # type: ignore[attr-defined]
        return _compute_fingerprint("builtins.ValueError", _raw_traceback(res.result))

    assert fp(one) != fp(two)
    assert fp(one) == fp(one)
