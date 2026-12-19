"""Error fingerprint groups on the innermost app frames (#5649)."""

from app.services.diagnostics.capture import _compute_fingerprint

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
