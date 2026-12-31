"""The Copilot answers with a model that refuses max_tokens or a temperature (#7002).

The real SDK talks to a stand-in on a local port. Its reasoning model refuses
in OpenAI's words, one field in each answer, as that API does. Its other
models take what they are sent.
"""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from openai import BadRequestError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.drivers.llm.azure_openai import AzureOpenAIDriver
from app.drivers.llm.base import ChatMessage, ChatRequest, LLMDriver
from app.drivers.llm.google_gemini import GoogleGeminiDriver
from app.drivers.llm.openai_compat import OpenAICompatDriver
from app.models.ai import AIProvider
from app.models.auth import User
from app.services.ai.chat import ChatOrchestrator

_ANSWER = "You have 3 subnets."
_REASONING = "o3-mini"


def _error(message: str, param: str | None = None, code: str | None = None) -> dict[str, Any]:
    return {"message": message, "type": "invalid_request_error", "param": param, "code": code}


def _as_openai(body: dict[str, Any]) -> dict[str, Any] | None:
    """What a reasoning model says to the first field that it does not take."""
    if body["model"] != _REASONING:
        return None
    if body.get("max_tokens") is not None:
        return _error(
            "Unsupported parameter: 'max_tokens' is not supported with this model. "
            "Use 'max_completion_tokens' instead.",
            "max_tokens",
            "unsupported_parameter",
        )
    if body.get("temperature", 1) != 1:
        return _error(
            f"Unsupported value: 'temperature' does not support {body['temperature']} with "
            "this model. Only the default (1) value is supported.",
            "temperature",
            "unsupported_value",
        )
    if "top_p" in body:
        return _error(
            "Unsupported parameter: 'top_p' is not supported with this model.",
            "top_p",
            "unsupported_parameter",
        )
    return None


@dataclass
class _Vendor:
    url: str = ""
    seen: list[dict[str, Any]] = field(default_factory=list)
    refuses: Callable[[dict[str, Any]], dict[str, Any] | None] = _as_openai


def _stream(model: str) -> str:
    base = {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": model}
    choices: list[list[dict[str, Any]]] = [
        [{"index": 0, "delta": {"role": "assistant", "content": _ANSWER}, "finish_reason": None}],
        [{"index": 0, "delta": {}, "finish_reason": "stop"}],
    ]
    frames = [json.dumps({**base, "choices": c}) for c in choices]
    return "".join(f"data: {frame}\n\n" for frame in [*frames, "[DONE]"])


@pytest.fixture
def vendor() -> Iterator[_Vendor]:
    state = _Vendor()

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - http.server's name
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state.seen.append(body)
            error = state.refuses(body)
            if error is not None:
                self._answer(400, "application/json", json.dumps({"error": error}))
            else:
                self._answer(200, "text/event-stream", _stream(body["model"]))

        def _answer(self, status: int, kind: str, text: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(text.encode())))
            self.end_headers()
            self.wfile.write(text.encode())

        def log_message(self, *_: Any) -> None:
            """Quiet."""

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    # A path of its own: the driver remembers what a server refused, and a port
    # can come back in the next test.
    state.url = f"http://127.0.0.1:{server.server_port}/{uuid.uuid4().hex}"
    yield state
    server.shutdown()
    server.server_close()


def _provider(vendor: _Vendor, **fields: Any) -> AIProvider:
    return AIProvider(
        **{
            "name": "vendor",
            "kind": "openai_compat",
            "base_url": vendor.url,
            "api_key_encrypted": encrypt_str("test-key"),
            "options": {},
            **fields,
        }
    )


async def _ask(
    vendor: _Vendor,
    driver: type[LLMDriver] = OpenAICompatDriver,
    *,
    model: str = _REASONING,
    options: dict[str, Any] | None = None,
    **fields: Any,
) -> str:
    # A temperature and a limit, as the chat service always sends them.
    request = ChatRequest(
        messages=[ChatMessage(role="user", content="How many subnets do I have?")],
        model=model,
        **(fields or {"temperature": 0.3, "max_tokens": 2048}),
    )
    chunks = [c async for c in driver(_provider(vendor, options=options or {})).chat(request)]
    return "".join(c.content_delta for c in chunks)


@pytest.mark.parametrize("driver", [OpenAICompatDriver, AzureOpenAIDriver, GoogleGeminiDriver])
async def test_a_reasoning_model_answers(vendor: _Vendor, driver: type[LLMDriver]) -> None:
    answer = await _ask(vendor, driver, temperature=0.3, max_tokens=2048, top_p=0.9)

    assert answer == _ANSWER
    # One more question for each refused field, and no more than that.
    assert len(vendor.seen) == 4
    taken = vendor.seen[-1]
    assert not {"max_tokens", "temperature", "top_p"} & set(taken)
    # The limit is still a limit, under the name this model knows.
    assert taken["max_completion_tokens"] == 2048
    # Nothing else about the question has changed.
    asked = vendor.seen[0]
    assert {k: v for k, v in asked.items() if k in taken} == {
        k: v for k, v in taken.items() if k != "max_completion_tokens"
    }


async def test_only_the_first_question_is_refused(vendor: _Vendor) -> None:
    await _ask(vendor)
    refused = len(vendor.seen) - 1
    assert refused == 2

    for _ in range(3):
        assert await _ask(vendor) == _ANSWER
    assert len(vendor.seen) == refused + 1 + 3


async def test_what_one_model_refused_is_not_held_against_another(vendor: _Vendor) -> None:
    await _ask(vendor)
    vendor.seen.clear()

    assert await _ask(vendor, model="gpt-4o") == _ANSWER

    [sent] = vendor.seen
    assert (sent["max_tokens"], sent["temperature"]) == (2048, 0.3)
    assert "max_completion_tokens" not in sent


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(
            _error(
                "max_tokens is too large: 200000. This model supports at most 16384 completion "
                "tokens, whereas you provided 200000.",
                "max_tokens",
                "invalid_value",
            ),
            id="limit-too-large",
        ),
        pytest.param(
            _error(
                "Invalid 'temperature': decimal above maximum value. Expected a value <= 2, but "
                "got 5 instead.",
                "temperature",
                "decimal_above_max_value",
            ),
            id="temperature-too-high",
        ),
        pytest.param(
            _error(
                "This model's maximum context length is 8192 tokens. However, your messages "
                "resulted in 9000 tokens.",
                "messages",
                "context_length_exceeded",
            ),
            id="context-too-long",
        ),
        pytest.param(
            _error("invalid max_tokens: only 8192 is allowed for this model"),
            id="limit-too-large-in-a-vendors-own-words",
        ),
        pytest.param(
            _error("max_tokens: 200000. Only up to 8192 is allowed for this model."),
            id="limit-too-large-by-far",
        ),
        pytest.param(
            _error("The model 'gpt-4-32k' is deprecated. Choose another one."),
            id="a-model-that-is-gone",
        ),
        pytest.param(
            _error(
                "Function tools with reasoning_effort are not supported for this model in "
                "/v1/chat/completions. To use function tools, use /v1/responses.",
                "reasoning_effort",
            ),
            id="another-field-unsupported",
        ),
        pytest.param(
            _error(
                "Unsupported parameter: 'tools' is not supported with this model. A model that "
                "takes a temperature does.",
                "tools",
                "unsupported_parameter",
            ),
            id="our-field-named-in-passing",
        ),
    ],
)
async def test_another_400_is_told_as_it_is(vendor: _Vendor, error: dict[str, Any]) -> None:
    vendor.refuses = lambda _body: error

    with pytest.raises(BadRequestError) as told:
        await _ask(vendor)

    assert error["message"] in str(told.value)
    assert len(vendor.seen) == 1


async def test_a_server_that_goes_on_refusing_is_not_asked_for_ever(vendor: _Vendor) -> None:
    """It names a field of ours whatever it is sent."""
    vendor.refuses = lambda _body: _error(
        "Unsupported parameter: 'max_tokens' is not supported with this model.",
        "max_tokens",
        "unsupported_parameter",
    )

    with pytest.raises(BadRequestError):
        await _ask(vendor)
    assert len(vendor.seen) == 2

    # And a question that failed teaches nothing: the next one goes out whole.
    with pytest.raises(BadRequestError):
        await _ask(vendor)
    assert vendor.seen[2]["max_tokens"] == 2048


async def test_a_refusal_in_a_gateways_own_words(vendor: _Vendor) -> None:
    """No ``param`` and no ``code``: the message is all there is."""

    def _refuses(body: dict[str, Any]) -> dict[str, Any] | None:
        named = [k for k in ("max_tokens", "temperature") if k in body]
        return _error(f"o3-mini does not support parameters: {named}") if named else None

    vendor.refuses = _refuses

    assert await _ask(vendor) == _ANSWER
    assert vendor.seen[-1]["max_completion_tokens"] == 2048
    assert "temperature" not in vendor.seen[-1]


@pytest.mark.parametrize(
    "words",
    [
        pytest.param("`temperature` is deprecated for this model.", id="anthropic"),
        pytest.param("invalid temperature: only 1 is allowed for this model", id="moonshot"),
        pytest.param("invalid temperature: only 0.6 is allowed for this model", id="moonshot-0.6"),
        pytest.param(
            "Model incompatible request argument supplied: temperature", id="openai-search"
        ),
        pytest.param(
            "litellm.UnsupportedParamsError: gpt-5 models don't support temperature=0.3. Only "
            "temperature=1 is supported.",
            id="litellm",
        ),
    ],
)
async def test_a_temperature_refused_in_a_vendors_own_words(vendor: _Vendor, words: str) -> None:
    """As it comes through a gateway, or from a compatible API of the vendor's own."""
    vendor.refuses = lambda body: _error(words) if "temperature" in body else None

    assert await _ask(vendor) == _ANSWER

    assert len(vendor.seen) == 2
    assert vendor.seen[-1]["max_tokens"] == 2048


async def test_the_code_is_enough(vendor: _Vendor) -> None:
    """The words can change, or be in another language."""

    def _refuses(body: dict[str, Any]) -> dict[str, Any] | None:
        named = next((k for k in ("max_tokens", "temperature") if k in body), None)
        return (
            _error(f"Parametro non valido: {named}", named, "unsupported_parameter")
            if named
            else None
        )

    vendor.refuses = _refuses

    assert await _ask(vendor) == _ANSWER
    assert len(vendor.seen) == 3


@pytest.mark.parametrize(
    ("extra_body", "limit"),
    [
        ({"max_tokens": 9000}, 9000),
        ({"max_completion_tokens": 9000}, 9000),
        ({"max_tokens": 5000, "max_completion_tokens": 9000}, 9000),
        # A field that this model refuses too, and that only the operator sends.
        ({"top_p": 0.9}, 2048),
        ({"seed": 7}, 2048),
    ],
)
async def test_the_operators_own_number_stays(
    vendor: _Vendor, extra_body: dict[str, Any], limit: int
) -> None:
    """``extra_body`` of the provider's options goes over what the driver sends."""
    assert await _ask(vendor, options={"extra_body": extra_body}) == _ANSWER

    assert vendor.seen[-1]["max_completion_tokens"] == limit
    assert vendor.seen[-1].get("seed") == extra_body.get("seed")


async def test_no_limit_is_made_up(vendor: _Vendor) -> None:
    """The daily digest sends a temperature and no limit."""
    assert await _ask(vendor, temperature=0.4) == _ANSWER

    assert len(vendor.seen) == 2
    assert not [k for k in vendor.seen[-1] if "max" in k or k == "temperature"]


async def test_a_deployment_that_got_another_model_gets_its_numbers_back(
    vendor: _Vendor, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The name says nothing of the model, so what it refused is not for ever."""
    from app.drivers.llm import _refused_fields

    start = _refused_fields.monotonic()

    async def _requests_after(seconds: float) -> int:
        monkeypatch.setattr(_refused_fields, "monotonic", lambda: start + seconds)
        before = len(vendor.seen)
        assert await _ask(vendor) == _ANSWER
        return len(vendor.seen) - before

    assert await _requests_after(0) == 3
    # Asking does not make the hour longer.
    assert await _requests_after(3000) == 1
    # The same model still: found out again, and kept again.
    assert await _requests_after(3601) == 3
    assert await _requests_after(3602) == 1

    vendor.refuses = lambda _body: None
    assert await _requests_after(2 * 3601) == 1
    assert (vendor.seen[-1]["max_tokens"], vendor.seen[-1]["temperature"]) == (2048, 0.3)


_UNKNOWN = _error("Unrecognized request argument supplied: max_completion_tokens")
_TOO_LONG = _error(
    "This model's maximum context length is 200000 tokens. However, your messages resulted in "
    "200001 tokens.",
    "messages",
    "context_length_exceeded",
)


@pytest.mark.parametrize("takes_a_temperature", [True, False])
async def test_a_deployment_that_got_an_older_model_answers_at_once(
    vendor: _Vendor, takes_a_temperature: bool
) -> None:
    """What the last model refused, this one wants, and it does not know the other name."""
    await _ask(vendor)

    def _older(body: dict[str, Any]) -> dict[str, Any] | None:
        if "max_completion_tokens" in body:
            return _UNKNOWN
        if takes_a_temperature or "temperature" not in body:
            return None
        return _error("`temperature` is deprecated for this model.")

    vendor.refuses = _older
    for requests in (2 if takes_a_temperature else 3, 1, 1):
        vendor.seen.clear()
        assert await _ask(vendor) == _ANSWER
        assert len(vendor.seen) == requests
        assert vendor.seen[-1]["max_tokens"] == 2048
        assert vendor.seen[-1].get("temperature") == (0.3 if takes_a_temperature else None)


async def test_a_deployment_that_got_a_model_with_another_refusal_answers_at_once(
    vendor: _Vendor,
) -> None:
    """It names the temperature first, and then the name of the limit that the
    last model wanted."""
    vendor.refuses = lambda body: _as_openai({**body, "temperature": 1})
    assert await _ask(vendor) == _ANSWER
    assert vendor.seen[-1]["temperature"] == 0.3

    def _other(body: dict[str, Any]) -> dict[str, Any] | None:
        if "temperature" in body:
            return _error("`temperature` is deprecated for this model.")
        return _UNKNOWN if "max_completion_tokens" in body else None

    vendor.refuses = _other
    for requests in (4, 1, 1):
        vendor.seen.clear()
        assert await _ask(vendor) == _ANSWER
        assert len(vendor.seen) == requests
        assert vendor.seen[-1]["max_tokens"] == 2048
        assert "temperature" not in vendor.seen[-1]


@pytest.mark.parametrize(("options", "requests"), [({}, 3), ({"extra_body": {"top_p": 0.9}}, 4)])
async def test_a_400_for_another_reason_is_told_and_what_is_known_stays(
    vendor: _Vendor, options: dict[str, Any], requests: int
) -> None:
    """It is the same model. The question is too long, however it is asked."""
    await _ask(vendor, options=options)
    asked = vendor.seen[-1]
    vendor.refuses = lambda body: _as_openai(body) or _TOO_LONG
    vendor.seen.clear()

    with pytest.raises(BadRequestError) as told:
        await _ask(vendor, options=options)

    assert _TOO_LONG["message"] in str(told.value)
    assert len(vendor.seen) == requests
    # No question goes out twice.
    assert [body for body in vendor.seen if body == asked] == [asked]

    vendor.refuses = _as_openai
    vendor.seen.clear()
    assert await _ask(vendor, options=options) == _ANSWER
    assert len(vendor.seen) == 1


async def test_no_question_takes_more_than_four_requests(vendor: _Vendor) -> None:
    """One, and one more for each field, whatever the server says."""
    await _ask(vendor)
    vendor.seen.clear()
    refused = iter(("top_p", "temperature", "max_tokens"))

    def _refuses(_body: dict[str, Any]) -> dict[str, Any]:
        if len(vendor.seen) == 1:
            return _TOO_LONG
        field = next(refused, "seed")
        return _error(f"Unsupported parameter: '{field}'", field, "unsupported_parameter")

    vendor.refuses = _refuses

    with pytest.raises(BadRequestError) as told:
        await _ask(vendor, options={"extra_body": {"top_p": 0.9}})

    assert _TOO_LONG["message"] in str(told.value)
    assert len(vendor.seen) == 4


async def test_the_chat_is_answered_by_a_reasoning_model(
    db_session: AsyncSession, vendor: _Vendor
) -> None:
    tag = uuid.uuid4().hex[:6]
    user = User(
        username=f"a-{tag}",
        email=f"{tag}@example.com",
        display_name="Admin",
        hashed_password="x",
        is_superadmin=True,
    )
    provider = _provider(vendor, name=f"p-{tag}", default_model=_REASONING, is_enabled=True)
    db_session.add_all([user, provider])
    await db_session.commit()
    orchestrator = ChatOrchestrator(db_session, user)
    session = await orchestrator.get_or_create_session(
        session_id=None, provider=provider, model=_REASONING
    )

    events = [e async for e in orchestrator.stream_turn(session=session, user_text="How many?")]

    assert [e.data for e in events if e.kind == "error"] == []
    assert "".join(e.data["delta"] for e in events if e.kind == "content") == _ANSWER
    assert events[-1].kind == "done"
