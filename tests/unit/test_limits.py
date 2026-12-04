"""Límites de tamaño y de tiempo de cada petición (D1-4, S21-S24, S26-S29).

Se prueba el middleware sobre una app ASGI mínima, para controlar exactamente cuándo
se envía cada parte de la respuesta, y una vez sobre la app completa.
"""

import asyncio
from collections.abc import AsyncIterator

import httpx
import pytest
from prometheus_client import REGISTRY
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route
from starlette.types import Message, Receive, Scope, Send

from supply_shield.api.limits import RequestLimitsMiddleware, ResponseStalledError
from supply_shield.config import Settings
from supply_shield.main import create_app

_MAX_BYTES = 1024
_TIMEOUT = 0.05


def _rejections(reason: str) -> float:
    value = REGISTRY.get_sample_value("supply_shield_rejected_requests_total", {"reason": reason})
    return 0.0 if value is None else value


async def _echo(request: Request) -> Response:
    body = await request.body()
    return JSONResponse({"received": len(body)})


async def _slow(_: Request) -> Response:
    await asyncio.sleep(_TIMEOUT * 4)
    return JSONResponse({"late": True})


async def _fast(_: Request) -> Response:
    return JSONResponse({"ok": True})


async def _slow_stream(_: Request) -> Response:
    async def chunks() -> AsyncIterator[bytes]:
        for index in range(4):
            await asyncio.sleep(_TIMEOUT)
            yield bytes([index]) * 10

    return StreamingResponse(chunks(), media_type="application/octet-stream")


def _client() -> httpx.AsyncClient:
    app = Starlette(
        routes=[
            Route("/echo", _echo, methods=["POST"]),
            Route("/slow", _slow),
            Route("/fast", _fast),
            Route("/stream", _slow_stream),
        ]
    )
    wrapped = RequestLimitsMiddleware(app, max_request_bytes=_MAX_BYTES, timeout_seconds=_TIMEOUT)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=wrapped), base_url="http://test")


# --- tamaño ------------------------------------------------------------------


async def test_body_within_the_limit_is_processed() -> None:  # S21
    async with _client() as client:
        response = await client.post("/echo", content=b"x" * _MAX_BYTES)
    assert response.status_code == 200
    assert response.json() == {"received": _MAX_BYTES}


async def test_declared_length_over_the_limit_is_413() -> None:  # S22
    before = _rejections("too_large")
    async with _client() as client:
        response = await client.post("/echo", content=b"x" * (_MAX_BYTES + 1))
    assert response.status_code == 413
    assert response.json() == {"error": "request body too large"}  # S93: sin eco
    assert _rejections("too_large") == before + 1


async def test_chunked_body_over_the_limit_is_413() -> None:  # S23
    async def body() -> AsyncIterator[bytes]:
        for _ in range(4):
            yield b"x" * (_MAX_BYTES // 2)

    async with _client() as client:
        response = await client.post("/echo", content=body())
    assert response.status_code == 413


@pytest.mark.parametrize("length", ["abc", "-1", "1e3", ""])
async def test_malformed_content_length_is_400(length: str) -> None:  # S24
    async with _client() as client:
        response = await client.post("/echo", content=b"x", headers={"Content-Length": length})
    assert response.status_code == 400
    assert response.json() == {"error": "invalid content-length"}


# --- S79: cabeceras de longitud ambiguas (request smuggling) --------------------------


async def _call_raw(headers: list[tuple[bytes, bytes]], body: bytes) -> int:
    """Llama al middleware con un scope crudo y devuelve el status enviado."""
    app = Starlette(routes=[Route("/echo", _echo, methods=["POST"])])
    wrapped = RequestLimitsMiddleware(app, max_request_bytes=_MAX_BYTES, timeout_seconds=1.0)
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/echo",
        "raw_path": b"/echo",
        "query_string": b"",
        "root_path": "",
        "headers": headers,
        "client": ("127.0.0.1", 1),
        "server": ("test", 80),
    }
    messages: list[Message] = [{"type": "http.request", "body": body, "more_body": False}]
    sent: list[Message] = []

    async def receive() -> Message:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    await wrapped(scope, receive, send)
    return int(next(m["status"] for m in sent if m["type"] == "http.response.start"))


@pytest.mark.parametrize(
    "headers",
    [
        [(b"content-length", b"1"), (b"content-length", b"5")],
        [(b"content-length", b"5"), (b"transfer-encoding", b"chunked")],
        [(b"content-length", b"5, 5")],
        [(b"content-length", b"5"), (b"content-length", b"5")],  # duplicada aunque igual
        [(b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")],  # mayúsculas
        [(b"transfer-encoding", b"identity"), (b"content-length", b"5")],  # TE atípico
        [
            (b"transfer-encoding", b"chunked"),
            (b"transfer-encoding", b"chunked"),
            (b"content-length", b"5"),
        ],
        [(b"content-length", b" 5")],
        [(b"content-length", b"+5")],
        [(b"content-length", "\u0665".encode())],  # dígito no ASCII
    ],
)
async def test_ambiguous_length_headers_are_400(headers: list[tuple[bytes, bytes]]) -> None:
    assert await _call_raw(headers, b"xxxxx") == 400


async def test_single_content_length_is_accepted() -> None:
    assert await _call_raw([(b"content-length", b"5")], b"xxxxx") == 200


# --- tiempo ------------------------------------------------------------------


async def test_fast_route_is_served() -> None:  # S26
    async with _client() as client:
        response = await client.get("/fast")
    assert response.status_code == 200


async def test_route_that_does_not_answer_in_time_is_504() -> None:  # S27
    before = _rejections("timeout")
    async with _client() as client:
        response = await client.get("/slow")
    assert response.status_code == 504
    assert response.json() == {"error": "request timed out"}  # S93: sin eco
    assert _rejections("timeout") == before + 1


async def test_started_stream_is_not_cut_by_the_total_timeout() -> None:  # S28
    async with _client() as client:
        response = await client.get("/stream")
    assert response.status_code == 200
    assert response.content == b"".join(bytes([index]) * 10 for index in range(4))


async def test_client_that_never_finishes_its_body_is_cut() -> None:  # S29 (slowloris)
    async def body() -> AsyncIterator[bytes]:
        yield b"x"
        await asyncio.sleep(_TIMEOUT * 4)
        yield b"x"

    async with _client() as client:
        response = await client.post("/echo", content=body())
    assert response.status_code == 504


async def test_non_http_scopes_pass_through() -> None:
    seen: list[str] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        seen.append(str(scope["type"]))

    async def receive() -> Message:
        return {"type": "lifespan.startup"}

    async def send(message: Message) -> None:
        return None

    wrapped = RequestLimitsMiddleware(app, max_request_bytes=1, timeout_seconds=_TIMEOUT)
    await wrapped({"type": "lifespan"}, receive, send)
    assert seen == ["lifespan"]


# --- cliente que deja de leer (auditoría A-2) ----------------------------------


def _stream_scope() -> Scope:
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "method": "GET",
        "path": "/",
        "headers": [],
    }


async def _receive_nothing() -> Message:
    await asyncio.Event().wait()
    return {"type": "http.disconnect"}


async def _stream_app(scope: Scope, receive: Receive, send: Send) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(100):
            yield b"x"

    await StreamingResponse(chunks())(scope, receive, send)


def _stalling_send(stall_at: int) -> Send:
    """``send`` de un cliente que deja de leer en el body número ``stall_at``."""
    bodies = 0

    async def send(message: Message) -> None:
        nonlocal bodies
        if message["type"] == "http.response.body":
            bodies += 1
            if bodies >= stall_at:
                await asyncio.Event().wait()

    return send


async def test_client_that_stops_reading_is_cut_by_the_write_timeout() -> None:
    wrapped = RequestLimitsMiddleware(
        _stream_app, max_request_bytes=1, timeout_seconds=10, write_timeout_seconds=_TIMEOUT
    )
    before = _rejections("timeout")
    started = asyncio.get_running_loop().time()
    with pytest.raises(ResponseStalledError):
        await wrapped(_stream_scope(), _receive_nothing, _stalling_send(2))
    assert asyncio.get_running_loop().time() - started < 1
    assert _rejections("timeout") == before + 1


async def test_started_response_is_cut_at_the_response_deadline() -> None:
    async def trickle(scope: Scope, receive: Receive, send: Send) -> None:
        async def chunks() -> AsyncIterator[bytes]:
            while True:
                await asyncio.sleep(_TIMEOUT / 5)
                yield b"x"

        await StreamingResponse(chunks())(scope, receive, send)

    wrapped = RequestLimitsMiddleware(
        trickle,
        max_request_bytes=1,
        timeout_seconds=10,
        write_timeout_seconds=10,
        response_max_seconds=_TIMEOUT * 2,
    )
    started = asyncio.get_running_loop().time()
    with pytest.raises(TimeoutError):
        await wrapped(_stream_scope(), _receive_nothing, _stalling_send(10_000))
    assert asyncio.get_running_loop().time() - started < 1


# --- app completa ------------------------------------------------------------


async def test_full_app_rejects_an_oversized_scan_before_auth() -> None:
    app = create_app(Settings(_env_file=None, max_request_bytes=_MAX_BYTES))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/scan", content=b"x" * (_MAX_BYTES + 1))
    assert response.status_code == 413
