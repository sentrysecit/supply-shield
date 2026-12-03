"""Duración máxima absoluta de una descarga upstream (D1-4, S74).

Un upstream que gotea un byte cada pocos segundos nunca dispara el timeout de lectura
(que se mide por chunk). ``download_max_seconds`` corta la descarga entera; el cliente
recibe un cuerpo incompleto que rechaza, igual que con un hash que no coincide.
"""

import asyncio
import time
from collections.abc import AsyncIterator
from hashlib import sha256

import httpx
import pytest
import respx
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route
from starlette.types import Message, Scope

from supply_shield.api.limits import RequestLimitsMiddleware, ResponseStalledError
from supply_shield.config import Settings
from supply_shield.proxy.download import (
    UpstreamTooLargeError,
    open_upstream_download,
    verified_response,
)
from supply_shield.proxy.upstream import UpstreamRequestError

_URL = "https://files.pythonhosted.org/packages/ab/cd/x-1.0-py3-none-any.whl"
_CHUNK = b"x"


class _DrippingStream(httpx.AsyncByteStream):
    """Cuerpo que entrega un byte cada ``interval`` segundos, ``count`` veces."""

    def __init__(self, interval: float, count: int) -> None:
        self._interval = interval
        self._count = count

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for _ in range(self._count):
            await asyncio.sleep(self._interval)
            yield _CHUNK


def _settings(max_seconds: float) -> Settings:
    return Settings.model_validate(
        {"_env_file": None, "upstream_max_retries": 0, "download_max_seconds": max_seconds}
    )


async def _drain(stream: AsyncIterator[bytes]) -> bytes:
    return b"".join([chunk async for chunk in stream])


@respx.mock
async def test_dripping_upstream_is_cut_at_the_deadline() -> None:
    respx.get(_URL).mock(return_value=httpx.Response(200, stream=_DrippingStream(0.05, 100)))
    async with httpx.AsyncClient() as client:
        download = await open_upstream_download(client, _URL, None, _settings(0.2), "sha256")
        started = time.perf_counter()
        with pytest.raises(UpstreamRequestError, match="exceeded"):
            await _drain(download.iter_verified())
        await download.aclose()
    assert time.perf_counter() - started < 1.0


@respx.mock
async def test_download_within_the_deadline_is_intact() -> None:
    body = _CHUNK * 4
    respx.get(_URL).mock(return_value=httpx.Response(200, stream=_DrippingStream(0.01, 4)))
    async with httpx.AsyncClient() as client:
        download = await open_upstream_download(
            client, _URL, sha256(body).hexdigest(), _settings(5.0), "sha256"
        )
        assert await _drain(download.iter_verified()) == body
        await download.aclose()


def test_default_deadline_allows_large_artifacts() -> None:
    settings = Settings(_env_file=None)
    assert settings.download_max_seconds == 3600


@respx.mock
async def test_stalled_client_releases_the_upstream_connection() -> None:  # auditoría A-2
    respx.get(_URL).mock(return_value=httpx.Response(200, stream=_DrippingStream(0, 1000)))
    async with httpx.AsyncClient() as client:
        download = await open_upstream_download(client, _URL, None, _settings(3600), "sha256")
        wrapped = RequestLimitsMiddleware(
            verified_response(download),
            max_request_bytes=1,
            timeout_seconds=10,
            write_timeout_seconds=0.05,
        )
        bodies = 0

        async def stalling_send(message: Message) -> None:
            nonlocal bodies
            if message["type"] == "http.response.body":
                bodies += 1
                if bodies >= 2:
                    await asyncio.Event().wait()

        async def receive() -> Message:
            await asyncio.Event().wait()
            return {"type": "http.disconnect"}

        scope: Scope = {"type": "http", "asgi": {"spec_version": "2.4"}, "method": "GET"}
        with pytest.raises(ResponseStalledError):
            await wrapped(scope, receive, stalling_send)
        assert download._response.is_closed


class _BrokenCloseStream(httpx.AsyncByteStream):
    """Cuerpo que se lee bien pero cuyo cierre falla."""

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for _ in range(10):
            yield _CHUNK

    async def aclose(self) -> None:
        msg = "connection pool broken"
        raise RuntimeError(msg)


@respx.mock
async def test_failed_cleanup_does_not_hide_the_abort_reason() -> None:
    respx.get(_URL).mock(return_value=httpx.Response(200, stream=_BrokenCloseStream()))
    settings = Settings.model_validate(
        {"_env_file": None, "upstream_max_retries": 0, "upstream_max_response_bytes": 2}
    )
    async with httpx.AsyncClient() as client:
        download = await open_upstream_download(client, _URL, None, settings, "sha256")
        with pytest.raises(UpstreamTooLargeError):
            await _drain(download.iter_verified())
        await download.aclose()  # cerrar dos veces tampoco lanza


@respx.mock
async def test_response_deadline_mid_stream_closes_upstream_without_a_500() -> None:
    """Vencido ``response_max_seconds`` con la respuesta empezada, el stream se corta.

    Con la pila completa de Starlette (``ServerErrorMiddleware`` por fuera), el error
    no se convierte en un segundo ``http.response.start`` con 500: el cliente ve un
    cuerpo incompleto y la conexión upstream queda cerrada.
    """
    respx.get(_URL).mock(return_value=httpx.Response(200, stream=_DrippingStream(0.01, 1000)))
    async with httpx.AsyncClient() as client:
        download = await open_upstream_download(client, _URL, None, _settings(3600), "sha256")

        async def artifact(_: Request) -> Response:
            return verified_response(download)

        app = Starlette(
            routes=[Route("/", artifact)],
            middleware=[
                Middleware(
                    RequestLimitsMiddleware,
                    max_request_bytes=1,
                    timeout_seconds=10,
                    write_timeout_seconds=10,
                    response_max_seconds=0.1,
                )
            ],
        )
        sent: list[Message] = []

        async def send(message: Message) -> None:
            sent.append(message)

        async def receive() -> Message:
            await asyncio.Event().wait()
            return {"type": "http.disconnect"}

        scope: Scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "root_path": "",
            "headers": [],
            "server": ("test", 80),
        }
        with pytest.raises(TimeoutError):
            await app(scope, receive, send)
    starts = [m for m in sent if m["type"] == "http.response.start"]
    assert [m["status"] for m in starts] == [200]
    assert not any(m.get("more_body") is False for m in sent)  # el cuerpo nunca se cierra
    assert download._response.is_closed
