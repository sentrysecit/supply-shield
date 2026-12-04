"""Rate limit por proyecto autenticado (D1-4, S30-S38).

Ventana fija: la clave lleva el proyecto y el índice de la ventana. Las pruebas usan
el almacén en memoria con un reloj controlado; Redis se simula con ``AsyncMock``.
"""

import asyncio
from collections.abc import AsyncIterator
from typing import Annotated
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import Depends, FastAPI, HTTPException
from prometheus_client import REGISTRY

from supply_shield.api.auth import get_request_context
from supply_shield.api.rate_limit import (
    CounterStore,
    MemoryCounterStore,
    RateLimiter,
    RateLimitUnavailableError,
    RedisCounterStore,
)
from supply_shield.config import Settings
from supply_shield.core.request_context import RequestContext
from supply_shield.main import create_app

_LIMIT = 3
_TOKEN_A = "token-project-a"  # noqa: S105 - token de prueba
_TOKEN_A2 = "second-token-project-a"  # noqa: S105 - token de prueba
_TOKEN_B = "token-project-b"  # noqa: S105 - token de prueba
_TOKENS = {_TOKEN_A: "project-a", _TOKEN_A2: "project-a", _TOKEN_B: "project-b"}


class _Clock:
    """Reloj que solo avanza cuando la prueba lo pide."""

    def __init__(self, now: float = 1_000_040.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class _TokenStore:
    async def verify(self, token: str) -> str | None:
        return _TOKENS.get(token)


class _RecordingStore:
    """Almacén que guarda las claves que recibe, para revisar qué se persiste."""

    def __init__(self) -> None:
        self.keys: list[str] = []
        self._inner = MemoryCounterStore()

    async def increment(self, key: str, ttl_seconds: int) -> int:
        self.keys.append(key)
        return await self._inner.increment(key, ttl_seconds)


class _BrokenStore:
    async def increment(self, key: str, ttl_seconds: int) -> int:
        raise ConnectionError("redis is down")


def _rejections(reason: str) -> float:
    value = REGISTRY.get_sample_value("supply_shield_rejected_requests_total", {"reason": reason})
    return 0.0 if value is None else value


def _app(limiter: RateLimiter | None) -> FastAPI:
    app = FastAPI()
    app.state.token_store = _TokenStore()
    if limiter is not None:
        app.state.rate_limiter = limiter

    @app.get("/ping")
    async def ping(
        context: Annotated[RequestContext, Depends(get_request_context)],
    ) -> dict[str, str]:
        return {"project": context.project}

    @app.get("/bad")
    async def bad(
        context: Annotated[RequestContext, Depends(get_request_context)],
    ) -> dict[str, str]:
        raise HTTPException(status_code=400, detail="invalid package name")

    return app


@pytest.fixture
async def limited() -> AsyncIterator[httpx.AsyncClient]:
    """Cliente contra una app con límite ``_LIMIT`` por minuto y reloj fijo."""
    limiter = RateLimiter(MemoryCounterStore(), limit=_LIMIT, clock=_Clock())
    transport = httpx.ASGITransport(app=_app(limiter))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# --- RateLimiter --------------------------------------------------------------


async def test_requests_up_to_the_limit_are_allowed() -> None:  # S30
    limiter = RateLimiter(MemoryCounterStore(), limit=_LIMIT, clock=_Clock())
    assert [await limiter.check("p") for _ in range(_LIMIT)] == [None] * _LIMIT


async def test_request_over_the_limit_gets_the_seconds_left_in_the_window() -> None:  # S31
    clock = _Clock(now=1_000_040.0)  # 20 s dentro de una ventana de 60 s
    limiter = RateLimiter(MemoryCounterStore(), limit=_LIMIT, clock=clock)
    for _ in range(_LIMIT):
        await limiter.check("p")
    assert await limiter.check("p") == 40


async def test_a_new_window_resets_the_counter() -> None:  # S33
    clock = _Clock()
    limiter = RateLimiter(MemoryCounterStore(), limit=_LIMIT, clock=clock)
    for _ in range(_LIMIT + 1):
        await limiter.check("p")
    clock.now += 60
    assert await limiter.check("p") is None


async def test_store_down_fails_open_when_configured() -> None:
    limiter = RateLimiter(_BrokenStore(), limit=_LIMIT, fail_open=True)  # S36
    assert await limiter.check("p") is None


async def test_store_down_fails_closed_when_configured() -> None:  # S36
    limiter = RateLimiter(_BrokenStore(), limit=_LIMIT, fail_open=False)
    with pytest.raises(RateLimitUnavailableError):
        await limiter.check("p")


def test_limiter_rejects_a_non_positive_limit() -> None:
    with pytest.raises(ValueError, match="limit"):
        RateLimiter(MemoryCounterStore(), limit=0)


async def test_memory_store_forgets_expired_windows() -> None:
    clock = _Clock()
    store = MemoryCounterStore(clock=clock)
    assert await store.increment("k", 60) == 1
    assert await store.increment("k", 60) == 2
    clock.now += 61
    assert await store.increment("k", 60) == 1


def test_stores_satisfy_the_protocol() -> None:
    assert isinstance(MemoryCounterStore(), CounterStore)
    assert isinstance(RedisCounterStore(AsyncMock()), CounterStore)


async def test_redis_store_always_ensures_a_ttl() -> None:
    """S80: el TTL se pide en cada llamada (``NX``), no solo en la primera.

    Si el proceso muere entre ``INCR`` y ``EXPIRE``, la siguiente petición le pone
    TTL a la clave: el proyecto nunca queda bloqueado para siempre.
    """
    client = AsyncMock()
    client.incr.side_effect = [1, 2]
    store = RedisCounterStore(client)
    assert await store.increment("k", 60) == 1
    assert await store.increment("k", 60) == 2
    assert client.expire.await_args_list == [
        (("k", 60), {"nx": True}),
        (("k", 60), {"nx": True}),
    ]


async def test_a_failed_expire_does_not_block_the_project_forever() -> None:  # S80
    client = AsyncMock()
    client.incr.side_effect = [1, 2]
    client.expire.side_effect = [ConnectionError("died between INCR and EXPIRE"), True]
    limiter = RateLimiter(RedisCounterStore(client), limit=_LIMIT, fail_open=True)
    assert await limiter.check("p") is None
    assert await limiter.check("p") is None
    assert client.expire.await_count == 2


@pytest.mark.parametrize("offset", [0.0, 0.001, 30.0, 59.0, 59.999])
async def test_retry_after_is_always_at_least_one_second(offset: float) -> None:  # S81
    clock = _Clock(now=1_000_020.0 + offset)  # 1_000_020 es múltiplo de 60
    limiter = RateLimiter(MemoryCounterStore(), limit=1, clock=clock)
    await limiter.check("p")
    retry = await limiter.check("p")
    assert retry is not None
    assert 1 <= retry <= 60
    assert isinstance(retry, int)


# --- integración con la autenticación -----------------------------------------


async def test_over_limit_is_429_with_retry_after(limited: httpx.AsyncClient) -> None:  # S31
    before = _rejections("rate_limited")
    for _ in range(_LIMIT):
        assert (await limited.get("/ping", headers=_auth(_TOKEN_A))).status_code == 200
    response = await limited.get("/ping", headers=_auth(_TOKEN_A))
    assert response.status_code == 429
    assert int(response.headers["retry-after"]) > 0
    assert _rejections("rate_limited") == before + 1


async def test_other_project_is_not_affected(limited: httpx.AsyncClient) -> None:  # S32
    for _ in range(_LIMIT + 1):
        await limited.get("/ping", headers=_auth(_TOKEN_A))
    response = await limited.get("/ping", headers=_auth(_TOKEN_B))
    assert response.status_code == 200


async def test_tokens_of_the_same_project_share_the_quota(
    limited: httpx.AsyncClient,
) -> None:  # S34
    for _ in range(_LIMIT):
        await limited.get("/ping", headers=_auth(_TOKEN_A))
    response = await limited.get("/ping", headers=_auth(_TOKEN_A2))
    assert response.status_code == 429


async def test_missing_token_is_401_and_does_not_use_quota(
    limited: httpx.AsyncClient,
) -> None:  # S35
    for _ in range(_LIMIT * 2):
        assert (await limited.get("/ping")).status_code == 401
    assert (await limited.get("/ping", headers=_auth(_TOKEN_A))).status_code == 200


async def test_rejected_requests_also_use_quota(limited: httpx.AsyncClient) -> None:  # S83
    """Matriz de orden: sin token -> 401 sin cuota; con token -> la cuota se cuenta
    antes de validar, así que un 400 también la consume (evita el flood gratis)."""
    for _ in range(_LIMIT):
        assert (await limited.get("/bad", headers=_auth(_TOKEN_A))).status_code == 400
    assert (await limited.get("/ping", headers=_auth(_TOKEN_A))).status_code == 429


async def test_store_down_fail_closed_is_503() -> None:  # S36
    limiter = RateLimiter(_BrokenStore(), limit=_LIMIT, fail_open=False)
    transport = httpx.ASGITransport(app=_app(limiter))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/ping", headers=_auth(_TOKEN_A))
    assert response.status_code == 503


async def test_concurrent_requests_never_exceed_the_limit(
    limited: httpx.AsyncClient,
) -> None:  # S37
    responses = await asyncio.gather(
        *(limited.get("/ping", headers=_auth(_TOKEN_A)) for _ in range(_LIMIT * 4))
    )
    assert sum(response.status_code == 200 for response in responses) == _LIMIT


async def test_token_is_never_a_key_or_logged(capfd: pytest.CaptureFixture[str]) -> None:  # S38
    store = _RecordingStore()
    limiter = RateLimiter(store, limit=1, clock=_Clock())
    transport = httpx.ASGITransport(app=_app(limiter))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        await client.get("/ping", headers=_auth(_TOKEN_A))
        await client.get("/ping", headers=_auth(_TOKEN_A))
    assert store.keys
    assert all(_TOKEN_A not in key and "project-a" in key for key in store.keys)
    captured = capfd.readouterr()
    assert _TOKEN_A not in captured.out + captured.err


async def test_without_a_limiter_requests_are_not_limited() -> None:
    transport = httpx.ASGITransport(app=_app(None))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for _ in range(_LIMIT * 2):
            assert (await client.get("/ping", headers=_auth(_TOKEN_A))).status_code == 200


# --- cableado en la app --------------------------------------------------------


def test_app_uses_the_memory_store_by_default() -> None:
    app = create_app(Settings(_env_file=None, rate_limit_per_minute=7))
    limiter = app.state.rate_limiter
    assert isinstance(limiter, RateLimiter)
    assert limiter.limit == 7
    assert isinstance(limiter.store, MemoryCounterStore)


def test_app_uses_redis_when_configured() -> None:
    app = create_app(Settings(_env_file=None, rate_limit_backend="redis"))
    assert isinstance(app.state.rate_limiter.store, RedisCounterStore)


# --- almacén que no responde (auditoría A-1) -----------------------------------


class _HangingStore:
    """Redis en un agujero negro: la llamada nunca vuelve ni falla."""

    async def increment(self, key: str, ttl_seconds: int) -> int:
        await asyncio.Event().wait()
        return 0


async def test_hanging_store_fails_open_within_its_timeout() -> None:
    limiter = RateLimiter(_HangingStore(), limit=_LIMIT, fail_open=True, timeout_seconds=0.05)
    async with asyncio.timeout(1):
        assert await limiter.check("p") is None


async def test_hanging_store_fails_closed_with_503() -> None:
    limiter = RateLimiter(_HangingStore(), limit=_LIMIT, fail_open=False, timeout_seconds=0.05)
    transport = httpx.ASGITransport(app=_app(limiter))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        async with asyncio.timeout(1):
            response = await client.get("/ping", headers=_auth(_TOKEN_A))
    assert response.status_code == 503
