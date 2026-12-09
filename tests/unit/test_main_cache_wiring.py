"""Cableado de la caché de decisiones y el almacén de artefactos en la app."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
import redis.asyncio as redis

from supply_shield.cache import MemoryCache
from supply_shield.cache.artifacts import ArtifactStore
from supply_shield.cache.observed import ObservedCache
from supply_shield.cache.protocol import CacheKind
from supply_shield.cache.redis import CacheInvalidationError, RedisCache
from supply_shield.config import Settings
from supply_shield.core import Ecosystem
from supply_shield.core.package_ref import PackageRef
from supply_shield.main import create_app

_PACKAGE = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.21")


def _make_client() -> Any:
    client = AsyncMock()
    client.get = AsyncMock(return_value=None)
    client.setex = AsyncMock()
    client.sadd = AsyncMock()
    client.expire = AsyncMock()
    client.smembers = AsyncMock(return_value=set())
    client.delete = AsyncMock(return_value=1)
    client.close = AsyncMock()
    return client


def test_default_settings_use_memory_decision_cache_and_no_artifact_store() -> None:
    app = create_app(Settings(_env_file=None))
    assert isinstance(app.state.decision_cache._inner, MemoryCache)
    assert app.state.artifact_store is None


def test_redis_backend_uses_redis_decision_cache() -> None:
    app = create_app(Settings(_env_file=None, cache_backend="redis"))
    assert isinstance(app.state.decision_cache._inner, RedisCache)


def test_artifact_store_none_when_disabled() -> None:
    app = create_app(Settings(_env_file=None))
    assert app.state.artifact_store is None


def test_artifact_store_when_enabled(tmp_path: Any) -> None:
    app = create_app(
        Settings(
            _env_file=None,
            artifact_cache_enabled=True,
            artifacts_dir=str(tmp_path),
        )
    )
    assert isinstance(app.state.artifact_store, ArtifactStore)


def test_app_starts_with_unreachable_redis_url() -> None:
    app = create_app(
        Settings(
            _env_file=None,
            cache_backend="redis",
            redis_url="redis://unreachable-host:6379/0",
        )
    )
    assert isinstance(app.state.decision_cache._inner, RedisCache)


def test_from_settings_passes_socket_timeouts() -> None:
    settings = Settings(
        _env_file=None,
        cache_backend="redis",
        cache_redis_timeout_seconds=0.5,
        redis_url="redis://localhost:6379/0",
    )
    with patch("supply_shield.cache.redis.redis.Redis.from_url") as from_url:
        from_url.return_value = _make_client()
        RedisCache.from_settings(settings)

    _, kwargs = from_url.call_args
    assert kwargs["socket_timeout"] == 0.5
    assert kwargs["socket_connect_timeout"] == 0.5


@pytest.mark.asyncio
async def test_redis_get_returns_none_when_client_raises() -> None:
    client = _make_client()
    client.get = AsyncMock(side_effect=redis.ConnectionError("down"))
    cache = RedisCache(client)

    assert await cache.get("decision:proj:npm:lodash:1.0.0") is None


@pytest.mark.asyncio
async def test_redis_set_returns_quietly_when_client_raises() -> None:
    client = _make_client()
    client.setex = AsyncMock(side_effect=redis.ConnectionError("down"))
    cache = RedisCache(client)

    await cache.set("k", "v", kind=CacheKind.DECISIONS, package=_PACKAGE)


@pytest.mark.asyncio
async def test_redis_invalidate_raises_when_client_raises() -> None:
    client = _make_client()
    client.smembers = AsyncMock(side_effect=redis.ConnectionError("down"))
    client.delete = AsyncMock(side_effect=redis.ConnectionError("down"))
    cache = RedisCache(client)

    with pytest.raises(CacheInvalidationError):
        await cache.invalidate_package(_PACKAGE)
    with pytest.raises(CacheInvalidationError):
        await cache.invalidate_advisory("GHSA-1")


@pytest.mark.asyncio
async def test_lifespan_exit_closes_redis_cache_once(tmp_path: Any) -> None:
    app = create_app(Settings(_env_file=None, cache_backend="redis"))
    inner = app.state.decision_cache._inner
    assert isinstance(inner, RedisCache)

    close_calls = 0

    async def fake_close() -> None:
        nonlocal close_calls
        close_calls += 1

    inner._client.close = fake_close
    async with app.router.lifespan_context(app):
        pass

    assert close_calls == 1


@pytest.mark.asyncio
async def test_lifespan_exit_does_not_close_memory_cache() -> None:
    app = create_app(Settings(_env_file=None))
    inner = app.state.decision_cache._inner
    assert isinstance(inner, MemoryCache)

    async with app.router.lifespan_context(app):
        pass


@pytest.mark.asyncio
async def test_observed_cache_close_delegates_to_inner() -> None:
    client = _make_client()
    inner = RedisCache(client)
    observed = ObservedCache(inner)

    await observed.close()
    client.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_observed_cache_close_is_noop_for_memory() -> None:
    inner = MemoryCache.from_settings(Settings(_env_file=None))
    observed = ObservedCache(inner)

    await observed.close()
