"""Contrato del almacén de rate limit contra un Redis real (D1-4, S86).

No es una prueba de carga: comprueba que ``RedisCounterStore`` se comporta como el
fake en memoria de las pruebas unitarias (contador, TTL y reinicio). Usa el Redis de
``SUPPLY_SHIELD_REDIS_URL`` (``make up``); si no responde, la prueba se salta.
"""

import uuid
from collections.abc import AsyncIterator

import pytest
import redis.asyncio as redis

from supply_shield.api.rate_limit import RateLimiter, RedisCounterStore
from supply_shield.config import Settings

pytestmark = pytest.mark.integration


@pytest.fixture
async def client() -> AsyncIterator[redis.Redis]:
    """Cliente Redis real, o ``skip`` si el servicio no está levantado."""
    connection = redis.Redis.from_url(Settings().redis_url, decode_responses=True)
    try:
        await connection.ping()
    except (redis.ConnectionError, OSError):
        await connection.aclose()
        pytest.skip("Redis no está disponible")
    yield connection
    await connection.aclose()


async def test_increment_counts_and_sets_a_ttl(client: redis.Redis) -> None:
    key = f"supply-shield:test:{uuid.uuid4()}"
    store = RedisCounterStore(client)
    assert await store.increment(key, 60) == 1
    assert await store.increment(key, 60) == 2
    ttl = await client.ttl(key)
    assert 0 < ttl <= 60
    await client.delete(key)


async def test_a_key_left_without_ttl_gets_one_on_the_next_hit(client: redis.Redis) -> None:
    key = f"supply-shield:test:{uuid.uuid4()}"
    await client.set(key, 5)  # simula un proceso que murió entre INCR y EXPIRE
    assert await client.ttl(key) == -1
    store = RedisCounterStore(client)
    assert await store.increment(key, 60) == 6
    assert 0 < await client.ttl(key) <= 60
    await client.delete(key)


async def test_limiter_over_real_redis_blocks_after_the_limit(client: redis.Redis) -> None:
    project = f"test-{uuid.uuid4()}"
    limiter = RateLimiter(RedisCounterStore(client), limit=2)
    assert await limiter.check(project) is None
    assert await limiter.check(project) is None
    retry = await limiter.check(project)
    assert retry is not None
    assert retry >= 1
