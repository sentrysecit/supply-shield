"""Rate limit por proyecto autenticado con ventana fija (D1-4, ADR 0017).

La clave es ``ratelimit:<proyecto>:<índice de ventana>``: nunca lleva el token. El
contador vive en memoria (por proceso, valor por defecto) o en Redis (compartido entre
réplicas). Si el almacén falla o no responde en ``timeout_seconds``, ``fail_open`` decide
entre dejar pasar o responder 503.
"""

import asyncio
import math
import time
from collections.abc import Callable
from typing import Protocol, runtime_checkable

import redis.asyncio as redis
import structlog
from redis.exceptions import RedisError

_logger = structlog.get_logger(__name__)

WINDOW_SECONDS = 60
# Por encima de este tamaño, el almacén en memoria purga las ventanas ya vencidas.
_MEMORY_PURGE_THRESHOLD = 1024

Clock = Callable[[], float]


class RateLimitUnavailableError(RuntimeError):
    """El almacén del contador no respondió y el limitador está en modo fail-closed."""


@runtime_checkable
class CounterStore(Protocol):
    """Contador atómico con caducidad."""

    async def increment(self, key: str, ttl_seconds: int) -> int:
        """Suma uno a ``key`` y devuelve el valor; la clave caduca a los ``ttl_seconds``."""
        ...


class MemoryCounterStore:
    """Contadores en memoria del proceso; sin ``await`` interno, así que es atómico."""

    def __init__(self, clock: Clock = time.monotonic) -> None:
        self._clock = clock
        self._counters: dict[str, tuple[int, float]] = {}

    async def increment(self, key: str, ttl_seconds: int) -> int:
        """Suma uno a ``key``; si su ventana venció, empieza de nuevo en 1."""
        now = self._clock()
        if len(self._counters) > _MEMORY_PURGE_THRESHOLD:
            self._counters = {k: v for k, v in self._counters.items() if v[1] > now}
        count, expires_at = self._counters.get(key, (0, 0.0))
        if expires_at <= now:
            count, expires_at = 0, now + ttl_seconds
        self._counters[key] = (count + 1, expires_at)
        return count + 1


class RedisCounterStore:
    """Contadores en Redis con ``INCR`` + ``EXPIRE … NX``.

    El TTL se pide en cada llamada (``NX`` no toca uno ya puesto): si un proceso muere
    entre los dos comandos, la siguiente petición le pone TTL y la clave no queda viva
    para siempre.
    """

    def __init__(self, client: redis.Redis) -> None:
        self._client = client

    async def increment(self, key: str, ttl_seconds: int) -> int:
        """Suma uno a ``key`` en Redis y se asegura de que tenga TTL."""
        count = int(await self._client.incr(key))
        await self._client.expire(key, ttl_seconds, nx=True)
        return count


class RateLimiter:
    """Cuenta las peticiones de cada proyecto por ventana fija de 60 s."""

    def __init__(
        self,
        store: CounterStore,
        *,
        limit: int,
        fail_open: bool = True,
        timeout_seconds: float = 0.25,
        clock: Clock = time.time,
    ) -> None:
        if limit < 1:
            msg = "limit must be a positive number of requests"
            raise ValueError(msg)
        self.store = store
        self.limit = limit
        self._fail_open = fail_open
        self._timeout_seconds = timeout_seconds
        self._clock = clock

    async def check(self, project: str) -> int | None:
        """Cuenta una petición de ``project``.

        Devuelve ``None`` si cabe en la ventana, o los segundos (1-60) que faltan para
        la siguiente. Lanza :class:`RateLimitUnavailableError` si el almacén falla en
        modo fail-closed.
        """
        now = self._clock()
        window = int(now // WINDOW_SECONDS)
        # shortcut: sin circuit breaker, con Redis caído cada petición espera hasta
        # ``timeout_seconds``; añadir uno si esa latencia se nota en producción.
        try:
            async with asyncio.timeout(self._timeout_seconds):
                count = await self.store.increment(f"ratelimit:{project}:{window}", WINDOW_SECONDS)
        except (RedisError, OSError, TimeoutError) as error:
            _logger.warning(
                "rate_limit.store_unavailable",
                project=project,
                error=type(error).__name__,
                fail_open=self._fail_open,
            )
            if self._fail_open:
                return None
            raise RateLimitUnavailableError from error
        if count <= self.limit:
            return None
        return max(1, math.ceil((window + 1) * WINDOW_SECONDS - now))
