"""Implementación de ``Cache`` sobre Redis.

Cumple exactamente el contrato de ``cache/protocol.Cache`` sin cambiar la
semántica ni agregar parámetros obligatorios. Los valores se serializan con
JSON y cada entrada lleva un TTL según su ``CacheKind``. Las invalidaciones
por paquete y por aviso usan sets de Redis para rastrear qué claves pertenecen
a cada etiqueta.
"""

from __future__ import annotations

import contextlib
import json
from typing import cast

import redis.asyncio as redis
import structlog
from redis.exceptions import RedisError

from supply_shield.cache.keys import _PREFIX_BY_KIND
from supply_shield.cache.protocol import CacheKind
from supply_shield.config import Settings
from supply_shield.core.package_ref import PackageRef

_log = structlog.get_logger(__name__)


class CacheInvalidationError(RuntimeError):
    """Invalidación incompleta: se falla cerrado en vez de servir datos obsoletos."""


# Prefijos para los sets de rastreo de invalidación
_PACKAGE_SET_PREFIX = "supply-shield:pkg:"
_ADVISORY_SET_PREFIX = "supply-shield:adv:"


class RedisCache:
    """Caché Redis que implementa el protocolo ``Cache``.

    Cada instancia lleva su propio mapeo de TTL por ``CacheKind``, evitando
    estado compartido entre instancias.
    """

    def __init__(self, client: redis.Redis) -> None:
        self._client = client
        # TTLs por defecto razonables para cuando no se usa from_settings
        self._ttl_by_kind: dict[CacheKind, int] = {
            CacheKind.METADATA: 300,
            CacheKind.FINDINGS: 21_600,
            CacheKind.DECISIONS: 300,
        }

    @classmethod
    def from_settings(cls, settings: Settings) -> RedisCache:
        """Construye la caché con la URL de Redis configurada.

        El timeout de socket y de conexión viene de
        ``settings.cache_redis_timeout_seconds`` para que una caída de Redis no
        bloquee las instalaciones: el cliente falla rápido y la decisión se
        degrada a un fallo de caché.
        """
        timeout = settings.cache_redis_timeout_seconds
        client = redis.Redis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_timeout=timeout,
            socket_connect_timeout=timeout,
        )
        cache = cls(client)
        cache._ttl_by_kind[CacheKind.METADATA] = settings.cache_metadata_ttl_seconds
        cache._ttl_by_kind[CacheKind.FINDINGS] = settings.cache_findings_ttl_seconds
        cache._ttl_by_kind[CacheKind.DECISIONS] = settings.cache_decisions_ttl_seconds
        return cache

    def _ttl_for(self, kind: CacheKind) -> int:
        """Devuelve el TTL configurado para un tipo de dato."""
        return self._ttl_by_kind[kind]

    def _unavailable(self, operation: str, error: BaseException) -> None:
        """Registra que Redis no responde y la caché degrada a un fallo."""
        _log.warning(
            "cache.unavailable",
            operation=operation,
            reason=type(error).__name__,
        )

    async def get(self, key: str) -> object | None:
        """Devuelve el valor de ``key``, o ``None`` si falta, ya venció o Redis falla."""
        try:
            raw = await self._client.get(key)
        except (RedisError, OSError, TimeoutError) as error:
            self._unavailable("get", error)
            return None
        if raw is None:
            return None
        try:
            return cast(object, json.loads(raw))
        except (json.JSONDecodeError, TypeError):
            return raw

    async def set(
        self,
        key: str,
        value: object,
        *,
        kind: CacheKind,
        package: PackageRef | None = None,
        advisory_ids: tuple[str, ...] = (),
    ) -> None:
        """Guarda ``value`` bajo ``key`` con el TTL de ``kind``.

        Cuando Redis no responde, la operación se descarta silenciosamente: una
        caída de caché nunca debe fallar una instalación.
        """
        try:
            serialized = json.dumps(value, default=str)
            ttl = self._ttl_for(kind)
            await self._client.setex(key, ttl, serialized)
        except (RedisError, OSError, TimeoutError) as error:
            self._unavailable("set", error)
            return

        # Indexar para invalidación por paquete
        if package is not None:
            try:
                pset = f"{_PACKAGE_SET_PREFIX}{package.identity}"
                await self._client.sadd(pset, key)
                await self._client.expire(pset, ttl)
            except (RedisError, OSError, TimeoutError) as error:
                self._unavailable("set index package", error)
                with contextlib.suppress(RedisError, OSError, TimeoutError):
                    await self._client.delete(key)
                return

        # Indexar para invalidación por aviso
        for advisory_id in advisory_ids:
            try:
                aset = f"{_ADVISORY_SET_PREFIX}{advisory_id}"
                await self._client.sadd(aset, key)
                await self._client.expire(aset, ttl)
            except (RedisError, OSError, TimeoutError) as error:
                self._unavailable("set index advisory", error)
                with contextlib.suppress(RedisError, OSError, TimeoutError):
                    await self._client.delete(key)
                return

    async def invalidate_package(self, package: PackageRef) -> int:
        """Descarta las entradas de todas las versiones de este paquete.

        Falla cerrado si Redis no responde: una invalidación incompleta deja
        decisiones obsoletas que podrían servirse tras un rollback de política.
        """
        try:
            pset = f"{_PACKAGE_SET_PREFIX}{package.identity}"
            keys = await self._client.smembers(pset)
            if not keys:
                return 0
            removed = await self._client.delete(*keys)
            await self._client.delete(pset)
            return removed
        except (RedisError, OSError, TimeoutError) as error:
            self._unavailable("invalidate_package", error)
            raise CacheInvalidationError("invalidate_package failed") from error

    async def invalidate_advisory(self, advisory_id: str) -> int:
        """Descarta las entradas etiquetadas con este aviso.

        Falla cerrado si Redis no responde.
        """
        try:
            aset = f"{_ADVISORY_SET_PREFIX}{advisory_id}"
            keys = await self._client.smembers(aset)
            if not keys:
                return 0
            removed = await self._client.delete(*keys)
            await self._client.delete(aset)
            return removed
        except (RedisError, OSError, TimeoutError) as error:
            self._unavailable("invalidate_advisory", error)
            raise CacheInvalidationError(f"invalidate_advisory failed for {advisory_id}") from error

    async def clear(self, kind: CacheKind | None = None) -> int:
        """Descarta todas las entradas, o solo las de ``kind``, por prefijo de clave.

        Falla cerrado si Redis no responde durante el escaneo o el borrado.
        """
        prefixes = list(_PREFIX_BY_KIND.values()) if kind is None else [_PREFIX_BY_KIND[kind]]
        removed = 0
        for prefix in prefixes:
            try:
                keys = [key async for key in self._client.scan_iter(match=f"{prefix}*")]
                if keys:
                    removed += await self._client.delete(*keys)
            except (RedisError, OSError, TimeoutError) as error:
                self._unavailable("clear", error)
                raise CacheInvalidationError(f"clear failed for prefix {prefix}") from error
        return removed

    async def close(self) -> None:
        """Cierra la conexión a Redis."""
        await self._client.close()
