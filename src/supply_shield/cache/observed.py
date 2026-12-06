"""Caché que cuenta aciertos y fallos sin cambiar el almacén de debajo."""

from supply_shield.cache.protocol import Cache, CacheKind
from supply_shield.core.package_ref import PackageRef
from supply_shield.metrics import record_cache_lookup

_KIND_BY_PREFIX = {
    "decision": CacheKind.DECISIONS.value,
    "metadata": CacheKind.METADATA.value,
    "findings": CacheKind.FINDINGS.value,
}


def _kind_label(key: str) -> str:
    prefix = key.split(":", 1)[0]
    return _KIND_BY_PREFIX.get(prefix, "other")


class ObservedCache:
    """Delega en otra caché y anota cada lectura como acierto o fallo."""

    def __init__(self, inner: Cache) -> None:
        self._inner = inner

    async def get(self, key: str) -> object | None:
        """Lee ``key`` y cuenta si el valor estaba."""
        value = await self._inner.get(key)
        record_cache_lookup(_kind_label(key), "hit" if value is not None else "miss")
        return value

    async def set(
        self,
        key: str,
        value: object,
        *,
        kind: CacheKind,
        package: PackageRef | None = None,
        advisory_ids: tuple[str, ...] = (),
    ) -> None:
        """Guarda ``value`` en la caché de debajo."""
        await self._inner.set(
            key,
            value,
            kind=kind,
            package=package,
            advisory_ids=advisory_ids,
        )

    async def invalidate_package(self, package: PackageRef) -> int:
        """Descarta lo etiquetado con este paquete."""
        return await self._inner.invalidate_package(package)

    async def invalidate_advisory(self, advisory_id: str) -> int:
        """Descarta lo etiquetado con este aviso."""
        return await self._inner.invalidate_advisory(advisory_id)

    async def clear(self, kind: CacheKind | None = None) -> int:
        """Descarta todas las entradas, o solo las de ``kind``."""
        return await self._inner.clear(kind)

    async def close(self) -> None:
        """Cierra el almacén de debajo cuando tiene un ``close``.

        Los backends sin conexiones persistentes (memoria) no tienen ``close``,
        así que esta operación es un no-op para ellos y delega en Redis.
        """
        inner_close = getattr(self._inner, "close", None)
        if inner_close is not None:
            await inner_close()
