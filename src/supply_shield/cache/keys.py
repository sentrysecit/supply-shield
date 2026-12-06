"""Claves de caché estables, reutilizables por un backend Redis posterior."""

from supply_shield.cache.protocol import CacheKind
from supply_shield.core.package_ref import PackageRef

_PREFIX_BY_KIND: dict[CacheKind, str] = {
    CacheKind.METADATA: "metadata:",
    CacheKind.FINDINGS: "findings:",
    CacheKind.DECISIONS: "decision:",
}


def prefix_for(kind: CacheKind) -> str:
    """Prefijo con el que empiezan las claves de ``kind``."""
    return _PREFIX_BY_KIND[kind]


def _version_part(package: PackageRef) -> str:
    return package.version if package.version is not None else "*"


def metadata_cache_key(package: PackageRef) -> str:
    """Clave de los metadatos del registro para una versión de paquete."""
    return f"metadata:{package.identity}:{_version_part(package)}"


def findings_cache_key(package: PackageRef) -> str:
    """Clave de los hallazgos de los detectores para una versión de paquete."""
    return f"findings:{package.identity}:{_version_part(package)}"


def decision_cache_key(
    package: PackageRef,
    project: str,
    *,
    revision: int | str | None = None,
) -> str:
    """Clave de la decisión de política de una versión de paquete en un proyecto.

    ``revision`` es la revisión (int) o el fingerprint (str) de ``PolicyHolder``.
    Sin ella, una excepción nueva reutilizaría la decisión cacheada.
    """
    key = f"decision:{project}:{package.identity}:{_version_part(package)}"
    if revision is None:
        return key
    return f"{key}:r{revision}"
