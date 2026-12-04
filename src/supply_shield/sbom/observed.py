"""Registro de artefactos servidos por el proxy y SBOM observado por build (D2-4).

Cada artefacto (tarball npm, wheel o sdist PyPI) que supera la política y la
verificación de integridad se asocia a su proyecto y ``X-Build-Id``. A partir de
esas descargas se construye el SBOM observado en formato CycloneDX 1.6 JSON
reutilizando ``supply_shield.sbom.cyclonedx.generate_sbom`` (D5-3).
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable

import structlog

from supply_shield.core.finding import Finding
from supply_shield.core.package_ref import PackageRef
from supply_shield.core.policy_decision import PolicyDecision
from supply_shield.core.request_context import RequestContext
from supply_shield.sbom.cyclonedx import generate_sbom
from supply_shield.sbom.lockfiles.base import LockfileEntry

_log = structlog.get_logger(__name__)

_MAX_BUILD_ID_LENGTH = 255


@dataclass(frozen=True, slots=True)
class ObservedArtifact:
    """Artefacto descargado con éxito a través del proxy durante un build."""

    package: PackageRef
    digest: str | None = None
    findings: tuple[Finding, ...] = ()
    observed_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@runtime_checkable
class ObservedBuildStore(Protocol):
    """Almacén de artefactos observados indexado por ``(proyecto, build_id)``."""

    async def record(self, project: str, build_id: str, artifact: ObservedArtifact) -> None:
        """Registra un artefacto descargado para ``(project, build_id)``."""
        ...

    async def get_artifacts(self, project: str, build_id: str) -> tuple[ObservedArtifact, ...]:
        """Devuelve los artefactos observados de ``(project, build_id)`` ordenados por purl."""
        ...


def _merge_findings(
    existing: tuple[Finding, ...],
    incoming: tuple[Finding, ...],
) -> tuple[Finding, ...]:
    """Une hallazgos evitando duplicados por paquete, regla, avisos y detalle."""
    if not incoming:
        return existing
    if not existing:
        return incoming
    seen: set[tuple[str, str, tuple[str, ...], str]] = set()
    merged: list[Finding] = []
    for finding in (*existing, *incoming):
        key = (finding.package.purl, finding.rule, finding.advisory_ids, finding.detail)
        if key not in seen:
            seen.add(key)
            merged.append(finding)
    return tuple(merged)


class InMemoryObservedBuildStore:
    """Almacén en memoria con expulsión LRU para las descargas observadas por build."""

    def __init__(self, max_builds: int = 1024) -> None:
        if max_builds < 1:
            msg = "max_builds must be at least 1"
            raise ValueError(msg)
        self._max_builds = max_builds
        self._lock = asyncio.Lock()
        self._builds: OrderedDict[tuple[str, str], dict[str, ObservedArtifact]] = OrderedDict()

    async def record(self, project: str, build_id: str, artifact: ObservedArtifact) -> None:
        """Registra ``artifact`` deduplicando por ``purl`` dentro del build."""
        clean_build = build_id.strip()
        if not clean_build or len(clean_build) > _MAX_BUILD_ID_LENGTH:
            return
        key = (project, clean_build)
        purl = artifact.package.purl
        async with self._lock:
            bucket = self._builds.get(key)
            if bucket is None:
                bucket = {}
                self._builds[key] = bucket
            else:
                self._builds.move_to_end(key)
            previous = bucket.get(purl)
            if previous is None:
                bucket[purl] = artifact
            else:
                bucket[purl] = ObservedArtifact(
                    package=previous.package,
                    digest=artifact.digest or previous.digest,
                    findings=_merge_findings(previous.findings, artifact.findings),
                    observed_at=previous.observed_at,
                )
            while len(self._builds) > self._max_builds:
                self._builds.popitem(last=False)

    async def get_artifacts(self, project: str, build_id: str) -> tuple[ObservedArtifact, ...]:
        """Devuelve los artefactos observados del build, o una tupla vacía si no existe."""
        clean_build = build_id.strip()
        if not clean_build:
            return ()
        key = (project, clean_build)
        async with self._lock:
            bucket = self._builds.get(key)
            if bucket is None:
                return ()
            self._builds.move_to_end(key)
            return tuple(sorted(bucket.values(), key=lambda item: item.package.purl))


def build_observed_sbom(
    project: str,
    build_id: str,
    artifacts: Sequence[ObservedArtifact],
) -> str:
    """Genera el SBOM CycloneDX 1.6 JSON de los artefactos descargados en un build."""
    ordered = sorted(artifacts, key=lambda item: item.package.purl)
    entries = [
        LockfileEntry(
            package=artifact.package,
            hash=artifact.digest,
            direct=True,
        )
        for artifact in ordered
    ]
    findings: list[Finding] = []
    seen: set[tuple[str, str, tuple[str, ...], str]] = set()
    for artifact in ordered:
        for finding in artifact.findings:
            key = (finding.package.purl, finding.rule, finding.advisory_ids, finding.detail)
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    return generate_sbom(
        project,
        build_id,
        entries,
        vulnerabilities=findings or None,
    )


def observed_store_from(app: object) -> ObservedBuildStore | None:
    """Devuelve el almacén de builds observados de ``app.state``, si está inicializado."""
    candidate = getattr(getattr(app, "state", None), "observed_builds", None)
    if isinstance(candidate, ObservedBuildStore):
        return candidate
    return None


def make_verified_recorder(
    app: object,
    context: RequestContext,
    package: PackageRef,
    decision: PolicyDecision | None,
) -> Callable[[str], Awaitable[None]] | None:
    """Construye el callback ``on_verified`` para registrar la descarga en el build.

    Devuelve ``None`` si la petición no trae ``X-Build-Id`` o si la app no tiene
    almacén de builds observados. Un fallo al registrar nunca frena la descarga.
    """
    build_id = context.build_id.strip() if context.build_id is not None else ""
    if not build_id or len(build_id) > _MAX_BUILD_ID_LENGTH:
        return None
    store = observed_store_from(app)
    if store is None:
        return None
    findings = decision.findings if decision is not None else ()

    async def _record(digest: str) -> None:
        try:
            await store.record(
                context.project,
                build_id,
                ObservedArtifact(package=package, digest=digest, findings=findings),
            )
            _log.info(
                "sbom.observed.recorded",
                project=context.project,
                build_id=build_id,
                package=package.purl,
            )
        except Exception:
            _log.warning(
                "sbom.observed.record_failed",
                project=context.project,
                build_id=build_id,
                package=package.purl,
                exc_info=True,
            )

    return _record
