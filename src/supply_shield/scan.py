"""Escaneo de lockfiles: pipeline compartido por la API y la CLI (D5-6).

Dado un lockfile ya parseado, cada paquete se evalúa con los analizadores
registrados y la política cargada, se decide allow/warn/block por paquete y
se genera el SBOM CycloneDX con los hallazgos encontrados.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Sequence

from pydantic import BaseModel

from supply_shield.core import Analyzer, PackageRef, PolicyDecision, RequestContext
from supply_shield.core.enums import DecisionAction
from supply_shield.core.evaluator import EvaluationRequest, PackageEvaluator
from supply_shield.core.model_config import FROZEN
from supply_shield.policy import Policy
from supply_shield.sbom.cyclonedx import generate_sbom
from supply_shield.sbom.lockfiles.base import LockfileEntry


class PackageScanResult(BaseModel):
    """Decisión del firewall para un paquete del lockfile escaneado."""

    model_config = FROZEN

    package: PackageRef
    decision: PolicyDecision


class ScanReport(BaseModel):
    """Resultado completo de escanear un lockfile."""

    model_config = FROZEN

    project: str
    sbom: dict[str, object]
    results: tuple[PackageScanResult, ...]
    blocked: bool


async def scan_lockfile_entries(
    entries: Iterable[LockfileEntry],
    *,
    context: RequestContext,
    policy: Policy,
    analyzers: Sequence[Analyzer],
    evaluation: EvaluationRequest | None = None,
) -> ScanReport:
    """Evalúa cada entrada del lockfile y genera el SBOM con los hallazgos.

    Es la misma canalización para la API y la CLI: no hace E/S de red salvo la
    que hagan los propios analizadores, y no escribe en la base de datos. La
    decisión de cada paquete sale del evaluador: detectores en paralelo, política
    y, si la evaluación trae caché, la decisión cacheada de esta revisión.
    """
    entry_list = list(entries)
    evaluator = PackageEvaluator(analyzers, policy, evaluation)

    async def scan_one(entry: LockfileEntry) -> PackageScanResult:
        decision = await evaluator.evaluate_package(entry.package, context)
        return PackageScanResult(package=entry.package, decision=decision)

    results = await asyncio.gather(*(scan_one(entry) for entry in entry_list))
    all_findings = [finding for result in results for finding in result.decision.findings]
    sbom_json = generate_sbom(
        project_name=context.project,
        project_version="0.0.0",
        entries=entry_list,
        vulnerabilities=all_findings,
    )
    blocked = any(result.decision.action is DecisionAction.BLOCK for result in results)
    return ScanReport(
        project=context.project,
        sbom=json.loads(sbom_json),
        results=tuple(results),
        blocked=blocked,
    )
