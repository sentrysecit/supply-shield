"""Evaluación de un paquete: detectores en paralelo, política y caché.

Los detectores se inyectan. Este módulo no elige cuáles corren: quien construye
el evaluador pasa la lista, y un detector nuevo no tiene que tocarlo.
"""

import asyncio
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

import structlog
from pydantic import ValidationError

from supply_shield.cache.keys import decision_cache_key
from supply_shield.cache.protocol import Cache, CacheKind
from supply_shield.cache.redis import CacheInvalidationError
from supply_shield.config import DEFAULT_ANALYZER_TIMEOUT_SECONDS
from supply_shield.core.analyzer import Analyzer, IncompleteAnalysisError
from supply_shield.core.finding import Finding
from supply_shield.core.package_ref import PackageRef
from supply_shield.core.policy_decision import PolicyDecision
from supply_shield.core.request_context import RequestContext
from supply_shield.metrics import record_decision, record_finding
from supply_shield.policy.engine import assess, evaluate
from supply_shield.policy.failure_modes import apply_failures
from supply_shield.policy.models import Policy

_logger = structlog.get_logger(__name__)


class EvaluationGate:
    """Comparte una sola corrida entre evaluaciones simultáneas de la misma clave.

    La clave incluye la identidad del conjunto de analizadores para no mezclar
    decisiones de evaluadores distintos aunque el paquete y la política coincidan.
    """

    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.inflight: dict[str, asyncio.Task[PolicyDecision]] = {}


@dataclass(frozen=True, slots=True)
class EvaluationRequest:
    """Caché, revisión/fingerprint de la política y tiempo límite de una evaluación.

    ``revision`` es la revisión (int) o el fingerprint (str) de ``PolicyHolder``:
    entra en la clave para no reutilizar una decisión cuando cambia una excepción.
    ``gate`` se comparte entre peticiones; sin ella cada evaluación usa la suya.
    ``revision_at_start`` es el valor de ``holder.revision`` (int) cuando se
    construye el evaluador: con ``get_current_revision`` puesto, entra también en
    la clave para que un estado revocado (el fingerprint vuelve a un valor
    anterior) no reutilice claves de antes. ``get_current_policy`` devuelve la
    política activa ahora: con ella, una evaluación que sobrevive a un cambio de
    política se recalcula bajo la política actual en vez de servir el resultado
    anterior ni fallar.
    """

    cache: Cache | None = None
    revision: int | str = 0
    timeout_seconds: float = DEFAULT_ANALYZER_TIMEOUT_SECONDS
    gate: EvaluationGate | None = None
    revision_at_start: int = 0
    get_current_revision: Callable[[], int] | None = None
    get_current_policy: Callable[[], Policy] | None = None


class PackageEvaluator:
    """Corre los detectores de un paquete y devuelve la decisión de la política.

    Una decisión ya cacheada para esta revisión de la política solo se reutiliza
    si todos los detectores declaran ``decision_cacheable = True``. Un detector
    dinámico obliga a evaluar de nuevo para no ocultar avisos publicados dentro
    del TTL. Una decisión degradada nunca se guarda.
    """

    def __init__(
        self,
        analyzers: Sequence[Analyzer],
        policy: Policy,
        evaluation: EvaluationRequest | None = None,
    ) -> None:
        options = evaluation if evaluation is not None else EvaluationRequest()
        self._analyzers = tuple(analyzers)
        self._analyzer_scope = ":".join(str(id(analyzer)) for analyzer in self._analyzers)
        self._cache_decisions = all(
            getattr(analyzer, "decision_cacheable", False) is True for analyzer in self._analyzers
        )
        self._policy = policy
        self._cache = options.cache
        self._revision: int | str = options.revision
        self._timeout = options.timeout_seconds
        self._gate = options.gate if options.gate is not None else EvaluationGate()
        self._revision_at_start = options.revision_at_start
        self._get_current_revision = options.get_current_revision
        self._get_current_policy = options.get_current_policy

    def _generation_still_current(self) -> bool:
        """Devuelve True si la revisión de la política no cambió desde que se creó el evaluador."""
        if self._get_current_revision is None:
            return True
        return self._get_current_revision() == self._revision_at_start

    def _cache_revision(self) -> int | str:
        """Revisión que entra en la clave: la del llamador más la generación del holder.

        ``revision_at_start`` es la revisión monótona de ``PolicyHolder`` al construir
        el evaluador. Sumarla a la clave hace que dos estados con el mismo contenido
        (por ejemplo, revocar una excepción devuelve el fingerprint anterior) nunca
        compartan clave: una decisión de antes del hallazgo bloqueante no puede
        reutilizarse tras la revocación.
        """
        if self._get_current_revision is None:
            return self._revision
        return f"{self._revision}:g{self._revision_at_start}"

    async def evaluate_package(
        self,
        package: PackageRef,
        context: RequestContext,
    ) -> PolicyDecision:
        """Decide qué hacer con ``package`` pedido desde ``context``."""
        key = decision_cache_key(package, context.project, revision=self._cache_revision())
        cached = (
            await self._cached(key)
            if self._cache_decisions and self._generation_still_current()
            else None
        )
        if cached is not None:
            if not self._generation_still_current():
                raise CacheInvalidationError(
                    f"evaluation for {package.purl} computed under stale policy generation"
                )
            _audit(package, context, cached, cached=True)
            return cached
        gate_key = f"{key}:analyzers:{self._analyzer_scope}"
        task = await self._start(package, context, key, gate_key)
        try:
            decision = await asyncio.shield(task)
        finally:
            if task.done():
                self._gate.inflight.pop(gate_key, None)
        if not self._generation_still_current():
            return await self._rebuild(package, context)
        _audit(package, context, decision, cached=False)
        return decision

    async def _start(
        self,
        package: PackageRef,
        context: RequestContext,
        key: str,
        gate_key: str,
    ) -> asyncio.Task[PolicyDecision]:
        async with self._gate.lock:
            task = self._gate.inflight.get(gate_key)
            if task is not None and self._generation_still_current():
                return task
            task = asyncio.create_task(
                self._compute(package, context, key),
                name=f"evaluate:{gate_key}",
            )
            self._gate.inflight[gate_key] = task
            return task

    async def _rebuild(self, package: PackageRef, context: RequestContext) -> PolicyDecision:
        """Recalcula la evaluación bajo la política activa, con un solo reintento.

        El resultado calculado con la política anterior no se sirve: si la política
        nueva es más estricta, el cliente vería un ALLOW obsoleto. El evaluador
        reconstruido no lleva el seam de política, así que un segundo cambio
        durante el reintento falla cerrado en vez de reintentar sin límite.
        """
        current_policy = self._get_current_policy
        current_revision = self._get_current_revision
        if current_policy is None or current_revision is None:
            raise CacheInvalidationError(
                f"evaluation for {package.purl} computed under stale policy generation"
            )
        rebuilt = PackageEvaluator(
            self._analyzers,
            current_policy(),
            EvaluationRequest(
                cache=self._cache,
                revision=self._revision,
                timeout_seconds=self._timeout,
                gate=self._gate,
                revision_at_start=current_revision(),
                get_current_revision=current_revision,
            ),
        )
        return await rebuilt.evaluate_package(package, context)

    async def _compute(
        self,
        package: PackageRef,
        context: RequestContext,
        key: str,
    ) -> PolicyDecision:
        findings, failed = await self._run(package, context)
        decision = evaluate(findings, context, self._policy)
        if failed:
            decision = apply_failures(decision, failed, context, self._policy)
        cache = self._cache
        if (
            cache is not None
            and self._cache_decisions
            and not decision.degraded
            and self._generation_still_current()
        ):
            await self._store(cache, key, package, decision)
        self._count(decision, context, failed)
        return decision

    async def _run(
        self,
        package: PackageRef,
        context: RequestContext,
    ) -> tuple[list[Finding], tuple[str, ...]]:
        async def one(analyzer: Analyzer) -> tuple[list[Finding], str | None]:
            rule = analyzer.rule
            try:
                found = await asyncio.wait_for(
                    analyzer.analyze(package, context),
                    timeout=self._timeout,
                )
            except TimeoutError:
                _logger.warning(
                    "evaluator.analyzer_timeout",
                    analyzer=type(analyzer).__name__,
                    rule=rule,
                    package=package.purl,
                    timeout_seconds=self._timeout,
                )
                return [], rule
            except IncompleteAnalysisError as error:
                _logger.warning(
                    "evaluator.analyzer_incomplete",
                    analyzer=type(analyzer).__name__,
                    rule=rule,
                    package=package.purl,
                    findings=len(error.findings),
                    reason=str(error),
                )
                return list(error.findings), rule
            except Exception:
                _logger.warning(
                    "evaluator.analyzer_failed",
                    analyzer=type(analyzer).__name__,
                    rule=rule,
                    package=package.purl,
                    exc_info=True,
                )
                return [], rule
            return list(found), None

        parts = await asyncio.gather(*(one(analyzer) for analyzer in self._analyzers))
        findings: list[Finding] = []
        failed: list[str] = []
        for found, rule in parts:
            findings.extend(found)
            if rule is not None:
                failed.append(rule)
        return findings, tuple(dict.fromkeys(failed))

    def _count(
        self,
        decision: PolicyDecision,
        context: RequestContext,
        failed: tuple[str, ...],
    ) -> None:
        outcomes = assess(decision.findings, context, self._policy, now=datetime.now(UTC))
        for outcome in outcomes:
            record_finding(outcome.finding.rule, outcome.mode.value)
        for rule in failed:
            mode = self._policy.rule_for(rule, context.project).on_failure
            record_finding(rule, mode.value)

    async def _cached(self, key: str) -> PolicyDecision | None:
        if self._cache is None:
            return None
        raw = await self._cache.get(key)
        if raw is None:
            return None
        try:
            return PolicyDecision.model_validate(raw)
        except ValidationError:
            _logger.warning("evaluator.cache_invalid", key=key)
            return None

    async def _store(
        self,
        cache: Cache,
        key: str,
        package: PackageRef,
        decision: PolicyDecision,
    ) -> None:
        advisory_ids = tuple(
            dict.fromkeys(
                advisory_id for finding in decision.findings for advisory_id in finding.advisory_ids
            )
        )
        await cache.set(
            key,
            decision.model_dump(mode="json"),
            kind=CacheKind.DECISIONS,
            package=package,
            advisory_ids=advisory_ids,
        )


def _audit(
    package: PackageRef,
    context: RequestContext,
    decision: PolicyDecision,
    *,
    cached: bool,
) -> None:
    """Deja constancia de la decisión servida, sin datos de autenticación."""
    record_decision(decision.action.value)
    rules = list(dict.fromkeys(finding.rule for finding in decision.findings))
    advisories = list(
        dict.fromkeys(
            advisory_id for finding in decision.findings for advisory_id in finding.advisory_ids
        )
    )
    _logger.info(
        "audit.decision",
        project=context.project,
        build_id=context.build_id,
        package=package.purl,
        action=decision.action.value,
        cached=cached,
        degraded=decision.degraded,
        rules=rules,
        advisories=advisories,
        reasons=list(decision.reasons),
    )
