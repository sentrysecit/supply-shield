"""Aplica la decisión de política antes de servir metadata o un archivo.

El archivo, si se entrega, sale byte a byte como lo publicó el registro. Aquí
solo se decide si una versión se quita de la metadata o si el archivo se niega.
"""

from __future__ import annotations

import asyncio
import functools
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol, cast

import structlog
from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version
from pydantic import ValidationError
from starlette import status
from starlette.responses import PlainTextResponse, Response

from supply_shield.analyzers.dependency_confusion import DependencyConfusionAnalyzer
from supply_shield.analyzers.heuristics import (
    CooldownAnalyzer,
    InstallScriptsAnalyzer,
    NewPackageAnalyzer,
)
from supply_shield.analyzers.vulnerabilities.client import OsvClient
from supply_shield.cache import MemoryCache
from supply_shield.cache.observed import ObservedCache
from supply_shield.cache.protocol import Cache, CacheKind
from supply_shield.cache.redis import RedisCache
from supply_shield.config import DEFAULT_ANALYZER_TIMEOUT_SECONDS, Settings
from supply_shield.core.analyzer import Analyzer
from supply_shield.core.enums import DecisionAction, Ecosystem
from supply_shield.core.evaluator import (
    EvaluationGate,
    EvaluationRequest,
    PackageEvaluator,
)
from supply_shield.core.package_ref import PackageRef
from supply_shield.core.package_release import PackageRelease
from supply_shield.core.policy_decision import PolicyDecision
from supply_shield.core.request_context import RequestContext
from supply_shield.core.upstream_metadata import UpstreamMetadata
from supply_shield.policy.holder import PolicyHolder
from supply_shield.policy.models import Policy, PolicyException
from supply_shield.proxy.npm.packument import versions_of

if TYPE_CHECKING:
    from supply_shield.proxy.pypi.models import SimpleProject

_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)


def _parse_semver(
    version: str,
) -> tuple[tuple[int, int, int], tuple[str, ...], tuple[str, ...]] | None:
    """Parse a SemVer string into (core, prerelease, build) tuples.

    Returns None if the version is not valid SemVer.
    Core is (major, minor, patch) as integers.
    Prerelease and build are tuples of identifiers.
    """
    match = _SEMVER_RE.match(version)
    if not match:
        return None
    major, minor, patch, prerelease, build = match.groups()
    core = (int(major), int(minor), int(patch))
    prerelease_ids = tuple(prerelease.split(".")) if prerelease else ()
    build_ids = tuple(build.split(".")) if build else ()
    return core, prerelease_ids, build_ids


def _compare_prerelease_ids(a: tuple[str, ...], b: tuple[str, ...]) -> int:
    """Compare two prerelease identifier tuples per SemVer rules.

    Returns -1 if a < b, 0 if a == b, 1 if a > b.
    Numeric identifiers compare numerically; alphanumeric compare lexically.
    Numeric identifiers always have lower precedence than alphanumeric.
    """
    for ai, bi in zip(a, b, strict=False):
        a_num = ai.isdigit()
        b_num = bi.isdigit()
        if a_num and b_num:
            ai_int, bi_int = int(ai), int(bi)
            if ai_int != bi_int:
                return -1 if ai_int < bi_int else 1
        elif a_num:
            return -1
        elif b_num:
            return 1
        elif ai != bi:
            return -1 if ai < bi else 1
    if len(a) != len(b):
        return -1 if len(a) < len(b) else 1
    return 0


def semver_compare(a: str, b: str) -> int:
    """Compare two SemVer versions per npm/SemVer precedence rules.

    Returns -1 if a < b, 0 if a == b, 1 if a > b.
    Returns 0 if either version is not valid SemVer (fallback to string compare).
    """
    pa = _parse_semver(a)
    pb = _parse_semver(b)
    if pa is None or pb is None:
        return -1 if a < b else (1 if a > b else 0)
    core_a, pre_a, _ = pa
    core_b, pre_b, _ = pb
    if core_a != core_b:
        return -1 if core_a < core_b else 1
    if not pre_a and not pre_b:
        return 0
    if not pre_a:
        return 1
    if not pre_b:
        return -1
    return _compare_prerelease_ids(pre_a, pre_b)


def newest_stable_semver(versions: Sequence[str]) -> str | None:
    """Return the newest stable (non-prerelease) SemVer version.

    Ignores versions that are not valid SemVer or are prereleases.
    Returns None if no stable SemVer version exists.
    Build metadata is ignored for precedence; when versions are equivalent,
    the one without build metadata is preferred.
    """
    stable: list[str] = []
    for v in versions:
        parsed = _parse_semver(v)
        if parsed is None:
            continue
        _, pre, _ = parsed
        if not pre:
            stable.append(v)
    if not stable:
        return None
    stable.sort(key=functools.cmp_to_key(semver_compare))
    best = stable[-1]
    best_parsed = _parse_semver(best)
    if best_parsed:
        _, _, best_build = best_parsed
        if best_build:
            for v in reversed(stable):
                parsed = _parse_semver(v)
                if parsed:
                    _, _, build = parsed
                    if not build and semver_compare(v, best) == 0:
                        return v
    return best


def _is_stable_semver(version: str) -> bool:
    """Check if a version string represents a stable (non-prerelease) SemVer."""
    parsed = _parse_semver(version)
    if parsed is None:
        return False
    _, pre, _ = parsed
    return not pre


if TYPE_CHECKING:
    from supply_shield.proxy.pypi.models import SimpleProject

_log = structlog.get_logger(__name__)

DECISION_HEADER = "X-Supply-Shield-Decision"
_METADATA_SUFFIX = ".metadata"
_MAX_VERSION_EVALUATIONS = 500
_ACTION_RANK = {DecisionAction.ALLOW: 0, DecisionAction.WARN: 1, DecisionAction.BLOCK: 2}


class DecisionLog(Protocol):
    """Quien guarda una decisión que no fue un permiso silencioso."""

    async def record_decision(
        self,
        package: PackageRef,
        context: RequestContext,
        decision: PolicyDecision,
    ) -> object:
        """Persiste ``decision``. El valor de vuelta no se usa."""
        ...


@dataclass(frozen=True, slots=True)
class EnforcementTarget:
    """Versiones de un paquete que hay que decidir juntas."""

    ecosystem: Ecosystem
    name: str
    versions: tuple[str, ...]
    context: RequestContext
    repository: DecisionLog | None = None


def build_evaluator(
    app: object,
    settings: Settings,
    metadata: UpstreamMetadata | None,
) -> PackageEvaluator:
    """Arma el evaluador del proxy: los detectores del proceso más los de esta metadata.

    Typosquatting, vulnerabilidades y malware salen de ``app.state.analyzers``.
    Dependency confusion y las heurísticas solo corren aquí: el escaneo de un
    lockfile no tiene la metadata del registro ni pide nombres al registro público.
    """
    state = getattr(app, "state", None)
    holder = getattr(state, "policy_holder", None)
    if isinstance(holder, PolicyHolder):
        policy: Policy = holder.current
        revision: int | str = holder.fingerprint
        revision_at_start: int = holder.revision

        def current_revision() -> int:
            return holder.revision

        def current_policy() -> Policy:
            return holder.current

        get_current_revision: Callable[[], int] | None = current_revision
        get_current_policy: Callable[[], Policy] | None = current_policy
    else:
        policy = Policy()
        revision = 0
        revision_at_start = 0
        get_current_revision = None
        get_current_policy = None
    identity = getattr(state, "analyzer_identity", None)
    if isinstance(identity, str) and identity:
        revision = f"{revision}:a{identity}"
    revision = (
        f"{revision}"
        f":t{settings.typosquatting_report_threshold}"
        f":m{settings.typosquatting_medium_threshold}"
        f":h{settings.typosquatting_high_threshold}"
        f":c{settings.typosquatting_critical_threshold}"
    )
    raw = getattr(state, "analyzers", ())
    timeout = getattr(state, "analyzer_timeout_seconds", DEFAULT_ANALYZER_TIMEOUT_SECONDS)
    if isinstance(timeout, bool) or not isinstance(timeout, int | float):
        timeout = DEFAULT_ANALYZER_TIMEOUT_SECONDS
    gate = getattr(state, "evaluation_gate", None)
    decision_cache = _decision_cache(state)
    cache_key = (
        revision,
        revision_at_start,
        float(timeout),
        settings.projects_file,
        tuple(id(analyzer) for analyzer in raw) if isinstance(raw, tuple | list) else (),
        id(gate),
        id(decision_cache),
    )
    state_vars = vars(state) if state is not None else None
    if metadata is None and state_vars is not None:
        cached_evaluator = state_vars.get("_evaluator_without_metadata")
        if state_vars.get("_evaluator_without_metadata_key") == cache_key and isinstance(
            cached_evaluator, PackageEvaluator
        ):
            return cached_evaluator
    analyzers: list[Analyzer] = list(raw) if isinstance(raw, tuple | list) else []
    confusion = getattr(state, "dependency_confusion", None)
    if not isinstance(confusion, DependencyConfusionAnalyzer):
        confusion = DependencyConfusionAnalyzer(settings.projects_file)
    analyzers.append(confusion)
    if metadata is not None:
        analyzers.extend(
            (
                CooldownAnalyzer(settings, metadata),
                InstallScriptsAnalyzer(settings, metadata),
                NewPackageAnalyzer(settings, metadata),
            )
        )
    evaluator = PackageEvaluator(
        analyzers,
        policy,
        EvaluationRequest(
            cache=decision_cache,
            revision=revision,
            timeout_seconds=float(timeout),
            gate=gate if isinstance(gate, EvaluationGate) else None,
            revision_at_start=revision_at_start,
            get_current_revision=get_current_revision,
            get_current_policy=get_current_policy,
        ),
    )
    if metadata is None and state_vars is not None:
        state_vars["_evaluator_without_metadata_key"] = cache_key
        state_vars["_evaluator_without_metadata"] = evaluator
    return evaluator


def decision_log_from(app: object) -> DecisionLog | None:
    """Repositorio de decisiones de la app, si está configurado."""
    candidate = getattr(getattr(app, "state", None), "admin_repository", None)
    if candidate is None or not callable(getattr(candidate, "record_decision", None)):
        return None
    return cast(DecisionLog, candidate)


async def decide_versions(
    app: object,
    settings: Settings,
    metadata: UpstreamMetadata | None,
    target: EnforcementTarget,
) -> dict[str, PolicyDecision]:
    """Evalúa versiones con límite de 500; el excedente usa solo analizadores OSV si existen."""
    full_evaluator = build_evaluator(app, settings, metadata)
    versions = tuple(dict.fromkeys(target.versions))
    if len(versions) > _MAX_VERSION_EVALUATIONS:
        _log.warning(
            "enforcement.versions_capped",
            package=target.name,
            supplied=len(versions),
            evaluated=_MAX_VERSION_EVALUATIONS,
        )
    repository = target.repository if target.repository is not None else decision_log_from(app)

    await _warm_osv_all(app, target)

    first_batch = EnforcementTarget(
        target.ecosystem,
        target.name,
        versions[:_MAX_VERSION_EVALUATIONS],
        target.context,
        repository,
    )
    decisions = await evaluate_versions(full_evaluator, first_batch)

    if len(versions) > _MAX_VERSION_EVALUATIONS:
        overflow_versions = versions[_MAX_VERSION_EVALUATIONS:]
        osv_evaluator = _build_osv_only_evaluator(app, settings, metadata)
        if osv_evaluator is not None:
            overflow_target = EnforcementTarget(
                target.ecosystem,
                target.name,
                overflow_versions,
                target.context,
                None,
            )
            overflow_decisions = await evaluate_versions_quiet(osv_evaluator, overflow_target)
            decisions.update(overflow_decisions)
        else:
            capped = PolicyDecision(
                action=DecisionAction.WARN,
                reasons=(
                    "Evaluación de metadata limitada a 500 versiones; "
                    "la descarga directa se evalúa por separado.",
                ),
                degraded=True,
            )
            for version in overflow_versions:
                decisions.setdefault(version, capped)
    return decisions


async def _warm_osv_all(app: object, target: EnforcementTarget) -> None:
    """Calienta OSV para todas las versiones únicas del objetivo."""
    client = getattr(getattr(app, "state", None), "osv_client", None)
    if not isinstance(client, OsvClient):
        return
    packages: list[PackageRef] = []
    for version in dict.fromkeys(target.versions):
        try:
            packages.append(PackageRef.of(target.ecosystem, target.name, version))
        except ValidationError:
            continue
    if packages:
        await client.warm(packages, target.context)


def _build_osv_only_evaluator(
    app: object,
    settings: Settings,
    metadata: UpstreamMetadata | None,
) -> PackageEvaluator | None:
    """Construye un evaluador solo con analizadores OSV (decision_cacheable=True)."""
    state = getattr(app, "state", None)
    raw = getattr(state, "analyzers", ()) if state is not None else ()
    analyzers: list[Analyzer] = list(raw) if isinstance(raw, tuple | list) else []
    osv_analyzers = [a for a in analyzers if getattr(a, "decision_cacheable", False) is True]
    if not osv_analyzers:
        return None
    eval_request = EvaluationRequest(
        cache=None,
        revision=_get_revision(state),
        timeout_seconds=_get_timeout(state),
    )
    return PackageEvaluator(
        osv_analyzers,
        _get_policy(app, state),
        eval_request,
    )


def _get_policy(app: object, state: object | None) -> Policy:
    holder = getattr(state, "policy_holder", None) if state is not None else None
    if isinstance(holder, PolicyHolder):
        return holder.current
    return Policy()


def _get_revision(state: object | None) -> int:
    holder = getattr(state, "policy_holder", None) if state is not None else None
    if isinstance(holder, PolicyHolder):
        return holder.revision
    return 0


def _get_timeout(state: object | None) -> float:
    timeout = getattr(state, "analyzer_timeout_seconds", DEFAULT_ANALYZER_TIMEOUT_SECONDS)
    if isinstance(timeout, bool) or not isinstance(timeout, int | float):
        return DEFAULT_ANALYZER_TIMEOUT_SECONDS
    return float(timeout)


async def evaluate_versions_quiet(
    evaluator: PackageEvaluator,
    target: EnforcementTarget,
) -> dict[str, PolicyDecision]:
    """Evalúa versiones sin emitir eventos de auditoría ni escribir en repositorio."""

    async def one(version: str) -> tuple[str, PolicyDecision] | None:
        try:
            package = PackageRef.of(target.ecosystem, target.name, version)
        except ValidationError:
            _log.warning(
                "enforcement.version_skipped",
                package=target.name,
                version=version,
            )
            return None
        decision = await evaluator.evaluate_package(package, target.context)
        return version, decision

    results = await asyncio.gather(*(one(version) for version in dict.fromkeys(target.versions)))
    decided: dict[str, PolicyDecision] = {}
    for item in results:
        if item is None:
            continue
        version, decision = item
        decided[version] = decision
    return decided


async def evaluate_versions(
    evaluator: PackageEvaluator,
    target: EnforcementTarget,
) -> dict[str, PolicyDecision]:
    """Pide una decisión por versión. Una versión que no cabe en un purl se omite."""

    async def one(version: str) -> tuple[str, PolicyDecision] | None:
        try:
            package = PackageRef.of(target.ecosystem, target.name, version)
        except ValidationError:
            _log.warning(
                "enforcement.version_skipped",
                package=target.name,
                version=version,
            )
            return None
        decision = await evaluator.evaluate_package(package, target.context)
        await _store(target.repository, package, target.context, decision)
        return version, decision

    results = await asyncio.gather(*(one(version) for version in dict.fromkeys(target.versions)))
    decided: dict[str, PolicyDecision] = {}
    for item in results:
        if item is None:
            continue
        version, decision = item
        decided[version] = decision
    return decided


def strictest_action(decisions: Iterable[PolicyDecision]) -> DecisionAction:
    """La acción más estricta. Sin decisiones, se permite."""
    action = DecisionAction.ALLOW
    for decision in decisions:
        if _ACTION_RANK[decision.action] > _ACTION_RANK[action]:
            action = decision.action
    return action


def blocked_versions(decisions: Mapping[str, PolicyDecision]) -> frozenset[str]:
    """Versiones cuya acción es bloquear."""
    return frozenset(
        version
        for version, decision in decisions.items()
        if decision.action is DecisionAction.BLOCK
    )


def newest_version(versions: Sequence[str]) -> str | None:
    """La versión estable más alta según SemVer. Si solo hay prereleases, la más alta de esas.

    Una cadena que no es SemVer válido no entra en la elección: se queda en la
    metadata, pero no se usa como ``latest``.
    """
    stable = newest_stable_semver(versions)
    if stable is not None:
        return stable
    parsed: list[str] = []
    for version in versions:
        if _parse_semver(version) is not None:
            parsed.append(version)
    if not parsed:
        return None
    parsed.sort(key=functools.cmp_to_key(_semver_compare_with_build_tiebreaker))
    return parsed[-1]


def _semver_compare_with_build_tiebreaker(a: str, b: str) -> int:
    """Compare SemVer versions, preferring no build metadata when equivalent."""
    cmp = semver_compare(a, b)
    if cmp != 0:
        return cmp
    pa = _parse_semver(a)
    pb = _parse_semver(b)
    if pa is None or pb is None:
        return 0
    _, _, build_a = pa
    _, _, build_b = pb
    has_build_a = len(build_a) > 0
    has_build_b = len(build_b) > 0
    if has_build_a and not has_build_b:
        return 1
    if not has_build_a and has_build_b:
        return -1
    return 0


def drop_blocked_npm_versions(packument: dict[str, Any], blocked: frozenset[str]) -> None:
    """Quita las versiones bloqueadas y reubica ``latest`` si apuntaba a una de ellas.

    Si no existe una versión estable (SemVer) de reemplazo, se omite ``latest``
    en lugar de seleccionar una prerelease o tag arbitrario.
    """
    versions = versions_of(packument)
    for version in [version for version in versions if version in blocked]:
        del versions[version]
    tags = packument.get("dist-tags")
    if not isinstance(tags, dict):
        return
    latest = tags.get("latest")
    if isinstance(latest, str) and latest not in versions:
        available_versions = [version for version in versions if isinstance(version, str)]
        stable_versions = [v for v in available_versions if _is_stable_semver(v)]
        if stable_versions:
            replacement = newest_version(stable_versions)
            if replacement is not None:
                tags["latest"] = replacement
        else:
            tags.pop("latest", None)
    for tag, version in list(tags.items()):
        if isinstance(version, str) and version not in versions:
            del tags[tag]


def parsed_distribution(filename: str) -> tuple[str, str] | None:
    """Nombre normalizado y versión de un wheel, un sdist o su ``.metadata``.

    ``None`` si el nombre no sigue el formato de PyPI.
    """
    name = filename.rsplit("/", 1)[-1]
    if name.endswith(_METADATA_SUFFIX):
        name = name[: -len(_METADATA_SUFFIX)]
    if name.endswith(".whl"):
        try:
            distribution, version, _build, _tags = parse_wheel_filename(name)
        except InvalidWheelFilename:
            return None
        return str(distribution), str(version)
    try:
        distribution, version = parse_sdist_filename(name)
    except InvalidSdistFilename:
        return None
    return str(distribution), str(version)


def index_versions(project: SimpleProject) -> list[str]:
    """Versiones del índice: las de la PEP 700 y las que se leen de cada archivo."""
    names: list[str] = []
    if project.versions is not None:
        names.extend(project.versions)
    for file in project.files:
        parsed = parsed_distribution(file.filename)
        if parsed is not None:
            names.append(parsed[1])
    return list(dict.fromkeys(names))


def metadata_from_simple(project: SimpleProject) -> UpstreamMetadata:
    """Metadata mínima a partir del índice simple, sin la JSON API.

    La fecha es el ``upload-time`` más antiguo de los archivos de esa versión,
    cuando el índice lo trae. Sin eso, las heurísticas que miran la fecha no avisan.
    """
    stamps: dict[str, datetime] = {}
    for file in project.files:
        parsed = parsed_distribution(file.filename)
        stamp = _upload_time(file.upload_time)
        if parsed is None or stamp is None:
            continue
        current = stamps.get(parsed[1])
        if current is None or stamp < current:
            stamps[parsed[1]] = stamp
    releases: list[PackageRelease] = []
    for version in index_versions(project):
        try:
            releases.append(PackageRelease(version=version, published_at=stamps.get(version)))
        except ValidationError:
            continue
    return UpstreamMetadata(
        package=PackageRef.of(Ecosystem.PYPI, project.name),
        versions=tuple(releases),
    )


def without_blocked_releases(project: SimpleProject, blocked: frozenset[str]) -> SimpleProject:
    """Copia del índice sin los archivos ni las versiones bloqueadas.

    Un archivo cuyo nombre no se puede leer se queda: no hay decisión que aplicarle.
    Una versión *yanked* se queda, salvo que la política la haya bloqueado.
    """

    def blocked_file(filename: str) -> bool:
        parsed = parsed_distribution(filename)
        return parsed is not None and version_is_blocked(parsed[1], blocked)

    files = tuple(file for file in project.files if not blocked_file(file.filename))
    versions = project.versions
    if versions is not None:
        versions = tuple(
            version for version in versions if not version_is_blocked(version, blocked)
        )
    return project.model_copy(update={"files": files, "versions": versions})


def version_is_blocked(version: str, blocked: frozenset[str]) -> bool:
    """``True`` si ``version`` está bloqueada, aunque el texto difiera (``5.0`` y ``5.0.0``)."""
    if version in blocked:
        return True
    try:
        parsed = Version(version)
    except InvalidVersion:
        return False
    for candidate in blocked:
        try:
            if Version(candidate) == parsed:
                return True
        except InvalidVersion:
            continue
    return False


def blocked_response(package: PackageRef, decision: PolicyDecision) -> Response:
    """403 en texto plano, que npm y pip muestran en la terminal."""
    return PlainTextResponse(
        _block_message(package, decision),
        status_code=status.HTTP_403_FORBIDDEN,
        headers={DECISION_HEADER: DecisionAction.BLOCK.value},
    )


def _block_message(package: PackageRef, decision: PolicyDecision) -> str:
    rules = list(dict.fromkeys(finding.rule for finding in decision.findings))
    advisories = list(
        dict.fromkeys(
            advisory_id for finding in decision.findings for advisory_id in finding.advisory_ids
        )
    )
    lines = [f"Supply-Shield bloqueó {package.purl}."]
    if rules:
        lines.append("Regla: " + ", ".join(rules))
    if advisories:
        lines.append("Aviso: " + ", ".join(advisories))
    lines.extend(f"Motivo: {reason}" for reason in decision.reasons)
    lines.append(
        "Para dejarlo pasar, pide una excepción en POST /api/v1/admin/exceptions "
        "(con autor, justificación y vencimiento)."
    )
    return "\n".join(lines) + "\n"


def _decision_cache(state: object) -> Cache | None:
    candidate = getattr(state, "decision_cache", None)
    if isinstance(candidate, MemoryCache | RedisCache | ObservedCache):
        return candidate
    return None


async def flush_policy_decisions(app: object, exceptions: Iterable[PolicyException]) -> None:
    """Descarta decisiones cacheadas afectadas por excepciones creadas/revocadas.

    Usa la API de invalidación existente (``invalidate_package`` /
    ``invalidate_advisory``) sin indización nueva. Una excepción que nombra un
    paquete solo descarta las decisiones de ese nombre. Una excepción que solo
    nombra un aviso cubre cualquier paquete, y una decisión cacheada sin
    hallazgos no está indexada por aviso: esa debe descartar la caché de
    decisiones completa, o un ``ALLOW`` anterior al hallazgo sobreviviría.
    """
    cache = _decision_cache(getattr(app, "state", None))
    if cache is None:
        return
    for exception in exceptions:
        if exception.package is not None:
            await cache.invalidate_package(exception.package)
            if exception.advisory is not None:
                await cache.invalidate_advisory(exception.advisory)
        elif exception.advisory is not None:
            await cache.clear(CacheKind.DECISIONS)


async def clear_decision_cache(app: object) -> None:
    """Descarta todas las decisiones cacheadas cuando cambia la política base.

    Un reemplazo de la política base puede afectar a cualquier paquete, así que
    la invalidación por paquete o aviso no lo cubre: se descarta la caché de
    decisiones completa, dentro del mismo candado con el que se publica la
    política. Es una operación de administración poco frecuente.
    """
    cache = _decision_cache(getattr(app, "state", None))
    if cache is None:
        return
    await cache.clear(CacheKind.DECISIONS)


def _upload_time(raw: str | None) -> datetime | None:
    if raw is None or not raw:
        return None
    candidate = raw.replace("Z", "+00:00") if raw.endswith("Z") else raw
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed


async def _store(
    repository: DecisionLog | None,
    package: PackageRef,
    context: RequestContext,
    decision: PolicyDecision,
) -> None:
    """Guarda bloqueos y advertencias. Un fallo de la base no frena la instalación."""
    if repository is None or decision.action is DecisionAction.ALLOW:
        return
    try:
        await repository.record_decision(package, context, decision)
    except Exception:
        _log.warning("enforcement.persist_failed", package=package.purl, exc_info=True)
