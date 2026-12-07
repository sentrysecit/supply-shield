"""La clave de decisión separa réplicas con distinta configuración y comparte las iguales."""

from pathlib import Path
from types import SimpleNamespace

from supply_shield.analyzers.dependency_confusion import DependencyConfusionAnalyzer
from supply_shield.cache.keys import decision_cache_key
from supply_shield.cache.memory import MemoryCache
from supply_shield.cache.protocol import CacheKind
from supply_shield.config import Settings
from supply_shield.core import (
    DecisionAction,
    Ecosystem,
    Finding,
    PackageRef,
    RequestContext,
    Severity,
)
from supply_shield.policy import Policy, PolicyHolder
from supply_shield.policy.holder import default_source
from supply_shield.proxy.enforcement import build_evaluator

_LAX = "1111111111111111"
_STRICT = "2222222222222222"
_CONTEXT = RequestContext(project="demo")
_PACKAGE = PackageRef.of(Ecosystem.NPM, "smver", "1.0.0")
_PROJECTS_YAML = "projects:\n  - name: demo\n    token_hash: x\n"


class _Dual:
    """Detector cuyo hallazgo depende de la configuración de la réplica que lo invoca."""

    rule = "cooldown"
    decision_cacheable = True

    def __init__(self) -> None:
        self.finds = False
        self.calls = 0

    async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
        del context
        self.calls += 1
        if not self.finds:
            return []
        return [
            Finding(
                rule="cooldown",
                severity=Severity.HIGH,
                source="heuristics",
                detail="version published within the cooldown window",
                package=package,
            )
        ]


def _replica(
    holder: PolicyHolder,
    cache: MemoryCache,
    detector: _Dual,
    settings: Settings,
    identity: str | None,
) -> object:
    projects = settings.projects_file
    return SimpleNamespace(
        state=SimpleNamespace(
            policy_holder=holder,
            analyzers=(detector,),
            dependency_confusion=DependencyConfusionAnalyzer(projects),
            decision_cache=cache,
            analyzer_identity=identity,
            evaluation_gate=None,
        )
    )


def _setup(tmp_path: Path) -> tuple[PolicyHolder, Settings, MemoryCache, _Dual]:
    projects = tmp_path / "projects.yaml"
    projects.write_text(_PROJECTS_YAML, encoding="utf-8")
    settings = Settings.model_validate({"_env_file": None, "projects_file": projects})
    return (
        PolicyHolder(Policy(), default_source(projects)),
        settings,
        MemoryCache.from_settings(settings),
        _Dual(),
    )


async def test_detector_settings_change_the_decision_key(tmp_path: Path) -> None:
    holder, settings, cache, detector = _setup(tmp_path)
    fingerprint = holder.fingerprint
    lax = _replica(holder, cache, detector, settings, _LAX)
    strict = _replica(holder, cache, detector, settings, _STRICT)

    detector.finds = False
    lax_decision = await build_evaluator(lax, settings, None).evaluate_package(_PACKAGE, _CONTEXT)
    detector.finds = True
    strict_decision = await build_evaluator(strict, settings, None).evaluate_package(
        _PACKAGE, _CONTEXT
    )

    assert lax_decision.action is DecisionAction.ALLOW
    assert strict_decision.action is DecisionAction.BLOCK
    assert [finding.rule for finding in strict_decision.findings] == ["cooldown"]
    assert strict_decision.findings[0].severity is Severity.HIGH
    assert detector.calls == 2
    assert holder.fingerprint == fingerprint
    assert decision_cache_key(_PACKAGE, "demo", revision=f"{fingerprint}:a{_LAX}") != (
        decision_cache_key(_PACKAGE, "demo", revision=f"{fingerprint}:a{_STRICT}")
    )
    assert await cache.clear(CacheKind.DECISIONS) == 2


async def test_equal_configuration_keeps_sharing_the_cache(tmp_path: Path) -> None:
    holder, settings, cache, detector = _setup(tmp_path)
    first = _replica(holder, cache, detector, settings, _LAX)
    second = _replica(holder, cache, detector, settings, _LAX)

    detector.finds = True
    first_decision = await build_evaluator(first, settings, None).evaluate_package(
        _PACKAGE, _CONTEXT
    )
    second_decision = await build_evaluator(second, settings, None).evaluate_package(
        _PACKAGE, _CONTEXT
    )

    assert first_decision.action is DecisionAction.BLOCK
    assert second_decision.action is DecisionAction.BLOCK
    assert second_decision == first_decision
    assert detector.calls == 1
    assert await cache.clear(CacheKind.DECISIONS) == 1


async def test_a_replica_without_the_identity_keeps_the_previous_key(tmp_path: Path) -> None:
    holder, settings, cache, detector = _setup(tmp_path)
    plain = _replica(holder, cache, detector, settings, None)
    strict = _replica(holder, cache, detector, settings, _STRICT)
    fingerprint = holder.fingerprint

    detector.finds = False
    plain_decision = await build_evaluator(plain, settings, None).evaluate_package(
        _PACKAGE, _CONTEXT
    )
    detector.finds = True
    strict_decision = await build_evaluator(strict, settings, None).evaluate_package(
        _PACKAGE, _CONTEXT
    )

    assert plain_decision.action is DecisionAction.ALLOW
    assert strict_decision.action is DecisionAction.BLOCK
    assert detector.calls == 2
    assert decision_cache_key(_PACKAGE, "demo", revision=fingerprint) != decision_cache_key(
        _PACKAGE, "demo", revision=f"{fingerprint}:a{_STRICT}"
    )
