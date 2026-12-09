"""Motor de evaluación: paralelo, tiempo límite, fallos y caché caliente."""

import asyncio
import json
import statistics
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx

from supply_shield.analyzers.heuristics import (
    CooldownAnalyzer,
    InstallScriptsAnalyzer,
    NewPackageAnalyzer,
)
from supply_shield.analyzers.typosquatting.allowlist import TyposquattingAllowlist
from supply_shield.analyzers.typosquatting.analyzer import TyposquattingAnalyzer
from supply_shield.analyzers.typosquatting.index import PopularIndex
from supply_shield.analyzers.typosquatting.popular import PopularPackages, PopularPackagesSource
from supply_shield.analyzers.vulnerabilities import build_osv_analyzers
from supply_shield.cache import MemoryCache
from supply_shield.cache.keys import decision_cache_key
from supply_shield.cache.protocol import CacheKind
from supply_shield.cache.redis import CacheInvalidationError
from supply_shield.config import Settings
from supply_shield.core import (
    Analyzer,
    DecisionAction,
    Ecosystem,
    Finding,
    PackageRef,
    PolicyDecision,
    RequestContext,
    Severity,
)
from supply_shield.core.evaluator import EvaluationGate, EvaluationRequest, PackageEvaluator
from supply_shield.core.package_release import PackageRelease
from supply_shield.core.upstream_metadata import UpstreamMetadata
from supply_shield.policy import Policy

_SETTINGS = Settings(
    _env_file=None,
    osv_base_url="https://api.osv.dev",
    osv_max_retries=0,
    osv_backoff_factor=0.001,
)
_CONTEXT = RequestContext(project="demo")
_PACKAGE = PackageRef.of(Ecosystem.NPM, "zzzz-unique-pkg", "1.0.0")
_NOW = datetime(2024, 1, 1, tzinfo=UTC)


def _cache() -> MemoryCache:
    return MemoryCache.from_settings(_SETTINGS)


def _evaluator(
    analyzers: tuple[Analyzer, ...],
    *,
    cache: MemoryCache | None = None,
    revision: int = 0,
    timeout_seconds: float = 5.0,
    gate: EvaluationGate | None = None,
) -> PackageEvaluator:
    return PackageEvaluator(
        analyzers,
        Policy(),
        EvaluationRequest(
            cache=cache,
            revision=revision,
            timeout_seconds=timeout_seconds,
            gate=gate,
        ),
    )


class _Watch:
    def __init__(self, analyzer: Analyzer, calls: dict[str, int]) -> None:
        self.rule = analyzer.rule
        self._analyzer = analyzer
        self._calls = calls

    async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
        self._calls[self.rule] = self._calls.get(self.rule, 0) + 1
        return await self._analyzer.analyze(package, context)


def _quiet_metadata() -> UpstreamMetadata:
    published = _NOW - timedelta(days=400)
    versions = tuple(
        PackageRelease(version=f"1.0.{index}", published_at=published) for index in range(10)
    )
    return UpstreamMetadata(package=_PACKAGE, versions=versions, scripts={})


def _typosquatting() -> TyposquattingAnalyzer:
    source = PopularPackagesSource(
        name="fixture",
        url="https://example.test/popular",
        ranking="fixture",
        published_at=_NOW,
    )

    def index(ecosystem: Ecosystem, name: str) -> PopularIndex:
        popular = PopularPackages(
            ecosystem=ecosystem,
            generated_at=_NOW,
            source=source,
            packages=(name,),
        )
        return PopularIndex(popular)

    return TyposquattingAnalyzer(
        {
            Ecosystem.NPM: index(Ecosystem.NPM, "react"),
            Ecosystem.PYPI: index(Ecosystem.PYPI, "requests"),
        },
        TyposquattingAllowlist(),
    )


def test_decision_key_keeps_the_old_shape_and_adds_the_revision() -> None:
    package = PackageRef.of(Ecosystem.PYPI, "django", "4.2.0")

    assert decision_cache_key(package, "payments") == "decision:payments:pypi:django:4.2.0"
    assert (
        decision_cache_key(package, "payments", revision=3)
        == "decision:payments:pypi:django:4.2.0:r3"
    )


async def test_a_timeout_does_not_drop_the_other_detector() -> None:
    class _Slow:
        rule = "vulnerability"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del package, context
            await asyncio.sleep(2)
            return []

    class _Ready:
        rule = "install_scripts"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            return [
                Finding(
                    rule="install_scripts",
                    severity=Severity.LOW,
                    source="heuristics",
                    detail="install script",
                    package=package,
                )
            ]

    decision = await _evaluator((_Slow(), _Ready()), timeout_seconds=0.05).evaluate_package(
        _PACKAGE, _CONTEXT
    )

    assert decision.degraded is True
    assert decision.action is DecisionAction.WARN
    assert decision.findings[0].rule == "install_scripts"
    assert any("vulnerability" in reason for reason in decision.reasons)


async def test_one_detector_crashing_leaves_the_other_finding() -> None:
    class _Boom:
        rule = "known_malware"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del package, context
            raise RuntimeError("osv down")

    class _Ready:
        rule = "typosquatting"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            return [
                Finding(
                    rule="typosquatting",
                    severity=Severity.LOW,
                    source="typosquatting",
                    detail="weak lookalike",
                    package=package,
                )
            ]

    decision = await _evaluator((_Boom(), _Ready())).evaluate_package(_PACKAGE, _CONTEXT)

    assert decision.action is DecisionAction.BLOCK
    assert decision.degraded is True
    assert decision.findings[0].rule == "typosquatting"


async def test_a_degraded_decision_is_not_cached() -> None:
    calls = 0

    class _Boom:
        rule = "vulnerability"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal calls
            del package, context
            calls += 1
            raise RuntimeError("down")

    evaluator = _evaluator((_Boom(),), cache=_cache())
    first = await evaluator.evaluate_package(_PACKAGE, _CONTEXT)
    second = await evaluator.evaluate_package(_PACKAGE, _CONTEXT)

    assert first.degraded is True
    assert second.degraded is True
    assert calls == 2


async def test_a_new_policy_revision_does_not_reuse_the_decision() -> None:
    calls = 0

    class _Quiet:
        rule = "vulnerability"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal calls
            del package, context
            calls += 1
            return []

    cache = _cache()
    await _evaluator((_Quiet(),), cache=cache, revision=1).evaluate_package(_PACKAGE, _CONTEXT)
    await _evaluator((_Quiet(),), cache=cache, revision=2).evaluate_package(_PACKAGE, _CONTEXT)

    assert calls == 2


async def test_a_changed_dynamic_analysis_is_not_served_from_decision_cache() -> None:
    calls = 0

    class _Changing:
        rule = "vulnerability"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal calls
            del context
            calls += 1
            if calls == 1:
                return []
            return [
                Finding(
                    rule="vulnerability",
                    severity=Severity.CRITICAL,
                    source="osv",
                    detail="new advisory",
                    package=package,
                    advisory_ids=("GHSA-NEW-0001",),
                )
            ]

    evaluator = _evaluator((_Changing(),), cache=_cache())
    first = await evaluator.evaluate_package(_PACKAGE, _CONTEXT)
    second = await evaluator.evaluate_package(_PACKAGE, _CONTEXT)

    assert first.action is DecisionAction.ALLOW
    assert second.action is DecisionAction.BLOCK
    assert calls == 2


async def test_hot_cache_skips_detectors_and_stays_under_ten_milliseconds() -> None:
    class _Slow:
        rule = "vulnerability"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del package, context
            await asyncio.sleep(0.05)
            return []

    calls = 0

    class _Counted:
        rule = "vulnerability"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal calls
            calls += 1
            return await _Slow().analyze(package, context)

    evaluator = _evaluator((_Counted(),), cache=_cache())
    await evaluator.evaluate_package(_PACKAGE, _CONTEXT)
    samples: list[float] = []
    for _ in range(11):
        started = time.perf_counter()
        decision = await evaluator.evaluate_package(_PACKAGE, _CONTEXT)
        samples.append(time.perf_counter() - started)
        assert decision.action is DecisionAction.ALLOW
        assert decision.degraded is False

    assert calls == 1
    assert statistics.median(samples) < 0.01


async def test_concurrent_calls_share_one_run() -> None:
    started = 0
    release = asyncio.Event()

    class _Wait:
        rule = "vulnerability"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal started
            del package, context
            started += 1
            await release.wait()
            return []

    gate = EvaluationGate()
    evaluator = _evaluator((_Wait(),), cache=_cache(), gate=gate)

    async def both() -> None:
        await asyncio.gather(
            evaluator.evaluate_package(_PACKAGE, _CONTEXT),
            evaluator.evaluate_package(_PACKAGE, _CONTEXT),
        )

    pending = asyncio.create_task(both())
    for _ in range(50):
        if started == 1 and len(gate.inflight) == 1:
            await asyncio.sleep(0.05)
            break
        await asyncio.sleep(0.01)
    assert started == 1
    assert len(gate.inflight) == 1
    release.set()
    await pending
    assert started == 1


async def test_shared_gate_reuses_the_same_analyzer_instances_across_evaluators() -> None:
    started = 0
    entered = asyncio.Event()
    release = asyncio.Event()

    class _Wait:
        rule = "vulnerability"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal started
            del package, context
            started += 1
            entered.set()
            await release.wait()
            return []

    shared = _Wait()
    gate = EvaluationGate()
    first = _evaluator((shared,), cache=_cache(), gate=gate)
    second = _evaluator((shared,), cache=_cache(), gate=gate)
    first_task = asyncio.create_task(first.evaluate_package(_PACKAGE, _CONTEXT))
    await asyncio.wait_for(entered.wait(), timeout=1)
    second_task = asyncio.create_task(second.evaluate_package(_PACKAGE, _CONTEXT))
    await asyncio.sleep(0)
    try:
        assert started == 1
        assert len(gate.inflight) == 1
    finally:
        release.set()
        await asyncio.gather(first_task, second_task)


async def test_shared_gate_does_not_mix_different_analyzer_sets() -> None:
    first_started = asyncio.Event()
    second_started = asyncio.Event()
    release = asyncio.Event()

    class _SlowAllow:
        rule = "install_scripts"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del package, context
            first_started.set()
            await release.wait()
            return []

    class _Block:
        rule = "vulnerability"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            second_started.set()
            return [
                Finding(
                    rule="vulnerability",
                    severity=Severity.CRITICAL,
                    source="osv",
                    detail="proxy-only advisory",
                    package=package,
                )
            ]

    gate = EvaluationGate()
    allowing = _evaluator((_SlowAllow(),), cache=_cache(), gate=gate)
    blocking = _evaluator((_Block(),), cache=_cache(), gate=gate)
    first_task = asyncio.create_task(allowing.evaluate_package(_PACKAGE, _CONTEXT))
    await asyncio.wait_for(first_started.wait(), timeout=1)
    second_task = asyncio.create_task(blocking.evaluate_package(_PACKAGE, _CONTEXT))
    try:
        await asyncio.wait_for(second_started.wait(), timeout=1)
    finally:
        release.set()
        await asyncio.gather(first_task, second_task)

    second = await second_task
    assert second.action is DecisionAction.BLOCK


async def test_invalidating_an_advisory_drops_the_cached_decision() -> None:
    calls = 0

    class _Advisory:
        rule = "vulnerability"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal calls
            del context
            calls += 1
            return [
                Finding(
                    rule="vulnerability",
                    severity=Severity.LOW,
                    source="osv",
                    detail="low advisory",
                    package=package,
                    advisory_ids=("GHSA-1111-2222-3333",),
                )
            ]

    cache = _cache()
    evaluator = _evaluator((_Advisory(),), cache=cache)
    await evaluator.evaluate_package(_PACKAGE, _CONTEXT)
    removed = await cache.invalidate_advisory("GHSA-1111-2222-3333")
    await evaluator.evaluate_package(_PACKAGE, _CONTEXT)

    assert removed == 1
    assert calls == 2
    stored = await cache.get(decision_cache_key(_PACKAGE, _CONTEXT.project, revision=0))
    assert isinstance(stored, dict)


@respx.mock
async def test_all_detectors_run_again_when_decision_cache_is_disabled() -> None:
    route = respx.post("https://api.osv.dev/v1/querybatch").mock(
        return_value=httpx.Response(200, json={"results": [{"vulns": []}]})
    )
    metadata = _quiet_metadata()
    async with httpx.AsyncClient() as http:
        vulnerability, malware = build_osv_analyzers(http, _SETTINGS)
        real: tuple[Analyzer, ...] = (
            _typosquatting(),
            vulnerability,
            malware,
            CooldownAnalyzer(_SETTINGS, metadata),
            InstallScriptsAnalyzer(_SETTINGS, metadata),
            NewPackageAnalyzer(_SETTINGS, metadata),
        )
        calls: dict[str, int] = {}
        watched = tuple(_Watch(analyzer, calls) for analyzer in real)
        evaluator = _evaluator(watched, cache=_cache(), timeout_seconds=5)
        first = await evaluator.evaluate_package(_PACKAGE, _CONTEXT)
        second = await evaluator.evaluate_package(_PACKAGE, _CONTEXT)

    assert first.action is DecisionAction.ALLOW
    assert first.degraded is False
    assert first.findings == ()
    assert second == first
    assert set(calls) == {analyzer.rule for analyzer in real}
    assert all(count == 2 for count in calls.values())
    assert route.call_count == 1


async def test_an_invalid_cached_payload_is_treated_as_a_miss() -> None:
    calls = 0

    class _Quiet:
        rule = "vulnerability"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal calls
            del package, context
            calls += 1
            return []

    cache = _cache()
    await cache.set(
        decision_cache_key(_PACKAGE, _CONTEXT.project, revision=0),
        {"action": "not-a-decision"},
        kind=CacheKind.DECISIONS,
        package=_PACKAGE,
    )
    decision = await _evaluator((_Quiet(),), cache=cache).evaluate_package(_PACKAGE, _CONTEXT)

    assert calls == 1
    assert decision.action is DecisionAction.ALLOW


async def test_an_evaluation_that_outlives_a_policy_change_completes_under_the_current_policy() -> (
    None
):
    generation = {"value": 0}
    current = {"policy": Policy()}
    started = asyncio.Event()
    release = asyncio.Event()

    class _Gated:
        rule = "new_package"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            started.set()
            await release.wait()
            return [
                Finding(
                    rule="new_package",
                    severity=Severity.LOW,
                    source="test",
                    detail="published recently",
                    package=package,
                )
            ]

    strict = Policy.model_validate({"rules": {"new_package": {"mode": "block"}}})
    cache = _cache()
    evaluator = PackageEvaluator(
        (_Gated(),),
        Policy(),
        EvaluationRequest(
            cache=cache,
            revision=7,
            revision_at_start=0,
            get_current_revision=lambda: generation["value"],
            get_current_policy=lambda: current["policy"],
        ),
    )

    pending = asyncio.create_task(evaluator.evaluate_package(_PACKAGE, _CONTEXT))
    await started.wait()
    generation["value"] = 1
    current["policy"] = strict
    release.set()
    decision = await pending

    assert decision.action is DecisionAction.BLOCK, f"Stale decision served: {decision.action}"


async def test_a_stale_generation_without_a_rebuild_seam_fails_closed() -> None:
    generation = {"value": 0}
    started = asyncio.Event()
    release = asyncio.Event()

    class _Gated:
        rule = "vulnerability"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            started.set()
            await release.wait()
            return []

    evaluator = PackageEvaluator(
        (_Gated(),),
        Policy(),
        EvaluationRequest(
            revision=7,
            revision_at_start=0,
            get_current_revision=lambda: generation["value"],
        ),
    )

    pending = asyncio.create_task(evaluator.evaluate_package(_PACKAGE, _CONTEXT))
    await started.wait()
    generation["value"] = 1
    release.set()

    with pytest.raises(CacheInvalidationError):
        await pending


async def test_a_second_policy_change_during_the_retry_fails_closed() -> None:
    generation = {"value": 0}
    current = {"policy": Policy()}
    release1 = asyncio.Event()
    release2 = asyncio.Event()
    first_started = asyncio.Event()
    retry_started = asyncio.Event()
    calls = 0

    class _TwiceGated:
        rule = "new_package"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal calls
            del package, context
            calls += 1
            if calls == 1:
                first_started.set()
                await release1.wait()
            else:
                retry_started.set()
                await release2.wait()
            return [
                Finding(
                    rule="new_package",
                    severity=Severity.LOW,
                    source="test",
                    detail="published recently",
                    package=_PACKAGE,
                )
            ]

    strict = Policy.model_validate({"rules": {"new_package": {"mode": "block"}}})
    evaluator = PackageEvaluator(
        (_TwiceGated(),),
        Policy(),
        EvaluationRequest(
            revision=7,
            revision_at_start=0,
            get_current_revision=lambda: generation["value"],
            get_current_policy=lambda: current["policy"],
        ),
    )

    pending = asyncio.create_task(evaluator.evaluate_package(_PACKAGE, _CONTEXT))
    await first_started.wait()
    generation["value"] = 1
    current["policy"] = strict
    release1.set()
    await retry_started.wait()
    generation["value"] = 2
    release2.set()

    with pytest.raises(CacheInvalidationError):
        await pending
    assert calls == 2


async def test_cached_payload_roundtrips_through_json() -> None:
    class _Quiet:
        rule = "vulnerability"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del package, context
            return []

    cache = _cache()
    await _evaluator((_Quiet(),), cache=cache, revision=4).evaluate_package(_PACKAGE, _CONTEXT)
    raw = await cache.get(decision_cache_key(_PACKAGE, "demo", revision=4))

    assert isinstance(raw, dict)
    decision = PolicyDecision.model_validate(json.loads(json.dumps(raw)))
    assert decision.action is DecisionAction.ALLOW
    assert decision.degraded is False
