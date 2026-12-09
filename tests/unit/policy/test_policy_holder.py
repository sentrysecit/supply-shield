"""Política activa del proceso: cambios atómicos, revisión y lectura del archivo."""

import asyncio
import hashlib
from datetime import UTC, date, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from supply_shield.cache import MemoryCache
from supply_shield.cache.keys import decision_cache_key
from supply_shield.config import Settings
from supply_shield.core import Ecosystem, PackageRef, RequestContext, Severity
from supply_shield.core.analyzer import Analyzer
from supply_shield.core.enums import DecisionAction
from supply_shield.core.evaluator import EvaluationRequest, PackageEvaluator
from supply_shield.core.finding import Finding
from supply_shield.core.policy_decision import PolicyDecision
from supply_shield.policy import (
    Policy,
    PolicyException,
    PolicyHolder,
    PolicyLoadError,
    Rule,
    RuleMode,
    default_source,
    read_policy_file,
)

NOW = datetime(2026, 11, 9, tzinfo=UTC)

FILE_EXCEPTION = PolicyException(
    advisory="CVE-FILE",
    justification="del archivo",
    author="yaml",
    expires=date(2026, 12, 31),
)


def _api_exception(advisory: str) -> PolicyException:
    return PolicyException(
        package=PackageRef.of(Ecosystem.NPM, "lodash", "4.17.20"),
        advisory=advisory,
        justification="de la API",
        author="admin",
        expires=date(2026, 12, 31),
    )


def _holder(policy: Policy | None = None) -> PolicyHolder:
    base = policy or Policy(exceptions=(FILE_EXCEPTION,))
    return PolicyHolder(base, default_source(Path("policy.yaml"), now=NOW))


def _allow_analyzer() -> Analyzer:
    class _Allow:
        rule = "test_allow"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            return []

    return _Allow()


def _block_analyzer() -> Analyzer:
    class _Block:
        rule = "test_block"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            return [
                Finding(
                    rule="test_block",
                    severity=Severity.HIGH,
                    source="test",
                    detail="blocked",
                    package=package,
                )
            ]

    return _Block()


def _warn_analyzer() -> Analyzer:
    class _Warn:
        rule = "new_package"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            return [
                Finding(
                    rule="new_package",
                    severity=Severity.LOW,
                    source="test",
                    detail="published recently",
                    package=package,
                )
            ]

    return _Warn()


def _build_evaluator(
    holder: PolicyHolder, analyzers: tuple[Analyzer, ...], cache: MemoryCache
) -> PackageEvaluator:
    """Mirror production build_evaluator: current policy, fingerprint and rebuild seam."""
    return PackageEvaluator(
        analyzers,
        holder.current,
        EvaluationRequest(
            cache=cache,
            revision=holder.fingerprint,
            revision_at_start=holder.revision,
            get_current_revision=lambda: holder.revision,
            get_current_policy=lambda: holder.current,
        ),
    )


def test_fingerprint_is_equal_for_identical_policies() -> None:
    """Dos holders con la misma política base y excepciones tienen el mismo fingerprint."""
    holder1 = _holder()
    holder2 = _holder()

    assert holder1.fingerprint == holder2.fingerprint


def test_fingerprint_changes_when_exception_is_added() -> None:
    """Agregar una excepción cambia el fingerprint."""
    holder1 = _holder()
    holder2 = _holder()
    exception_id = uuid4()
    holder2.put_exception(exception_id, _api_exception("CVE-NEW"))

    assert holder1.fingerprint != holder2.fingerprint


def test_fingerprint_changes_when_exception_is_removed() -> None:
    """Quitar una excepción cambia el fingerprint respecto al estado con la excepción."""
    holder = _holder()
    exception_id = uuid4()
    holder.put_exception(exception_id, _api_exception("CVE-1"))
    fingerprint_with_exception = holder.fingerprint
    holder.remove_exception(exception_id)

    assert holder.fingerprint != fingerprint_with_exception


def test_fingerprint_changes_when_base_policy_changes() -> None:
    """Cambiar la política base (reglas) cambia el fingerprint."""
    holder1 = _holder()
    holder2 = _holder()
    edited = Policy.model_validate({"rules": {"new_package": {"mode": "log"}}})
    holder2.replace_base(edited, default_source(Path("other.yaml"), now=NOW))

    assert holder1.fingerprint != holder2.fingerprint


def test_fingerprint_stable_after_replace_dynamic_with_same_exceptions() -> None:
    """replace_dynamic con las mismas excepciones no cambia el fingerprint."""
    holder1 = _holder()
    holder2 = _holder()
    exception_id = uuid4()
    exc = _api_exception("CVE-1")
    holder1.put_exception(exception_id, exc)
    holder2.put_exception(exception_id, exc)
    holder2.replace_dynamic({exception_id: exc})

    assert holder1.fingerprint == holder2.fingerprint


def test_fingerprint_changes_after_replace_dynamic_with_different_exceptions() -> None:
    """replace_dynamic con excepciones diferentes cambia el fingerprint."""
    holder1 = _holder()
    holder2 = _holder()
    exception_id = uuid4()
    holder1.put_exception(exception_id, _api_exception("CVE-1"))
    holder2.put_exception(exception_id, _api_exception("CVE-1"))
    holder2.replace_dynamic({exception_id: _api_exception("CVE-2")})

    assert holder1.fingerprint != holder2.fingerprint


def test_starts_with_the_base_policy() -> None:
    holder = _holder()

    assert holder.current == holder.base
    assert holder.revision == 0
    assert holder.dynamic_exceptions == {}
    assert holder.source.origin == "default"
    assert holder.source.sha256 is None


def test_api_exceptions_go_after_the_file_ones() -> None:
    holder = _holder()
    first, second = uuid4(), uuid4()

    holder.put_exception(first, _api_exception("CVE-1"))
    holder.put_exception(second, _api_exception("CVE-2"))

    assert [exc.advisory for exc in holder.current.exceptions] == ["CVE-FILE", "CVE-1", "CVE-2"]
    assert holder.base.exceptions == (FILE_EXCEPTION,)
    assert holder.revision == 2
    assert set(holder.dynamic_exceptions) == {first, second}


def test_put_with_the_same_id_replaces_the_exception() -> None:
    holder = _holder()
    exception_id = uuid4()

    holder.put_exception(exception_id, _api_exception("CVE-1"))
    holder.put_exception(exception_id, _api_exception("CVE-2"))

    assert [exc.advisory for exc in holder.current.exceptions] == ["CVE-FILE", "CVE-2"]


def test_remove_drops_the_exception_and_bumps_the_revision() -> None:
    holder = _holder()
    exception_id = uuid4()
    holder.put_exception(exception_id, _api_exception("CVE-1"))

    assert holder.remove_exception(exception_id) is True
    assert holder.current.exceptions == (FILE_EXCEPTION,)
    assert holder.revision == 2


def test_removing_an_unknown_exception_changes_nothing() -> None:
    holder = _holder()
    before = holder.current

    assert holder.remove_exception(uuid4()) is False
    assert holder.current is before
    assert holder.revision == 0


def test_replace_dynamic_swaps_every_api_exception() -> None:
    holder = _holder()
    holder.put_exception(uuid4(), _api_exception("CVE-OLD"))
    fresh = uuid4()

    holder.replace_dynamic({fresh: _api_exception("CVE-NEW")})

    assert [exc.advisory for exc in holder.current.exceptions] == ["CVE-FILE", "CVE-NEW"]
    assert list(holder.dynamic_exceptions) == [fresh]


def test_replace_dynamic_with_the_same_exceptions_keeps_the_revision() -> None:
    holder = _holder()
    exception_id = uuid4()
    holder.put_exception(exception_id, _api_exception("CVE-1"))
    before = holder.current

    changed = holder.replace_dynamic({exception_id: _api_exception("CVE-1")})

    assert changed is False
    assert holder.current is before
    assert holder.revision == 1


def test_replace_base_keeps_the_api_exceptions() -> None:
    holder = _holder()
    holder.put_exception(uuid4(), _api_exception("CVE-1"))
    edited = Policy.model_validate({"rules": {"new_package": {"mode": "log"}}})
    source = default_source(Path("other.yaml"), now=NOW)

    holder.replace_base(edited, source)

    assert holder.current.rules[Rule.NEW_PACKAGE].mode is RuleMode.LOG
    assert [exc.advisory for exc in holder.current.exceptions] == ["CVE-1"]
    assert holder.source is source


def test_dynamic_exceptions_is_a_copy() -> None:
    holder = _holder()
    holder.put_exception(uuid4(), _api_exception("CVE-1"))

    copy = dict(holder.dynamic_exceptions)
    copy.clear()

    assert len(holder.dynamic_exceptions) == 1


def test_read_policy_file_returns_the_policy_and_its_hash(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("rules:\n  cooldown:\n    mode: warn\n", encoding="utf-8")

    policy, source = read_policy_file(path, now=NOW)

    assert policy.rules[Rule.COOLDOWN].mode is RuleMode.WARN
    assert source.origin == "file"
    assert source.path == str(path)
    assert source.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert source.loaded_at == NOW


def test_read_policy_file_uses_the_real_clock_by_default(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("", encoding="utf-8")

    _policy, source = read_policy_file(path)

    assert source.loaded_at.tzinfo is not None
    assert default_source(path).loaded_at.tzinfo is not None


def test_read_policy_file_rejects_bytes_that_are_not_utf8(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_bytes(b"\xff\xfe")

    with pytest.raises(PolicyLoadError, match="UTF-8"):
        read_policy_file(path)


def test_read_policy_file_propagates_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        read_policy_file(tmp_path / "missing.yaml")


def test_evaluator_key_differs_after_policy_change() -> None:
    """Cache key for the same package/project differs after policy content change."""
    package = PackageRef.of(Ecosystem.NPM, "test-pkg", "1.0.0")
    context_project = "test-project"

    holder = _holder()
    fp1 = holder.fingerprint
    key1 = decision_cache_key(package, context_project, revision=fp1)

    holder.put_exception(uuid4(), _api_exception("CVE-NEW"))
    fp2 = holder.fingerprint
    key2 = decision_cache_key(package, context_project, revision=fp2)

    assert fp1 != fp2
    assert key1 != key2


async def test_evaluator_key_equal_after_identical_reload() -> None:
    """Cache key for the same package/project is equal after reloading identical content."""
    package = PackageRef.of(Ecosystem.NPM, "test-pkg", "1.0.0")
    context_project = "test-project"

    holder = _holder()
    fp1 = holder.fingerprint
    key1 = decision_cache_key(package, context_project, revision=fp1)

    holder.replace_base(holder.base, holder.source)
    fp2 = holder.fingerprint
    key2 = decision_cache_key(package, context_project, revision=fp2)

    assert fp1 == fp2
    assert key1 == key2


async def test_stale_allow_never_returned_after_policy_change() -> None:
    """An 'allow' cached under old fingerprint is never returned after policy changes."""
    package = PackageRef.of(Ecosystem.NPM, "test-pkg", "1.0.0")
    context = RequestContext(project="test-project")
    cache = MemoryCache.from_settings(Settings(_env_file=None))

    holder = _holder()
    fp1 = holder.fingerprint
    key1 = decision_cache_key(package, context.project, revision=f"{fp1}:g0")

    evaluator1 = _build_evaluator(holder, (_allow_analyzer(),), cache)
    decision1 = await evaluator1.evaluate_package(package, context)
    assert decision1.action == DecisionAction.ALLOW

    cached = await cache.get(key1)
    assert cached is not None

    holder.put_exception(uuid4(), _api_exception("CVE-BLOCK"))
    fp2 = holder.fingerprint
    key2 = decision_cache_key(package, context.project, revision=f"{fp2}:g1")
    assert fp1 != fp2
    assert key1 != key2

    evaluator2 = _build_evaluator(holder, (_block_analyzer(),), cache)
    decision2 = await evaluator2.evaluate_package(package, context)

    assert decision2.action != DecisionAction.ALLOW, f"Expected not ALLOW, got {decision2.action}"
    assert await cache.get(key2) is not None


async def test_a_concurrent_evaluation_completes_under_the_current_policy() -> None:
    """An in-flight evaluation is retried under the policy active when it finishes."""
    package = PackageRef.of(Ecosystem.NPM, "test-pkg", "1.0.0")
    context = RequestContext(project="test-project")
    cache = MemoryCache.from_settings(Settings(_env_file=None))

    holder = _holder()
    fp_before = holder.fingerprint
    key_before = decision_cache_key(package, context.project, revision=f"{fp_before}:g0")

    barrier = asyncio.Barrier(2)

    async def eval_with_barrier() -> PolicyDecision:
        evaluator = _build_evaluator(holder, (_warn_analyzer(),), cache)
        await barrier.wait()
        return await evaluator.evaluate_package(package, context)

    async def reload_at_barrier() -> None:
        await barrier.wait()
        edited = Policy.model_validate({"rules": {"new_package": {"mode": "block"}}})
        holder.replace_base(edited, default_source(Path("other.yaml"), now=NOW))

    eval_task = asyncio.create_task(eval_with_barrier())
    reload_task = asyncio.create_task(reload_at_barrier())

    decision = await eval_task
    await reload_task

    fp_after = holder.fingerprint
    key_after = decision_cache_key(package, context.project, revision=f"{fp_after}:g1")

    assert fp_before != fp_after
    assert key_before != key_after
    assert decision.action is DecisionAction.BLOCK, f"Stale decision served: {decision.action}"
    assert await cache.get(key_before) is None

    evaluator2 = _build_evaluator(holder, (_allow_analyzer(),), cache)
    await evaluator2.evaluate_package(package, context)
    assert await cache.get(key_after) is not None


async def test_a_revoked_state_does_not_reuse_the_previous_cache_key() -> None:
    """Revoking an exception must not revive an allow cached under the earlier key."""
    package = PackageRef.of(Ecosystem.NPM, "test-pkg", "1.0.0")
    context = RequestContext(project="test-project")
    cache = MemoryCache.from_settings(Settings(_env_file=None))

    holder = _holder()
    fp0 = holder.fingerprint
    key0 = decision_cache_key(package, context.project, revision=f"{fp0}:g0")

    evaluator = _build_evaluator(holder, (_allow_analyzer(),), cache)
    allow = await evaluator.evaluate_package(package, context)
    assert allow.action == DecisionAction.ALLOW
    assert await cache.get(key0) is not None

    exception_id = uuid4()
    holder.put_exception(exception_id, _api_exception("CVE-BLOCK"))
    holder.remove_exception(exception_id)
    assert holder.fingerprint == fp0

    evaluator = _build_evaluator(holder, (_block_analyzer(),), cache)
    after = await evaluator.evaluate_package(package, context)

    assert after.action is not DecisionAction.ALLOW, f"Stale allow served: {after.action}"
    assert [finding.rule for finding in after.findings] == ["test_block"]
