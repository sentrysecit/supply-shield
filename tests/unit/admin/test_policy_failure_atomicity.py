"""Fallos de invalidación y generación: la mutación no reporta éxito ni revive un ALLOW obsoleto."""

import asyncio
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast
from uuid import UUID

import httpx
import pytest
import redis.asyncio as redis
from fastapi import FastAPI
from structlog.typing import EventDict

from supply_shield.api.admin.decisions import MAX_PAGE_SIZE
from supply_shield.api.admin.sync import refresh_policy_exceptions
from supply_shield.cache.keys import decision_cache_key
from supply_shield.cache.redis import CacheInvalidationError, RedisCache
from supply_shield.config import Settings
from supply_shield.core import (
    DecisionAction,
    Ecosystem,
    Finding,
    PackageRef,
    RequestContext,
    Severity,
)
from supply_shield.core.evaluator import PackageEvaluator
from supply_shield.db.repository import (
    ExceptionDraft,
    ExceptionQuery,
    ExceptionRevocation,
    ExceptionStatus,
    SqlAdminRepository,
)
from supply_shield.policy import PolicyHolder
from supply_shield.proxy.enforcement import build_evaluator

URL = "/api/v1/admin/exceptions"
POLICY_URL = "/api/v1/admin/policy/reload"
LODASH = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.20")
EXPRESS = PackageRef.of(Ecosystem.NPM, "express", "4.18.2")
FRONTEND = RequestContext(project="frontend")
_NOW = datetime(2026, 11, 9, 15, 0, tzinfo=UTC)


class _FakeRedis:
    """Redis en memoria que guarda valores de verdad y puede fallar a demanda."""

    def __init__(self) -> None:
        self._values: dict[str, object] = {}
        self._sets: dict[str, set[str]] = {}
        self.fail_invalidation = False

    async def get(self, key: str) -> object | None:
        return self._values.get(key)

    async def setex(self, key: str, ttl: int, value: object) -> None:
        self._values[key] = value

    async def delete(self, *keys: str) -> int:
        if self.fail_invalidation:
            msg = "redis down"
            raise ConnectionError(msg)
        deleted = sum(1 for key in keys if self._values.pop(key, None) is not None)
        for name in list(self._sets):
            self._sets[name].difference_update(keys)
            if not self._sets[name]:
                del self._sets[name]
        return deleted

    async def smembers(self, name: str) -> set[str]:
        if self.fail_invalidation:
            msg = "redis down"
            raise ConnectionError(msg)
        return set(self._sets.get(name, ()))

    async def sadd(self, name: str, *keys: str) -> None:
        self._sets.setdefault(name, set()).update(keys)

    async def expire(self, name: str, ttl: int) -> None:
        return None

    async def close(self) -> None:
        return None

    def scan_iter(self, *, match: str) -> AsyncIterator[str]:
        async def _iter() -> AsyncIterator[str]:
            if self.fail_invalidation:
                msg = "redis down"
                raise ConnectionError(msg)
            prefix = match[:-1]
            for key in [k for k in self._values if k.startswith(prefix)]:
                yield key

        return _iter()


class _Dual:
    """Detector controlable: su hallazgo aparece solo cuando la prueba lo exige."""

    rule = "cooldown"
    decision_cacheable = True

    def __init__(self) -> None:
        self.finds = False
        self.calls = 0
        self.release: asyncio.Event | None = None

    async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
        del context
        self.calls += 1
        if self.release is not None:
            await self.release.wait()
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


_State = tuple[Settings, RedisCache, _FakeRedis]


def _body(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "project": "frontend",
        "package": {"ecosystem": "npm", "name": "lodash", "version": "4.17.20"},
        "advisory": "GHSA-35jh-r3h4-6jhm",
        "rule": "vulnerability",
        "justification": "La función afectada no se usa; migración en JIRA-123.",
        "author": "equipo-seguridad",
        "expires": (_NOW.date() + timedelta(days=30)).isoformat(),
    }
    body.update(overrides)
    return body


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _write(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


@pytest.fixture
def redis_state(admin_app: FastAPI, admin_settings: Callable[..., Settings]) -> _State:
    """Ajustes, caché Redis real sobre el falso y el falso, ya instalados en la app."""
    fake = _FakeRedis()
    cache = RedisCache(cast("redis.Redis", fake))
    admin_app.state.decision_cache = cache
    return admin_settings(), cache, fake


def _evaluator(app: FastAPI, settings: Settings, detector: _Dual) -> PackageEvaluator:
    app.state.analyzers = (detector,)
    return build_evaluator(app, settings, None)


def _key(
    app: FastAPI, holder: PolicyHolder, settings: Settings, package: PackageRef = LODASH
) -> str:
    """Clave de un evaluador construido ahora: fingerprint, analizadores, umbrales y generación."""
    identity = app.state.analyzer_identity
    revision = (
        f"{holder.fingerprint}:a{identity}"
        f":t{settings.typosquatting_report_threshold}"
        f":m{settings.typosquatting_medium_threshold}"
        f":h{settings.typosquatting_high_threshold}"
        f":c{settings.typosquatting_critical_threshold}"
        f":g{holder.revision}"
    )
    return decision_cache_key(package, FRONTEND.project, revision=revision)


async def _settle(detector: _Dual, calls: int) -> None:
    for _ in range(200):
        if detector.calls >= calls:
            return
        await asyncio.sleep(0.005)


async def test_reload_publishes_the_new_policy_even_if_invalidation_fails(  # noqa: PLR0913, PLR0917 - fixtures inyectadas por pytest
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    policy_file: Path,
    redis_state: _State,
    admin_logs: list[EventDict],
) -> None:
    settings, cache, fake = redis_state
    detector = _Dual()

    evaluator = _evaluator(admin_app, settings, detector)
    allow = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert allow.action is DecisionAction.ALLOW
    stale_key = _key(admin_app, holder, settings)
    assert await cache.get(stale_key) is not None
    fingerprint = holder.fingerprint
    revision = holder.revision

    fake.fail_invalidation = True
    original = _read(policy_file)
    _write(policy_file, "rules:\n  vulnerability:\n    severity_threshold: high\n")

    response = await admin.post(POLICY_URL)

    assert response.status_code == httpx.codes.OK
    assert holder.fingerprint != fingerprint
    assert holder.revision > revision
    assert await cache.get(stale_key) is not None
    assert any(entry["event"] == "admin.policy_reload_cache_clear_failed" for entry in admin_logs)
    _write(policy_file, original)


async def test_a_stale_allow_is_not_revived_after_recovery_and_a_to_b_to_a(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    policy_file: Path,
    redis_state: _State,
) -> None:
    settings, cache, fake = redis_state
    detector = _Dual()
    original = _read(policy_file)
    fingerprint = holder.fingerprint

    evaluator = _evaluator(admin_app, settings, detector)
    allow = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert allow.action is DecisionAction.ALLOW
    stale_key = _key(admin_app, holder, settings)

    fake.fail_invalidation = True
    _write(policy_file, "rules:\n  vulnerability:\n    severity_threshold: high\n")
    published = await admin.post(POLICY_URL)
    assert published.status_code == httpx.codes.OK
    assert holder.fingerprint != fingerprint
    assert await cache.get(stale_key) is not None

    fake.fail_invalidation = False
    _write(policy_file, original)
    recovered = await admin.post(POLICY_URL, json={})
    assert recovered.status_code == httpx.codes.OK
    assert holder.fingerprint == fingerprint
    assert await cache.get(stale_key) is None

    evaluator = _evaluator(admin_app, settings, detector)
    detector.finds = True
    after = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert after.action is DecisionAction.BLOCK


async def test_exception_create_reports_the_saved_id_when_cleanup_fails(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    redis_state: _State,
    admin_logs: list[EventDict],
) -> None:
    settings, cache, fake = redis_state
    detector = _Dual()

    evaluator = _evaluator(admin_app, settings, detector)
    allow = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert allow.action is DecisionAction.ALLOW
    stale_key = _key(admin_app, holder, settings)
    assert await cache.get(stale_key) is not None

    fake.fail_invalidation = True
    response = await admin.post(URL, json=_body())

    assert response.status_code == httpx.codes.CREATED
    exception_id = response.json()["id"]
    assert UUID(exception_id) in holder.dynamic_exceptions
    assert await cache.get(stale_key) is not None
    assert any(
        entry["event"] == "admin.exception_cache_flush_failed"
        and entry.get("exception_id") == exception_id
        for entry in admin_logs
    )


async def test_exception_revoke_reports_the_revocation_when_cleanup_fails(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    redis_state: _State,
    admin_logs: list[EventDict],
) -> None:
    settings, _cache, fake = redis_state
    detector = _Dual()

    evaluator = _evaluator(admin_app, settings, detector)
    allow = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert allow.action is DecisionAction.ALLOW
    created = (await admin.post(URL, json=_body())).json()

    evaluator = _evaluator(admin_app, settings, detector)
    await evaluator.evaluate_package(LODASH, FRONTEND)

    fake.fail_invalidation = True
    response = await admin.post(
        f"{URL}/{created['id']}/revoke",
        json={"revoked_by": "ciso", "reason": "La migración ya terminó."},
    )

    assert response.status_code == httpx.codes.OK
    assert response.json()["status"] == "revoked"
    assert holder.dynamic_exceptions == {}
    assert any(entry["event"] == "admin.exception_cache_flush_failed" for entry in admin_logs)


async def test_a_conflicting_revoke_stays_a_conflict_when_cleanup_fails(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    repository: SqlAdminRepository,
    redis_state: _State,
) -> None:
    settings, _cache, fake = redis_state
    detector = _Dual()

    evaluator = _evaluator(admin_app, settings, detector)
    allow = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert allow.action is DecisionAction.ALLOW
    created = (await admin.post(URL, json=_body())).json()

    await repository.revoke_exception(
        UUID(created["id"]), ExceptionRevocation(revoked_by="otra-replica", reason="x")
    )
    fake.fail_invalidation = True

    response = await admin.post(
        f"{URL}/{created['id']}/revoke",
        json={"revoked_by": "ciso", "reason": "Ya la revocó otra réplica."},
    )

    assert response.status_code == httpx.codes.CONFLICT
    assert holder.dynamic_exceptions == {}


async def test_a_failed_cleanup_does_not_leave_a_duplicated_active_exception(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    repository: SqlAdminRepository,
    redis_state: _State,
) -> None:
    _settings, _cache, fake = redis_state
    fake.fail_invalidation = True

    created = await admin.post(URL, json=_body())
    assert created.status_code == httpx.codes.CREATED
    exception_id = created.json()["id"]

    fetched = await admin.get(f"{URL}/{exception_id}")
    assert fetched.status_code == httpx.codes.OK
    assert fetched.json()["id"] == exception_id

    revoked = await admin.post(
        f"{URL}/{exception_id}/revoke",
        json={"revoked_by": "ciso", "reason": "La migración ya terminó."},
    )
    assert revoked.status_code == httpx.codes.OK
    assert holder.dynamic_exceptions == {}

    rows = await repository.list_exceptions(
        ExceptionQuery(today=_NOW.date(), limit=MAX_PAGE_SIZE, offset=0)
    )
    assert len(rows) == 1
    assert rows[0].status(_NOW.date()) is ExceptionStatus.REVOKED


async def test_a_pending_evaluation_across_create_and_revoke_completes_under_the_current_policy(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    redis_state: _State,
) -> None:
    settings, cache, _fake = redis_state
    detector = _Dual()
    evaluator = _evaluator(admin_app, settings, detector)

    detector.release = asyncio.Event()
    detector.finds = False
    pending = asyncio.create_task(evaluator.evaluate_package(LODASH, FRONTEND))
    await _settle(detector, 1)

    key = _key(admin_app, holder, settings)
    created = (await admin.post(URL, json=_body())).json()
    revoked = await admin.post(
        f"{URL}/{created['id']}/revoke",
        json={"revoked_by": "ciso", "reason": "La migración ya terminó."},
    )
    assert revoked.status_code == 200
    assert holder.dynamic_exceptions == {}

    detector.release.set()
    decision = await pending
    assert decision.action is DecisionAction.ALLOW
    assert detector.calls == 2
    assert await cache.get(key) is None

    evaluator = _evaluator(admin_app, settings, detector)
    after = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert after.action is DecisionAction.ALLOW
    assert detector.calls == 2
    assert await cache.get(_key(admin_app, holder, settings)) is not None


async def test_equal_configurations_share_one_cached_decision(
    admin_app: FastAPI,
    holder: PolicyHolder,
    redis_state: _State,
) -> None:
    settings, cache, _fake = redis_state
    detector = _Dual()

    first = _evaluator(admin_app, settings, detector)
    decision = await first.evaluate_package(LODASH, FRONTEND)
    assert decision.action is DecisionAction.ALLOW
    stored = await cache.get(_key(admin_app, holder, settings))
    assert stored is not None
    assert detector.calls == 1

    second = _evaluator(admin_app, settings, detector)
    again = await second.evaluate_package(LODASH, FRONTEND)
    assert again.action is DecisionAction.ALLOW
    assert detector.calls == 1


async def test_targeted_invalidation_keeps_unrelated_decisions(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    redis_state: _State,
) -> None:
    settings, cache, _fake = redis_state
    detector = _Dual()
    evaluator = _evaluator(admin_app, settings, detector)

    await evaluator.evaluate_package(LODASH, FRONTEND)
    await evaluator.evaluate_package(EXPRESS, FRONTEND)
    lodash_key = _key(admin_app, holder, settings)
    express_key = _key(admin_app, holder, settings, EXPRESS)

    created = (await admin.post(URL, json=_body())).json()

    assert await cache.get(lodash_key) is None
    assert await cache.get(express_key) is not None

    evaluator = _evaluator(admin_app, settings, detector)
    await evaluator.evaluate_package(LODASH, FRONTEND)
    await evaluator.evaluate_package(EXPRESS, FRONTEND)
    lodash_key = _key(admin_app, holder, settings)
    express_key = _key(admin_app, holder, settings, EXPRESS)

    revoked = await admin.post(
        f"{URL}/{created['id']}/revoke",
        json={"revoked_by": "ciso", "reason": "La migración ya terminó."},
    )

    assert revoked.status_code == 200
    assert await cache.get(lodash_key) is None
    assert await cache.get(express_key) is not None


async def test_replica_sync_does_not_report_success_when_cleanup_fails(
    admin_app: FastAPI,
    holder: PolicyHolder,
    repository: SqlAdminRepository,
    redis_state: _State,
) -> None:
    settings, _cache, fake = redis_state
    detector = _Dual()

    created = await repository.create_exception(
        ExceptionDraft(
            advisory="GHSA-35jh-r3h4-6jhm",
            justification="no explotable aquí",
            author="seguridad",
            expires=_NOW.date() + timedelta(days=30),
        )
    )
    holder.put_exception(created.id, created.to_policy_exception())
    evaluator = _evaluator(admin_app, settings, detector)
    allow = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert allow.action is DecisionAction.ALLOW

    await repository.revoke_exception(
        created.id, ExceptionRevocation(revoked_by="otra-replica", reason="x")
    )
    fake.fail_invalidation = True

    with pytest.raises(CacheInvalidationError):
        await refresh_policy_exceptions(holder, repository, today=_NOW.date(), app=admin_app)
