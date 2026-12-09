"""Crear, revocar, sincronizar y recargar la política no reviven una decisión obsoleta."""

from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from uuid import UUID

import httpx
from fastapi import FastAPI

from supply_shield.api.admin import sync
from supply_shield.cache.keys import decision_cache_key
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
from supply_shield.db.repository import ExceptionDraft, ExceptionRevocation, SqlAdminRepository
from supply_shield.policy import PolicyHolder
from supply_shield.proxy.enforcement import build_evaluator

URL = "/api/v1/admin/exceptions"
POLICY_URL = "/api/v1/admin/policy/reload"
LODASH = PackageRef.of(Ecosystem.NPM, "lodash", "4.17.20")
FRONTEND = RequestContext(project="frontend")
_NOW = datetime(2026, 11, 9, 15, 0, tzinfo=UTC)


class _Dual:
    """Detector cuyo hallazgo aparece solo cuando la configuración de la réplica lo exige."""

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


def _harness(app: FastAPI, settings: Settings) -> tuple[PackageEvaluator, _Dual]:
    detector = _Dual()
    app.state.analyzers = (detector,)
    return build_evaluator(app, settings, None), detector


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _write(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


def _decision_key(
    app: FastAPI, holder: PolicyHolder, settings: Settings, package: PackageRef = LODASH
) -> str:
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


async def test_creating_an_exception_drops_the_decision_of_its_package(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    admin_settings: Callable[..., Settings],
) -> None:
    evaluator, detector = _harness(admin_app, admin_settings())
    fingerprint = holder.fingerprint

    detector.finds = False
    await evaluator.evaluate_package(LODASH, FRONTEND)
    settings = admin_settings()
    assert (
        await admin_app.state.decision_cache.get(_decision_key(admin_app, holder, settings))
        is not None
    )

    response = await admin.post(URL, json=_body())

    assert response.status_code == httpx.codes.CREATED
    assert holder.fingerprint != fingerprint
    identity = admin_app.state.analyzer_identity
    assert (
        await admin_app.state.decision_cache.get(
            decision_cache_key(
                LODASH,
                FRONTEND.project,
                revision=f"{fingerprint}:a{identity}:t{settings.typosquatting_report_threshold}:m{settings.typosquatting_medium_threshold}:h{settings.typosquatting_high_threshold}:c{settings.typosquatting_critical_threshold}",
            )
        )
        is None
    )


async def test_a_revoked_exception_does_not_serve_a_pre_finding_allow(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    admin_settings: Callable[..., Settings],
) -> None:
    evaluator, detector = _harness(admin_app, admin_settings())
    fingerprint = holder.fingerprint

    detector.finds = False
    allow = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert allow.action is DecisionAction.ALLOW

    detector.finds = True
    created = (await admin.post(URL, json=_body())).json()

    response = await admin.post(
        f"{URL}/{created['id']}/revoke",
        json={"revoked_by": "ciso", "reason": "La migración ya terminó."},
    )

    assert response.status_code == httpx.codes.OK
    assert holder.fingerprint == fingerprint
    # Nuevo evaluador tras la mutación de política (como hace build_evaluator por petición)
    evaluator, detector = _harness(admin_app, admin_settings())
    detector.finds = True
    after = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert after.action is DecisionAction.BLOCK
    assert [finding.rule for finding in after.findings] == ["cooldown"]


async def test_revoking_an_exception_leaves_unrelated_decisions_intact(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    admin_settings: Callable[..., Settings],
) -> None:
    evaluator, detector = _harness(admin_app, admin_settings())
    other = PackageRef.of(Ecosystem.NPM, "express", "4.18.2")

    detector.finds = False
    await evaluator.evaluate_package(LODASH, FRONTEND)
    await evaluator.evaluate_package(other, FRONTEND)
    settings = admin_settings()
    other_key = _decision_key(admin_app, holder, settings, other)

    created = (await admin.post(URL, json=_body())).json()
    await admin.post(
        f"{URL}/{created['id']}/revoke",
        json={"revoked_by": "ciso", "reason": "La migración ya terminó."},
    )

    assert (
        await admin_app.state.decision_cache.get(_decision_key(admin_app, holder, settings)) is None
    )
    assert await admin_app.state.decision_cache.get(other_key) is not None


async def test_a_conflicting_revoke_also_drops_the_stale_decision(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    repository: SqlAdminRepository,
    admin_settings: Callable[..., Settings],
) -> None:
    evaluator, detector = _harness(admin_app, admin_settings())
    fingerprint = holder.fingerprint

    detector.finds = False
    await evaluator.evaluate_package(LODASH, FRONTEND)

    created = (await admin.post(URL, json=_body())).json()
    exception_id = UUID(created["id"])
    await repository.revoke_exception(
        exception_id, ExceptionRevocation(revoked_by="otra-replica", reason="x")
    )

    response = await admin.post(
        f"{URL}/{created['id']}/revoke",
        json={"revoked_by": "ciso", "reason": "Ya la revocó otra réplica."},
    )

    assert response.status_code == httpx.codes.CONFLICT
    assert holder.fingerprint == fingerprint
    # Nuevo evaluador tras la mutación de política (como hace build_evaluator por petición)
    evaluator, detector = _harness(admin_app, admin_settings())
    detector.finds = True
    after = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert after.action is DecisionAction.BLOCK


async def test_a_refresh_that_drops_a_revoked_exception_invalidates_its_decisions(
    admin_app: FastAPI,
    holder: PolicyHolder,
    repository: SqlAdminRepository,
    admin_settings: Callable[..., Settings],
) -> None:
    created = await repository.create_exception(
        ExceptionDraft(
            advisory="GHSA-35jh-r3h4-6jhm",
            justification="no explotable aquí",
            author="seguridad",
            expires=date(2099, 1, 1),
        )
    )
    holder.put_exception(created.id, created.to_policy_exception())

    evaluator, detector = _harness(admin_app, admin_settings())
    detector.finds = False
    allow = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert allow.action is DecisionAction.ALLOW

    await repository.revoke_exception(
        created.id, ExceptionRevocation(revoked_by="otra-replica", reason="x")
    )
    await sync.refresh_policy_exceptions(holder, repository, today=_NOW.date(), app=admin_app)

    # Nuevo evaluador tras el refresh (como hace build_evaluator por petición)
    evaluator, detector = _harness(admin_app, admin_settings())
    detector.finds = True
    after = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert after.action is DecisionAction.BLOCK
    assert [finding.rule for finding in after.findings] == ["cooldown"]


async def test_a_policy_rollback_does_not_serve_a_stale_decision(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    policy_file: Path,
    admin_settings: Callable[..., Settings],
) -> None:
    evaluator, detector = _harness(admin_app, admin_settings())
    original = _read(policy_file)
    fingerprint = holder.fingerprint

    detector.finds = False
    allow = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert allow.action is DecisionAction.ALLOW

    _write(policy_file, "rules:\n  vulnerability:\n    severity_threshold: high\n")
    assert (await admin.post(POLICY_URL)).status_code == httpx.codes.OK

    detector.finds = True
    _write(policy_file, original)
    assert (await admin.post(POLICY_URL)).status_code == httpx.codes.OK

    assert holder.fingerprint == fingerprint
    # Nuevo evaluador tras las recargas de política (como hace build_evaluator por petición)
    evaluator, detector = _harness(admin_app, admin_settings())
    detector.finds = True
    after = await evaluator.evaluate_package(LODASH, FRONTEND)
    assert after.action is DecisionAction.BLOCK
    assert [finding.rule for finding in after.findings] == ["cooldown"]


async def test_a_failed_reload_keeps_the_cached_decisions(
    admin_app: FastAPI,
    admin: httpx.AsyncClient,
    holder: PolicyHolder,
    policy_file: Path,
    admin_settings: Callable[..., Settings],
) -> None:
    evaluator, detector = _harness(admin_app, admin_settings())
    fingerprint = holder.fingerprint

    detector.finds = False
    await evaluator.evaluate_package(LODASH, FRONTEND)
    _write(policy_file, "rules:\n  vulnerability:\n    mode: deny\n")

    response = await admin.post(POLICY_URL)

    assert response.status_code == httpx.codes.UNPROCESSABLE_ENTITY
    assert holder.fingerprint == fingerprint
    settings = admin_settings()
    assert (
        await admin_app.state.decision_cache.get(_decision_key(admin_app, holder, settings))
        is not None
    )
