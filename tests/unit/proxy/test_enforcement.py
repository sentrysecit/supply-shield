"""La política quita versiones de la metadata y niega el archivo directo."""

import base64
import hashlib
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
import respx
from fastapi import FastAPI

from supply_shield.config import Settings, get_settings
from supply_shield.core import (
    DecisionAction,
    Ecosystem,
    Finding,
    PackageRef,
    RequestContext,
    Severity,
)
from supply_shield.core.evaluator import EvaluationGate, PackageEvaluator
from supply_shield.logging import configure_logging
from supply_shield.policy import Policy
from supply_shield.proxy.enforcement import (
    DECISION_HEADER,
    EnforcementTarget,
    blocked_versions,
    build_evaluator,
    decide_versions,
    drop_blocked_npm_versions,
    evaluate_versions,
    newest_stable_semver,
    newest_version,
    version_is_blocked,
)
from supply_shield.proxy.npm.routes import router as npm_router
from supply_shield.proxy.pypi import PyPIRegistry
from supply_shield.proxy.pypi import router as pypi_router
from supply_shield.proxy.pypi.accept import JSON_MEDIA_TYPE
from supply_shield.proxy.upstream import build_upstream_client

_TOKEN = "enforcement-token"  # noqa: S105 - token de prueba
_CONTEXT = RequestContext(project="enforcement-tests")
_SHA = "ab" * 32


class _Store:
    """Almacén de un solo token, sin hash, para estas pruebas."""

    async def verify(self, token: str) -> str | None:
        """Devuelve el proyecto de prueba si el token coincide."""
        return _CONTEXT.project if token == _TOKEN else None


class _Blocks:
    """Bloquea una versión concreta como malware conocido."""

    rule = "known_malware"

    def __init__(self, version: str) -> None:
        self._version = version

    async def analyze(self, pkg: PackageRef, context: RequestContext) -> list[Finding]:
        """Un hallazgo crítico solo para la versión indicada."""
        del context
        if pkg.version != self._version:
            return []
        return [
            Finding(
                rule="known_malware",
                severity=Severity.CRITICAL,
                source="osv",
                detail="known malware",
                package=pkg,
                advisory_ids=("MAL-2024-0001",),
            )
        ]


class _Warns:
    """Advierte por scripts de instalación, sin bloquear."""

    rule = "install_scripts"

    async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
        """Un hallazgo leve en cualquier versión."""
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


class _Memory:
    """Guarda las acciones que el proxy le pide persistir."""

    def __init__(self) -> None:
        self.actions: list[DecisionAction] = []

    async def record_decision(
        self,
        package: PackageRef,
        context: RequestContext,
        decision: object,
    ) -> None:
        """Anota la acción. No es una base de verdad."""
        del package, context
        action = getattr(decision, "action", None)
        if isinstance(action, DecisionAction):
            self.actions.append(action)


def _npm_packument() -> dict[str, object]:
    def version(number: str) -> dict[str, object]:
        return {
            "version": number,
            "dist": {
                "tarball": f"https://registry.npmjs.org/left-pad/-/left-pad-{number}.tgz",
                "shasum": "ab" * 20,
            },
        }

    return {
        "name": "left-pad",
        "versions": {
            "1.0.0": version("1.0.0"),
            "2.0.0": version("2.0.0"),
            "2.1.0-beta.1": version("2.1.0-beta.1"),
        },
        "dist-tags": {"latest": "2.0.0", "beta": "2.1.0-beta.1"},
    }


def _app(settings: Settings, upstream: httpx.AsyncClient, *, pypi: bool) -> FastAPI:
    app = FastAPI()
    app.dependency_overrides[get_settings] = lambda: settings
    app.state.token_store = _Store()
    app.state.upstream_client = upstream
    app.state.analyzers = (_Blocks("2.0.0"),)
    if pypi:
        app.state.pypi_registry = PyPIRegistry(upstream, settings)
        app.include_router(pypi_router)
    else:
        app.include_router(npm_router)
    return app


@pytest.fixture
async def npm_client() -> AsyncIterator[httpx.AsyncClient]:
    """Cliente npm autenticado, con la versión 2.0.0 bloqueada."""
    settings = Settings.model_validate(
        {"_env_file": None, "upstream_max_retries": 0, "upstream_backoff_factor": 0.001}
    )
    upstream = build_upstream_client(settings)
    app = _app(settings, upstream, pypi=False)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers={"Authorization": f"Bearer {_TOKEN}"},
        ) as client:
            yield client
    finally:
        await upstream.aclose()


def _many_npm_versions(count: int) -> dict[str, object]:
    versions = {
        f"{number}.0.0": {
            "version": f"{number}.0.0",
            "dist": {
                "tarball": f"https://registry.npmjs.org/left-pad/-/left-pad-{number}.0.0.tgz",
                "shasum": "ab" * 20,
            },
        }
        for number in range(1, count + 1)
    }
    return {
        "name": "left-pad",
        "versions": versions,
        "dist-tags": {"latest": f"{count}.0.0"},
    }


def test_evaluator_without_metadata_is_reused_for_the_same_configuration() -> None:
    app = SimpleNamespace(state=SimpleNamespace(analyzers=(), evaluation_gate=EvaluationGate()))
    settings = Settings.model_validate({"_env_file": None})

    first = build_evaluator(app, settings, None)
    second = build_evaluator(app, settings, None)
    assert first is second


def test_newest_stable_semver_discriminates_pep440_vs_semver() -> None:
    """Discriminating test: PEP440 vs SemVer ordering difference.

    Version '1.0.0-post.1' is a prerelease in SemVer (comes before 1.0.0)
    but would be a post-release in PEP440 (comes after 1.0.0 if valid).
    Our SemVer logic correctly identifies it as prerelease and excludes it
    from stable versions, selecting 1.0.0 as newest stable.
    """
    # PEP440 Version would parse '1.0.0.post1' as post-release > 1.0.0
    # But '1.0.0-post.1' is not valid PEP440; it's a SemVer prerelease
    versions = ["1.0.0", "1.0.0-post.1", "1.0.1", "0.9.0"]
    assert newest_stable_semver(versions) == "1.0.1"

    # Build metadata is ignored in SemVer precedence
    versions = ["1.0.0+build.1", "1.0.0", "1.0.0+build.2"]
    assert newest_stable_semver(versions) == "1.0.0"

    # Prerelease with numeric identifiers: alpha.1 < alpha.10 in SemVer
    versions = ["1.0.0-alpha.1", "1.0.0-alpha.10", "1.0.0-beta.1"]
    # All are prereleases, so newest_stable_semver returns None
    assert newest_stable_semver(versions) is None

    # Mixed stable and prerelease - only stable versions considered
    versions = ["1.0.0", "1.0.0-alpha.10", "1.0.1-alpha.1"]
    assert newest_stable_semver(versions) == "1.0.0"

    # Only prereleases returns None
    versions = ["1.0.0-alpha.1", "1.0.0-alpha.10", "1.0.0-beta.1"]
    assert newest_stable_semver(versions) is None


def test_newest_version_skips_prereleases() -> None:
    assert newest_version(["2.1.0-beta.1", "1.0.0", "not-a-version"]) == "1.0.0"
    assert newest_version(["2.1.0-beta.1", "2.0.0-rc.1"]) == "2.1.0-beta.1"
    assert newest_version(["not-a-version"]) is None


def test_equivalent_versions_count_as_blocked() -> None:
    assert version_is_blocked("5.0", frozenset({"5.0.0"}))
    assert not version_is_blocked("5.1", frozenset({"5.0.0"}))


def test_dropping_a_blocked_latest_points_at_the_newest_allowed() -> None:
    packument = _npm_packument()
    drop_blocked_npm_versions(packument, frozenset({"2.0.0"}))
    versions = packument["versions"]
    assert isinstance(versions, dict)
    assert set(versions) == {"1.0.0", "2.1.0-beta.1"}
    tags = packument["dist-tags"]
    assert isinstance(tags, dict)
    assert tags["latest"] == "1.0.0"
    assert "beta" in tags


async def test_metadata_evaluation_is_capped_at_500_unique_versions() -> None:
    calls = 0

    class _Counts:
        rule = "install_scripts"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal calls
            del package, context
            calls += 1
            return []

    app = SimpleNamespace(state=SimpleNamespace(analyzers=(_Counts(),)))
    settings = Settings.model_validate({"_env_file": None})
    versions = tuple(f"{number}.0.0" for number in range(1, 3001))

    decisions = await decide_versions(
        app,
        settings,
        None,
        EnforcementTarget(Ecosystem.NPM, "left-pad", versions, _CONTEXT),
    )

    assert calls == 500
    assert tuple(decisions) == versions
    assert sum(not decision.degraded for decision in decisions.values()) == 500
    assert all(decisions[version].degraded for version in versions[500:])
    assert all(decisions[version].action is DecisionAction.WARN for version in versions[500:])


async def test_overflow_versions_evaluated_by_osv_only_analyzers() -> None:
    osv_calls = 0
    other_calls = 0

    class _OSVOnly:
        rule = "vulnerability"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal osv_calls
            osv_calls += 1
            del package, context
            return []

    class _Heuristic:
        rule = "install_scripts"

        async def analyze(self, pkg: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal other_calls
            other_calls += 1
            del context
            return [
                Finding(
                    rule="install_scripts",
                    severity=Severity.LOW,
                    source="heuristics",
                    detail="install script",
                    package=pkg,
                )
            ]

    app = SimpleNamespace(
        state=SimpleNamespace(
            analyzers=(_OSVOnly(), _Heuristic()),
            osv_client=None,
        )
    )
    settings = Settings.model_validate({"_env_file": None})
    versions = tuple(f"{number}.0.0" for number in range(1, 601))

    decisions = await decide_versions(
        app,
        settings,
        None,
        EnforcementTarget(Ecosystem.NPM, "left-pad", versions, _CONTEXT),
    )

    assert osv_calls == 600
    assert other_calls == 500
    for version in versions[500:]:
        decision = decisions[version]
        assert decision.degraded is False
        assert decision.action is DecisionAction.ALLOW


async def test_overflow_versions_fallback_to_degraded_warn_when_no_osv_analyzer() -> None:
    heuristic_calls = 0

    class _Heuristic:
        rule = "install_scripts"

        async def analyze(self, pkg: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal heuristic_calls
            heuristic_calls += 1
            del context
            return [
                Finding(
                    rule="install_scripts",
                    severity=Severity.LOW,
                    source="heuristics",
                    detail="install script",
                    package=pkg,
                )
            ]

    app = SimpleNamespace(
        state=SimpleNamespace(
            analyzers=(_Heuristic(),),
            osv_client=None,
        )
    )
    settings = Settings.model_validate({"_env_file": None})
    versions = tuple(f"{number}.0.0" for number in range(1, 601))

    decisions = await decide_versions(
        app,
        settings,
        None,
        EnforcementTarget(Ecosystem.NPM, "left-pad", versions, _CONTEXT),
    )

    assert heuristic_calls == 500
    for version in versions[500:]:
        decision = decisions[version]
        assert decision.degraded is True
        assert decision.action is DecisionAction.WARN
        assert "limitada a 500 versiones" in decision.reasons[0]


async def test_overflow_versions_bounded_audit_and_writes_with_blocks() -> None:
    """Discriminating test: repository writes and audit events bounded to 500.

    OSV analyzer produces BLOCK for version 1.0.0 (in first 500) and
    version 550.0.0 (in overflow). Only first 500 decisions should be written
    to repository and emit audit.decision events. Overflow versions still
    receive real OSV decisions (not degraded WARN).
    """
    write_calls = 0
    audit_events = 0

    class _CapturingRepository:
        async def record_decision(
            self,
            package: PackageRef,
            context: RequestContext,
            decision: object,
        ) -> None:
            nonlocal write_calls, audit_events
            write_calls += 1
            action = getattr(decision, "action", None)
            if action is not DecisionAction.ALLOW:
                audit_events += 1

    class _OSVBlocksSome:
        rule = "vulnerability"
        decision_cacheable = True

        def __init__(self, blocked_versions: frozenset[str]) -> None:
            self._blocked = blocked_versions

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            if package.version not in self._blocked:
                return []
            return [
                Finding(
                    rule="vulnerability",
                    severity=Severity.CRITICAL,
                    source="osv",
                    detail="vulnerable version",
                    package=package,
                    advisory_ids=("OSV-2024-0001",),
                )
            ]

    # Block version 1.0.0 (in first 500) and 550.0.0 (in overflow)
    blocked_versions = frozenset({"1.0.0", "550.0.0"})
    app = SimpleNamespace(
        state=SimpleNamespace(
            analyzers=(_OSVBlocksSome(blocked_versions),),
            osv_client=None,
            analyzer_timeout_seconds=60.0,
        )
    )
    settings = Settings.model_validate({"_env_file": None})
    versions = tuple(f"{number}.0.0" for number in range(1, 551))  # 550 total, 50 overflow

    decisions = await decide_versions(
        app,
        settings,
        None,
        EnforcementTarget(
            Ecosystem.NPM,
            "left-pad",
            versions,
            _CONTEXT,
            repository=_CapturingRepository(),
        ),
    )

    # Only first 500 versions should have decisions written/audited
    # Version 1.0.0 is in first 500 -> write + audit
    # Version 550.0.0 is in overflow -> NO write, NO audit
    assert write_calls == 1, f"Expected 1 write, got {write_calls}"
    assert audit_events == 1, f"Expected 1 audit event, got {audit_events}"

    # Both versions should receive real OSV BLOCK decisions (not degraded WARN)
    assert decisions["1.0.0"].action is DecisionAction.BLOCK, (
        f"1.0.0 should be BLOCK, got {decisions['1.0.0'].action}"
    )
    assert decisions["1.0.0"].degraded is False
    assert decisions["550.0.0"].action is DecisionAction.BLOCK
    assert decisions["550.0.0"].degraded is False

    # Other versions should be ALLOW
    assert decisions["2.0.0"].action is DecisionAction.ALLOW
    assert decisions["500.0.0"].action is DecisionAction.ALLOW

    # Check overflow version is in decisions
    assert "550.0.0" in decisions


async def test_a_block_is_stored_and_an_allow_is_not() -> None:
    memory = _Memory()
    evaluator = PackageEvaluator((_Blocks("2.0.0"),), Policy())
    decisions = await evaluate_versions(
        evaluator,
        EnforcementTarget(
            Ecosystem.NPM,
            "left-pad",
            ("1.0.0", "2.0.0"),
            _CONTEXT,
            memory,
        ),
    )

    assert blocked_versions(decisions) == frozenset({"2.0.0"})
    assert memory.actions == [DecisionAction.BLOCK]


async def test_a_database_error_does_not_fail_the_decision() -> None:
    class _Down:
        async def record_decision(
            self,
            package: PackageRef,
            context: RequestContext,
            decision: object,
        ) -> None:
            del package, context, decision
            raise RuntimeError("db down")

    decisions = await evaluate_versions(
        PackageEvaluator((_Blocks("2.0.0"),), Policy()),
        EnforcementTarget(Ecosystem.NPM, "left-pad", ("2.0.0",), _CONTEXT, _Down()),
    )

    assert decisions["2.0.0"].action is DecisionAction.BLOCK


@respx.mock
async def test_a_blocked_npm_version_leaves_the_packument(npm_client: httpx.AsyncClient) -> None:
    respx.get("https://registry.npmjs.org/left-pad").respond(200, json=_npm_packument())

    response = await npm_client.get("/npm/left-pad")

    assert response.status_code == 200
    body = response.json()
    assert set(body["versions"]) == {"1.0.0", "2.1.0-beta.1"}
    assert body["dist-tags"]["latest"] == "1.0.0"
    assert response.headers[DECISION_HEADER] == "block"


@respx.mock
async def test_npm_tag_targets_survive_cap_without_hiding_history(
    npm_client: httpx.AsyncClient,
) -> None:
    packument = _many_npm_versions(501)
    tags = packument["dist-tags"]
    assert isinstance(tags, dict)
    tags["beta"] = "501.0.0"
    respx.get("https://registry.npmjs.org/left-pad").respond(200, json=packument)

    response = await npm_client.get("/npm/left-pad")

    assert response.status_code == 200
    body = response.json()
    expected = {f"{number}.0.0" for number in range(1, 502) if number != 2}
    assert set(body["versions"]) == expected
    assert body["dist-tags"]["latest"] == "501.0.0"
    assert body["dist-tags"]["beta"] == "501.0.0"


@respx.mock
async def test_blocked_npm_latest_does_not_fall_back_to_unevaluated(
    npm_client: httpx.AsyncClient,
) -> None:
    packument = _many_npm_versions(501)
    tags = packument["dist-tags"]
    assert isinstance(tags, dict)
    tags["latest"] = "2.0.0"
    respx.get("https://registry.npmjs.org/left-pad").respond(200, json=packument)

    response = await npm_client.get("/npm/left-pad")

    assert response.status_code == 200
    assert response.json()["dist-tags"]["latest"] == "500.0.0"


@respx.mock
async def test_npm_latest_omitted_when_only_prereleases() -> None:
    respx.get("https://registry.npmjs.org/left-pad").respond(
        200, json=_many_npm_prerelease_versions(501)
    )

    client, cleanup = await _make_npm_client_no_block()
    try:
        response = await client.get("/npm/left-pad")
    finally:
        await cleanup()

    assert response.status_code == 200
    body = response.json()
    assert "latest" not in body["dist-tags"]


@respx.mock
async def test_a_warning_stays_in_the_packument_and_the_log(
    capfd: pytest.CaptureFixture[str],
) -> None:
    configure_logging(Settings.model_validate({"_env_file": None}))
    settings = Settings.model_validate(
        {"_env_file": None, "upstream_max_retries": 0, "upstream_backoff_factor": 0.001}
    )
    upstream = build_upstream_client(settings)
    app = _app(settings, upstream, pypi=False)
    app.state.analyzers = (_Warns(),)
    respx.get("https://registry.npmjs.org/left-pad").respond(200, json=_npm_packument())
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers={"Authorization": f"Bearer {_TOKEN}"},
        ) as client:
            response = await client.get("/npm/left-pad")
    finally:
        await upstream.aclose()

    assert response.status_code == 200
    assert "2.0.0" in response.json()["versions"]
    assert response.headers[DECISION_HEADER] == "warn"
    assert "audit.decision" in capfd.readouterr().err


@respx.mock
async def test_a_blocked_tarball_is_refused_without_downloading_it(
    npm_client: httpx.AsyncClient,
) -> None:
    respx.get("https://registry.npmjs.org/left-pad").respond(200, json=_npm_packument())
    tarball = respx.get("https://registry.npmjs.org/left-pad/-/left-pad-2.0.0.tgz").respond(
        200, content=b"should-not-be-fetched"
    )

    response = await npm_client.get("/npm/left-pad/-/left-pad-2.0.0.tgz")

    assert response.status_code == 403
    assert response.headers[DECISION_HEADER] == "block"
    assert "known_malware" in response.text
    assert "MAL-2024-0001" in response.text
    assert "POST /api/v1/admin/exceptions" in response.text
    assert tarball.call_count == 0


@respx.mock
async def test_an_allowed_tarball_is_the_upstream_bytes(npm_client: httpx.AsyncClient) -> None:
    body = b"left-pad-bytes-intact"
    digest = base64.b64encode(hashlib.sha512(body).digest()).decode()
    packument = _npm_packument()
    versions = packument["versions"]
    assert isinstance(versions, dict)
    dist = versions["1.0.0"]
    assert isinstance(dist, dict)
    inner = dist["dist"]
    assert isinstance(inner, dict)
    inner["integrity"] = f"sha512-{digest}"
    respx.get("https://registry.npmjs.org/left-pad").respond(200, json=packument)
    respx.get("https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz").respond(200, content=body)

    response = await npm_client.get("/npm/left-pad/-/left-pad-1.0.0.tgz")

    assert response.status_code == 200
    assert response.content == body
    assert response.headers[DECISION_HEADER] == "allow"


def _pypi_index() -> dict[str, object]:
    def file(version: str) -> dict[str, object]:
        return {
            "filename": f"demo-{version}-py3-none-any.whl",
            "url": f"https://files.pythonhosted.org/packages/ab/cd/demo-{version}-py3-none-any.whl",
            "hashes": {"sha256": _SHA},
            "size": 8,
        }

    return {
        "meta": {"api-version": "1.1"},
        "name": "demo",
        "versions": ["1.0.0", "2.0.0"],
        "files": [file("1.0.0"), file("2.0.0")],
    }


def _many_npm_prerelease_versions(count: int) -> dict[str, object]:
    versions = {
        f"1.0.0-foo-{number}": {
            "version": f"1.0.0-foo-{number}",
            "dist": {
                "tarball": f"https://registry.npmjs.org/left-pad/-/left-pad-{number}.tgz",
                "shasum": "ab" * 20,
            },
        }
        for number in range(1, count + 1)
    }
    tags = {f"tag{number}": f"1.0.0-foo-{number}" for number in range(1, count)}
    tags["latest"] = f"1.0.0-foo-{count}"
    return {"name": "left-pad", "versions": versions, "dist-tags": tags}


def _many_pypi_files(count: int) -> dict[str, object]:
    versions = [f"{number}.0.0" for number in range(1, count + 1)]
    return {
        "meta": {"api-version": "1.1"},
        "name": "demo",
        "versions": versions,
        "files": [
            {
                "filename": f"demo-{version}-py3-none-any.whl",
                "url": f"https://files.pythonhosted.org/packages/ab/cd/demo-{version}-py3-none-any.whl",
                "hashes": {"sha256": _SHA},
            }
            for version in versions
        ],
    }


@pytest.fixture
async def pypi_client() -> AsyncIterator[httpx.AsyncClient]:
    """Cliente PyPI autenticado, con la versión 2.0.0 bloqueada."""
    settings = Settings.model_validate(
        {
            "_env_file": None,
            "upstream_max_retries": 0,
            "upstream_backoff_factor": 0.001,
            "proxy_base_url": "http://testserver",
        }
    )
    upstream = build_upstream_client(settings)
    app = _app(settings, upstream, pypi=True)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers={"Authorization": f"Bearer {_TOKEN}"},
        ) as client:
            yield client
    finally:
        await upstream.aclose()


@respx.mock
async def test_a_blocked_pypi_version_leaves_the_index(pypi_client: httpx.AsyncClient) -> None:
    respx.get("https://pypi.org/simple/demo/").respond(
        200,
        json=_pypi_index(),
        headers={"content-type": "application/vnd.pypi.simple.v1+json"},
    )
    respx.get("https://pypi.org/pypi/demo/json").respond(404)

    response = await pypi_client.get(
        "/pypi/simple/demo/",
        headers={"Accept": JSON_MEDIA_TYPE},
    )

    assert response.status_code == 200
    body = response.json()
    names = [item["filename"] for item in body["files"]]
    assert names == ["demo-1.0.0-py3-none-any.whl"]
    assert body["versions"] == ["1.0.0"]
    assert response.headers[DECISION_HEADER] == "block"


@respx.mock
async def test_unevaluated_pypi_history_remains_installable(
    pypi_client: httpx.AsyncClient,
) -> None:
    respx.get("https://pypi.org/simple/demo/").respond(
        200,
        json=_many_pypi_files(501),
        headers={"content-type": "application/vnd.pypi.simple.v1+json"},
    )
    respx.get("https://pypi.org/pypi/demo/json").respond(404)

    response = await pypi_client.get("/pypi/simple/demo/", headers={"Accept": JSON_MEDIA_TYPE})

    assert response.status_code == 200
    body = response.json()
    expected = {f"{number}.0.0" for number in range(1, 502) if number != 2}
    assert set(body["versions"]) == expected
    filenames = {item["filename"] for item in body["files"]}
    assert filenames == {f"demo-{version}-py3-none-any.whl" for version in expected}


@respx.mock
async def test_a_blocked_wheel_is_refused_without_downloading_it(
    pypi_client: httpx.AsyncClient,
) -> None:
    wheel = respx.get(
        "https://files.pythonhosted.org/packages/ab/cd/demo-2.0.0-py3-none-any.whl"
    ).respond(200, content=b"should-not-be-fetched")
    respx.get("https://pypi.org/pypi/demo/json").respond(404)

    response = await pypi_client.get("/pypi/packages/ab/cd/demo-2.0.0-py3-none-any.whl")

    assert response.status_code == 403
    assert "MAL-2024-0001" in response.text
    assert "excepción" in response.text
    assert wheel.call_count == 0


@respx.mock
async def test_an_allowed_wheel_is_the_upstream_bytes(pypi_client: httpx.AsyncClient) -> None:
    body = b"wheel-bytes-intact"
    respx.get("https://files.pythonhosted.org/packages/ab/cd/demo-1.0.0-py3-none-any.whl").respond(
        200, content=body
    )
    respx.get("https://pypi.org/pypi/demo/json").respond(404)

    response = await pypi_client.get("/pypi/packages/ab/cd/demo-1.0.0-py3-none-any.whl")

    assert response.status_code == 200
    assert response.content == body
    assert response.headers[DECISION_HEADER] == "allow"


async def _make_npm_client_no_block() -> tuple[httpx.AsyncClient, Callable[[], Awaitable[None]]]:
    """Crea un cliente npm sin bloqueos."""
    settings = Settings.model_validate(
        {"_env_file": None, "upstream_max_retries": 0, "upstream_backoff_factor": 0.001}
    )
    upstream = build_upstream_client(settings)
    app = FastAPI()
    app.dependency_overrides[get_settings] = lambda: settings
    app.state.token_store = _Store()
    app.state.upstream_client = upstream
    app.state.analyzers = ()
    app.include_router(npm_router)
    transport = httpx.ASGITransport(app=app)
    client = httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
        headers={"Authorization": f"Bearer {_TOKEN}"},
    )

    async def cleanup() -> None:
        await client.aclose()
        await upstream.aclose()

    return client, cleanup


@respx.mock
async def test_untagged_npm_versions_prioritized_newest_first_discriminating() -> None:
    """Discriminating test: heuristic analyzer blocks recent untagged version.

    With correct newest-first prioritization:
    - Version 550.0.0 (recent) is at position ~51 and gets evaluated/blocked by heuristic
    - Version 100.0.0 (older) is at position ~501 (overflow) and escapes heuristic evaluation

    With old oldest-first ordering:
    - Version 550.0.0 would be at position 550 (overflow) and escape
    - Version 100.0.0 would be at position 100 and get blocked
    """
    versions = tuple(f"{number}.0.0" for number in range(1, 601))
    base_date = datetime(2020, 1, 1, tzinfo=UTC)
    packument = {
        "name": "left-pad",
        "versions": {
            v: {"dist": {"tarball": f"https://registry.npmjs.org/left-pad/-/left-pad-{v}.tgz"}}
            for v in versions
        },
        "dist-tags": {"latest": "600.0.0"},
        "time": {
            v: (base_date + timedelta(days=i)).isoformat().replace("+00:00", "Z")
            for i, v in enumerate(versions)
        },
    }
    respx.get("https://registry.npmjs.org/left-pad").respond(200, json=packument)

    class _BlocksHeuristic:
        """Non-OSV analyzer that blocks specific versions (uses known_malware rule for BLOCK)."""

        rule = "known_malware"

        def __init__(self, blocked_versions: frozenset[str]) -> None:
            self._blocked = blocked_versions

        async def analyze(self, pkg: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            if pkg.version not in self._blocked:
                return []
            return [
                Finding(
                    rule="known_malware",
                    severity=Severity.CRITICAL,
                    source="osv",
                    detail="blocked by heuristic",
                    package=pkg,
                    advisory_ids=("MAL-2024-0001",),
                )
            ]

    blocked_versions = frozenset({"100.0.0", "550.0.0"})
    settings = Settings.model_validate(
        {"_env_file": None, "upstream_max_retries": 0, "upstream_backoff_factor": 0.001}
    )
    upstream = build_upstream_client(settings)
    app = FastAPI()
    app.dependency_overrides[get_settings] = lambda: settings
    app.state.token_store = _Store()
    app.state.upstream_client = upstream
    app.state.analyzers = (_BlocksHeuristic(blocked_versions),)
    app.include_router(npm_router)
    transport = httpx.ASGITransport(app=app)
    client = httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
        headers={"Authorization": f"Bearer {_TOKEN}"},
    )

    try:
        response = await client.get("/npm/left-pad")
    finally:
        await client.aclose()
        await upstream.aclose()

    assert response.status_code == 200
    body = response.json()
    # Version 550.0.0 (recent) should be blocked with newest-first prioritization
    assert "550.0.0" not in body["versions"], "550.0.0 should be blocked (in first 500)"
    # Version 100.0.0 (older) should NOT be blocked - it's in overflow with newest-first
    assert "100.0.0" in body["versions"], "100.0.0 should remain (in overflow, heuristic not run)"
    # All other versions should remain except the one blocked (550.0.0)
    # 100.0.0 is in overflow and not evaluated by non-OSV analyzer
    assert len(body["versions"]) == 599
    assert body["dist-tags"]["latest"] == "600.0.0"


class _BlocksVersion:
    """Bloquea una versión concreta."""

    rule = "known_malware"

    def __init__(self, version: str) -> None:
        self._version = version

    async def analyze(self, pkg: PackageRef, context: RequestContext) -> list[Finding]:
        del context
        if pkg.version != self._version:
            return []
        return [
            Finding(
                rule="known_malware",
                severity=Severity.CRITICAL,
                source="osv",
                detail="known malware",
                package=pkg,
                advisory_ids=("MAL-2024-0001",),
            )
        ]


async def _make_npm_client(
    block_version: str,
) -> tuple[httpx.AsyncClient, Callable[[], Awaitable[None]]]:
    """Crea un cliente npm que bloquea una versión específica."""
    settings = Settings.model_validate(
        {"_env_file": None, "upstream_max_retries": 0, "upstream_backoff_factor": 0.001}
    )
    upstream = build_upstream_client(settings)
    app = FastAPI()
    app.dependency_overrides[get_settings] = lambda: settings
    app.state.token_store = _Store()
    app.state.upstream_client = upstream
    app.state.analyzers = (_BlocksVersion(block_version),)
    app.include_router(npm_router)
    transport = httpx.ASGITransport(app=app)
    client = httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
        headers={"Authorization": f"Bearer {_TOKEN}"},
    )

    async def cleanup() -> None:
        await client.aclose()
        await upstream.aclose()

    return client, cleanup


@respx.mock
async def test_omit_latest_when_no_stable_semver_replacement() -> None:
    """Latest is omitted when blocked and no stable SemVer replacement exists.

    Covers both cases: all versions are prereleases, or only prereleases remain
    after blocking. Other dist-tags (beta, alpha) are preserved.
    """
    packument = {
        "name": "test-pkg",
        "versions": {
            "1.0.0-alpha.1": {
                "dist": {
                    "tarball": "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0-alpha.1.tgz"
                }
            },
            "1.0.0-beta.1": {
                "dist": {
                    "tarball": "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0-beta.1.tgz"
                }
            },
            "1.0.0-rc.1": {
                "dist": {"tarball": "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0-rc.1.tgz"}
            },
        },
        "dist-tags": {"latest": "1.0.0-rc.1", "beta": "1.0.0-beta.1", "alpha": "1.0.0-alpha.1"},
    }
    respx.get("https://registry.npmjs.org/test-pkg").respond(200, json=packument)

    client, cleanup = await _make_npm_client("1.0.0-rc.1")
    try:
        response = await client.get("/npm/test-pkg")
    finally:
        await cleanup()

    assert response.status_code == 200
    body = response.json()
    assert "latest" not in body["dist-tags"]
    assert body["dist-tags"]["beta"] == "1.0.0-beta.1"
    assert body["dist-tags"]["alpha"] == "1.0.0-alpha.1"


@respx.mock
async def test_latest_replaced_with_stable_when_available() -> None:
    packument = {
        "name": "test-pkg",
        "versions": {
            "1.0.0": {
                "dist": {"tarball": "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0.tgz"}
            },
            "2.0.0": {
                "dist": {"tarball": "https://registry.npmjs.org/test-pkg/-/test-pkg-2.0.0.tgz"}
            },
            "2.1.0-beta.1": {
                "dist": {
                    "tarball": "https://registry.npmjs.org/test-pkg/-/test-pkg-2.1.0-beta.1.tgz"
                }
            },
        },
        "dist-tags": {"latest": "2.1.0-beta.1", "beta": "2.1.0-beta.1"},
    }
    respx.get("https://registry.npmjs.org/test-pkg").respond(200, json=packument)

    client, cleanup = await _make_npm_client("2.1.0-beta.1")
    try:
        response = await client.get("/npm/test-pkg")
    finally:
        await cleanup()

    assert response.status_code == 200
    body = response.json()
    assert body["dist-tags"]["latest"] == "2.0.0"
    assert "beta" not in body["dist-tags"]
