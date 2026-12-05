"""Unit tests for observed build SBOM recording and GET /api/v1/builds/{id}/sbom."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fastapi import FastAPI
from jsonschema import validate  # type: ignore[import-untyped]
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from supply_shield.api.admin.sboms import CYCLONEDX_MEDIA_TYPE
from supply_shield.api.builds import router as builds_router
from supply_shield.config import Settings, get_settings
from supply_shield.core import Finding, PackageRef, RequestContext, Severity
from supply_shield.db import models as db_models
from supply_shield.db import session as db_session
from supply_shield.main import create_app
from supply_shield.policy.holder import PolicyHolder, default_source
from supply_shield.policy.models import Policy
from supply_shield.proxy.npm.routes import router as npm_router
from supply_shield.proxy.pypi import PyPIRegistry
from supply_shield.proxy.pypi import router as pypi_router
from supply_shield.proxy.upstream import build_upstream_client
from supply_shield.sbom.observed import InMemoryObservedBuildStore

SCHEMA_PATH = Path(__file__).parent / "fixtures" / "cyclonedx-bom-1.6.schema.json"

TOKEN_FRONTEND = "frontend-test-token"  # noqa: S105 - test token
TOKEN_BACKEND = "backend-test-token"  # noqa: S105 - test token


class _MultiProjectTokenStore:
    async def verify(self, token: str) -> str | None:
        return {
            TOKEN_FRONTEND: "frontend",
            TOKEN_BACKEND: "backend",
        }.get(token)


class _BlockingAnalyzer:
    rule = "vulnerability"

    def __init__(self, blocked_names: frozenset[str]) -> None:
        self._blocked_names = blocked_names

    async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
        _ = context
        if package.name in self._blocked_names:
            return [
                Finding(
                    rule="vulnerability",
                    severity=Severity.CRITICAL,
                    source="osv",
                    detail="critical test vulnerability",
                    package=package,
                    advisory_ids=("GHSA-test-0001-0001",),
                )
            ]
        return []


def _npm_integrity(body: bytes) -> tuple[str, str]:
    digest = hashlib.sha512(body).digest()
    return f"sha512-{base64.b64encode(digest).decode('ascii')}", digest.hex()


def _packument(package: str, version: str, filename: str, body: bytes) -> dict[str, Any]:
    integrity, _ = _npm_integrity(body)
    return {
        "name": package,
        "dist-tags": {"latest": version},
        "time": {version: "2024-01-01T00:00:00.000Z"},
        "versions": {
            version: {
                "version": version,
                "dist": {
                    "tarball": f"https://registry.npmjs.org/{package}/-/{filename}",
                    "integrity": integrity,
                    "shasum": hashlib.sha1(body, usedforsecurity=False).hexdigest(),
                },
            }
        },
    }


@asynccontextmanager
async def _proxy_app(
    *,
    blocked_names: frozenset[str] = frozenset(),
    store: InMemoryObservedBuildStore | None = None,
) -> AsyncIterator[tuple[FastAPI, httpx.AsyncClient]]:
    settings = Settings.model_validate(
        {
            "_env_file": None,
            "upstream_max_retries": 0,
            "upstream_backoff_factor": 0.001,
            "proxy_base_url": "http://testserver",
        }
    )
    upstream = build_upstream_client(settings)
    app = FastAPI()
    app.dependency_overrides[get_settings] = lambda: settings
    app.state.token_store = _MultiProjectTokenStore()
    app.state.upstream_client = upstream
    app.state.pypi_registry = PyPIRegistry(upstream, settings)
    app.state.policy_holder = PolicyHolder(Policy(), default_source(settings.policy_file))
    app.state.analyzers = (_BlockingAnalyzer(blocked_names),) if blocked_names else ()
    app.state.observed_builds = store or InMemoryObservedBuildStore()
    app.include_router(npm_router)
    app.include_router(pypi_router)
    app.include_router(builds_router)

    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield app, client
    finally:
        await upstream.aclose()


@respx.mock
async def test_npm_ci_downloads_with_build_id_produce_valid_observed_sbom() -> None:
    """Simula un ``npm ci`` con ``X-Build-Id`` descargando varios tarballs por el proxy."""
    packages = [
        ("express", "4.18.2", "express-4.18.2.tgz", b"express-tarball-bytes"),
        ("lodash", "4.17.21", "lodash-4.17.21.tgz", b"lodash-tarball-bytes"),
        ("@types/node", "20.11.0", "node-20.11.0.tgz", b"types-node-tarball-bytes"),
    ]
    expected_hashes: dict[str, str] = {}
    for name, version, filename, body in packages:
        _, hex_digest = _npm_integrity(body)
        expected_hashes[f"pkg:npm/{name.replace('@', '%40')}@{version}"] = hex_digest
        respx.get(f"https://registry.npmjs.org/{name}").respond(
            200, json=_packument(name, version, filename, body)
        )
        respx.get(f"https://registry.npmjs.org/{name}/-/{filename}").respond(200, content=body)

    headers = {"Authorization": f"Bearer {TOKEN_FRONTEND}", "X-Build-Id": "ci-build-42"}
    async with _proxy_app() as (_, client):
        for name, _, filename, body in packages:
            resp = await client.get(f"/npm/{name}/-/{filename}", headers=headers)
            assert resp.status_code == 200
            assert resp.content == body

        sbom_resp = await client.get(
            "/api/v1/builds/ci-build-42/sbom",
            headers={"Authorization": f"Bearer {TOKEN_FRONTEND}"},
        )

    assert sbom_resp.status_code == 200
    assert sbom_resp.headers["content-type"].startswith(CYCLONEDX_MEDIA_TYPE)
    assert sbom_resp.headers["cache-control"] == "no-store"

    document = sbom_resp.json()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validate(instance=document, schema=schema)

    libraries = [c for c in document["components"] if c["type"] == "library"]
    by_purl = {c["purl"]: c for c in libraries}
    assert set(by_purl) == set(expected_hashes)
    for purl, hex_digest in expected_hashes.items():
        assert by_purl[purl]["hashes"] == [{"alg": "SHA-512", "content": hex_digest}]


@respx.mock
async def test_pypi_downloads_record_wheels_and_sdists_but_skip_pep658_metadata() -> None:
    wheel_body = b"wheel-intact-bytes"
    sdist_body = b"sdist-intact-bytes"
    wheel_sha = hashlib.sha256(wheel_body).hexdigest()
    sdist_sha = hashlib.sha256(sdist_body).hexdigest()

    respx.get("https://pypi.org/pypi/httpx/json").respond(404)
    respx.get("https://pypi.org/pypi/click/json").respond(404)
    respx.get("https://pypi.org/pypi/onlymeta/json").respond(404)
    respx.get("https://files.pythonhosted.org/packages/ab/httpx-0.28.1-py3-none-any.whl").respond(
        200, content=wheel_body
    )
    respx.get("https://files.pythonhosted.org/packages/cd/click-8.1.7.tar.gz").respond(
        200, content=sdist_body
    )
    respx.get(
        "https://files.pythonhosted.org/packages/ef/onlymeta-1.0.0-py3-none-any.whl.metadata"
    ).respond(200, content=b"Metadata-Version: 2.1\nName: onlymeta\n")

    headers = {"Authorization": f"Bearer {TOKEN_BACKEND}", "X-Build-Id": "py-build-7"}
    async with _proxy_app() as (_, client):
        r1 = await client.get(
            f"/pypi/packages/sha256/{wheel_sha}/ab/httpx-0.28.1-py3-none-any.whl",
            headers=headers,
        )
        r2 = await client.get(
            "/pypi/packages/cd/click-8.1.7.tar.gz",
            headers=headers,
        )
        r3 = await client.get(
            "/pypi/packages/ef/onlymeta-1.0.0-py3-none-any.whl.metadata",
            headers=headers,
        )
        assert r1.status_code == 200
        assert r1.content == wheel_body
        assert r2.status_code == 200
        assert r2.content == sdist_body
        assert r3.status_code == 200

        sbom_resp = await client.get(
            "/api/v1/builds/py-build-7/sbom",
            headers={"Authorization": f"Bearer {TOKEN_BACKEND}"},
        )

    assert sbom_resp.status_code == 200
    document = sbom_resp.json()
    libraries = [c for c in document["components"] if c["type"] == "library"]
    by_purl = {c["purl"]: c for c in libraries}
    assert set(by_purl) == {"pkg:pypi/click@8.1.7", "pkg:pypi/httpx@0.28.1"}
    assert by_purl["pkg:pypi/httpx@0.28.1"]["hashes"] == [{"alg": "SHA-256", "content": wheel_sha}]
    assert by_purl["pkg:pypi/click@8.1.7"]["hashes"] == [{"alg": "SHA-256", "content": sdist_sha}]


@respx.mock
async def test_blocked_and_corrupted_downloads_are_not_recorded() -> None:
    blocked_body = b"evil-tarball"
    good_body = b"good-tarball"
    tampered_body = b"tampered-tarball"
    respx.get("https://registry.npmjs.org/evil-pkg").respond(
        200, json=_packument("evil-pkg", "1.0.0", "evil-pkg-1.0.0.tgz", blocked_body)
    )
    respx.get("https://registry.npmjs.org/tampered-pkg").respond(
        200, json=_packument("tampered-pkg", "1.0.0", "tampered-pkg-1.0.0.tgz", good_body)
    )
    respx.get("https://registry.npmjs.org/tampered-pkg/-/tampered-pkg-1.0.0.tgz").respond(
        200, content=tampered_body
    )

    headers = {"Authorization": f"Bearer {TOKEN_FRONTEND}", "X-Build-Id": "build-fail"}
    async with _proxy_app(blocked_names=frozenset({"evil-pkg"})) as (_, client):
        blocked = await client.get("/npm/evil-pkg/-/evil-pkg-1.0.0.tgz", headers=headers)
        assert blocked.status_code == 403

        with pytest.raises(httpx.HTTPError):
            await client.get("/npm/tampered-pkg/-/tampered-pkg-1.0.0.tgz", headers=headers)

        sbom_resp = await client.get(
            "/api/v1/builds/build-fail/sbom",
            headers={"Authorization": f"Bearer {TOKEN_FRONTEND}"},
        )
    assert sbom_resp.status_code == 404


@respx.mock
async def test_downloads_without_build_id_and_project_isolation_and_auth() -> None:
    body = b"clean-bytes"
    respx.get("https://registry.npmjs.org/ms").respond(
        200, json=_packument("ms", "2.1.3", "ms-2.1.3.tgz", body)
    )
    respx.get("https://registry.npmjs.org/ms/-/ms-2.1.3.tgz").respond(200, content=body)

    async with _proxy_app() as (_, client):
        # Download without X-Build-Id works normally.
        no_build = await client.get(
            "/npm/ms/-/ms-2.1.3.tgz",
            headers={"Authorization": f"Bearer {TOKEN_FRONTEND}"},
        )
        assert no_build.status_code == 200

        # Download with X-Build-Id under frontend.
        with_build = await client.get(
            "/npm/ms/-/ms-2.1.3.tgz",
            headers={"Authorization": f"Bearer {TOKEN_FRONTEND}", "X-Build-Id": "secret-build"},
        )
        assert with_build.status_code == 200

        # Unauthenticated request is rejected with 401.
        unauth = await client.get("/api/v1/builds/secret-build/sbom")
        assert unauth.status_code == 401

        # Different project cannot read frontend's build.
        other_project = await client.get(
            "/api/v1/builds/secret-build/sbom",
            headers={"Authorization": f"Bearer {TOKEN_BACKEND}"},
        )
        assert other_project.status_code == 404

        # Overlong build_id returns 400.
        too_long = await client.get(
            f"/api/v1/builds/{'a' * 256}/sbom",
            headers={"Authorization": f"Bearer {TOKEN_FRONTEND}"},
        )
        assert too_long.status_code == 400


@respx.mock
async def test_build_sbom_persists_to_database_and_falls_back_after_eviction() -> None:
    """Si hay BD configurada, el SBOM observado se persiste y sobrevive a la expulsión LRU."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(db_models.Base.metadata.create_all)
    db_session._state.engine = engine
    db_session._state.session_factory = async_sessionmaker(engine, expire_on_commit=False)

    body = b"persisted-bytes"
    respx.get("https://registry.npmjs.org/chalk").respond(
        200, json=_packument("chalk", "5.3.0", "chalk-5.3.0.tgz", body)
    )
    respx.get("https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz").respond(200, content=body)

    store = InMemoryObservedBuildStore(max_builds=1)
    try:
        async with _proxy_app(store=store) as (_, client):
            dl = await client.get(
                "/npm/chalk/-/chalk-5.3.0.tgz",
                headers={"Authorization": f"Bearer {TOKEN_FRONTEND}", "X-Build-Id": "persisted-1"},
            )
            assert dl.status_code == 200

            first = await client.get(
                "/api/v1/builds/persisted-1/sbom",
                headers={"Authorization": f"Bearer {TOKEN_FRONTEND}"},
            )
            assert first.status_code == 200

            # Evict persisted-1 from memory by recording another build.
            dl2 = await client.get(
                "/npm/chalk/-/chalk-5.3.0.tgz",
                headers={"Authorization": f"Bearer {TOKEN_FRONTEND}", "X-Build-Id": "persisted-2"},
            )
            assert dl2.status_code == 200
            assert await store.get_artifacts("frontend", "persisted-1") == ()

            # Still served from database fallback.
            from_db = await client.get(
                "/api/v1/builds/persisted-1/sbom",
                headers={"Authorization": f"Bearer {TOKEN_FRONTEND}"},
            )
            assert from_db.status_code == 200
            assert from_db.headers["content-type"].startswith(CYCLONEDX_MEDIA_TYPE)
            purls = {c["purl"] for c in from_db.json()["components"] if c["type"] == "library"}
            assert purls == {"pkg:npm/chalk@5.3.0"}
    finally:
        await engine.dispose()


def test_create_app_wires_observed_builds_store_and_route() -> None:
    app = create_app(Settings(_env_file=None))
    assert isinstance(app.state.observed_builds, InMemoryObservedBuildStore)
    assert "/api/v1/builds/{build_id}/sbom" in app.openapi()["paths"]
