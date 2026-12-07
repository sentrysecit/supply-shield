"""Pruebas de propietario para los dos defectos de CodeRabbit en PR #116."""

import asyncio
import json

import httpx
import respx

from supply_shield.analyzers.vulnerabilities import VulnerabilityAnalyzer
from supply_shield.analyzers.vulnerabilities.client import OsvClient
from supply_shield.config import Settings
from supply_shield.core.enums import Ecosystem
from supply_shield.core.package_ref import PackageRef
from supply_shield.core.request_context import RequestContext

_BASE = "https://api.osv.dev"
_CRITICAL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "_env_file": None,
        "osv_base_url": _BASE,
        "osv_max_retries": 1,
        "osv_backoff_factor": 0.001,
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


@respx.mock
async def test_warm_versions_public_failure_propagates_query_failed() -> None:
    public_call_count = 0
    exact_call_count = 0

    def respond(request: httpx.Request) -> httpx.Response:
        nonlocal public_call_count, exact_call_count
        body = json.loads(request.content)
        queries = body["queries"]
        if "version" not in queries[0]:
            public_call_count += 1
            return httpx.Response(
                200,
                json={"results": [{"vulns": [{"id": "GHSA-warm-0001"}]}]},
            )
        version = queries[0]["version"]
        num_packages = len(queries)
        if version == "1.0":
            public_call_count += 1
            return httpx.Response(503, json={"error": "unavailable"})
        exact_call_count += 1
        return httpx.Response(
            200,
            json={"results": [{"vulns": []} for _ in range(num_packages)]},
        )

    respx.post(f"{_BASE}/v1/querybatch").mock(side_effect=respond)

    respx.get(f"{_BASE}/v1/vulns/GHSA-warm-0001").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "GHSA-warm-0001",
                "summary": "Advisory with unreadable range",
                "affected": [
                    {
                        "package": {"name": "demo", "ecosystem": "PyPI"},
                        "ranges": [{"type": "UNKNOWN", "events": [{"fixed": "1.0"}]}],
                    }
                ],
                "severity": [{"type": "CVSS_V3", "score": _CRITICAL_VECTOR}],
            },
        )
    )

    async with httpx.AsyncClient() as http:
        client = OsvClient(http, _settings(osv_max_retries=0))
        context = RequestContext(project="warm-test")
        packages = [
            PackageRef.of(Ecosystem.PYPI, "demo", "1.0+local1"),
            PackageRef.of(Ecosystem.PYPI, "demo", "1.0+local2"),
        ]
        await client.warm(packages, context)

    assert public_call_count == 2
    assert exact_call_count == 1

    for package in packages:
        lookup = await client.advisories_for(package, context=context)
        assert lookup.query_failed is True
        assert lookup.complete is False
        assert lookup.advisories == ()


@respx.mock
async def test_run_local_public_merge_race_exact_before_public() -> None:
    exact_started = asyncio.Event()
    public_started = asyncio.Event()
    exact_done = asyncio.Event()

    async def respond(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        version = body["queries"][0]["version"]
        if version == "1.0":
            public_started.set()
            await asyncio.wait_for(exact_done.wait(), timeout=0.5)
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-public-0001"}]}]})
        exact_started.set()
        await asyncio.wait_for(public_started.wait(), timeout=0.5)
        exact_done.set()
        return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-exact-0001"}]}]})

    respx.post(f"{_BASE}/v1/querybatch").mock(side_effect=respond)

    async with httpx.AsyncClient() as http:
        client = OsvClient(http, _settings())
        packages = [PackageRef.of(Ecosystem.PYPI, "demo", "1.0+local")]
        result = await client._query_many(packages)

    assert exact_started.is_set()
    assert public_started.is_set()

    assert result.identifiers == [["GHSA-exact-0001", "GHSA-public-0001"]]
    assert result.failed_local == frozenset()
    assert result.failed_public == frozenset()

    respx.get(f"{_BASE}/v1/vulns/GHSA-exact-0001").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "GHSA-exact-0001",
                "summary": "Exact advisory",
                "affected": [
                    {
                        "package": {"name": "demo", "ecosystem": "PyPI"},
                        "versions": ["1.0+local"],
                    }
                ],
                "severity": [{"type": "CVSS_V3", "score": _CRITICAL_VECTOR}],
            },
        )
    )
    respx.get(f"{_BASE}/v1/vulns/GHSA-public-0001").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "GHSA-public-0001",
                "summary": "Public advisory",
                "affected": [
                    {
                        "package": {"name": "demo", "ecosystem": "PyPI"},
                        "versions": ["1.0"],
                    }
                ],
                "severity": [{"type": "CVSS_V3", "score": _CRITICAL_VECTOR}],
            },
        )
    )

    async with httpx.AsyncClient() as http:
        analyzer = VulnerabilityAnalyzer(OsvClient(http, _settings()))
        findings = await analyzer.analyze(
            PackageRef.of(Ecosystem.PYPI, "demo", "1.0+local"),
            RequestContext(project="merge-race-test"),
        )

    advisory_ids = [f.advisory_ids[0] for f in findings]
    assert "GHSA-exact-0001" in advisory_ids
    assert "GHSA-public-0001" in advisory_ids
    assert len(findings) == 2
