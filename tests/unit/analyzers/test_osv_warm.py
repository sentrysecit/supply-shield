"""Un packument consulta OSV una vez por paquete, no una vez por versión."""

import json
from types import SimpleNamespace

import httpx
import pytest
import respx

from supply_shield.analyzers.vulnerabilities import (
    MalwareAnalyzer,
    VulnerabilityAnalyzer,
    build_osv_analyzers,
)
from supply_shield.analyzers.vulnerabilities.client import (
    OsvClient,
    OsvError,
    build_osv_http_client,
)
from supply_shield.config import Settings
from supply_shield.core import DecisionAction, Ecosystem, RequestContext
from supply_shield.core.package_ref import PackageRef
from supply_shield.proxy.enforcement import EnforcementTarget, decide_versions

_BASE = "https://api.osv.dev"
_CONTEXT = RequestContext(project="warm-tests")
_MALWARE = {
    "id": "MAL-2024-0001",
    "summary": "Malicious code in left-pad",
    "affected": [
        {
            "package": {"name": "left-pad", "ecosystem": "npm"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
        }
    ],
}
_UNKNOWN = {
    "id": "GHSA-warm-unknown",
    "summary": "Unreadable range",
    "affected": [
        {
            "package": {"name": "left-pad", "ecosystem": "npm"},
            "ranges": [{"type": "UNKNOWN", "events": [{"introduced": "0"}]}],
        }
    ],
}


def _settings(**overrides: object) -> Settings:
    base: dict[str, object] = {"_env_file": None, "osv_base_url": _BASE, "osv_max_retries": 0}
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


def _versions(*numbers: str) -> tuple[PackageRef, ...]:
    return tuple(PackageRef.of(Ecosystem.NPM, "left-pad", number) for number in numbers)


def _app(vulnerability: VulnerabilityAnalyzer, malware: MalwareAnalyzer) -> SimpleNamespace:
    return SimpleNamespace(
        state=SimpleNamespace(
            analyzers=(vulnerability, malware),
            osv_client=vulnerability.client,
        )
    )


async def test_osv_http_client_pool_waits_as_long_as_the_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    original = httpx.AsyncClient

    def factory(**kwargs: object) -> httpx.AsyncClient:
        captured.update(kwargs)
        return original()

    monkeypatch.setattr(
        "supply_shield.analyzers.vulnerabilities.client.httpx.AsyncClient",
        factory,
    )
    settings = _settings(osv_max_concurrency=3, osv_timeout_seconds=12)
    client = build_osv_http_client(settings)
    await client.aclose()
    limits = captured["limits"]
    timeout = captured["timeout"]
    assert isinstance(limits, httpx.Limits)
    assert limits.max_connections == 3
    assert limits.max_keepalive_connections == 3
    assert isinstance(timeout, httpx.Timeout)
    assert timeout.pool == 12


@respx.mock
async def test_packument_queries_osv_once_and_keeps_the_fixed_release() -> None:
    route = respx.post(f"{_BASE}/v1/querybatch").mock(
        return_value=httpx.Response(
            200,
            json={"results": [{"vulns": [{"id": "MAL-2024-0001"}]}]},
        )
    )
    respx.get(f"{_BASE}/v1/vulns/MAL-2024-0001").mock(
        return_value=httpx.Response(200, json=_MALWARE)
    )
    settings = _settings()
    async with httpx.AsyncClient() as http:
        vulnerability, malware = build_osv_analyzers(http, settings)
        app = _app(vulnerability, malware)
        decisions = await decide_versions(
            app,
            settings,
            None,
            EnforcementTarget(
                Ecosystem.NPM,
                "left-pad",
                ("1.0.0", "2.0.0-rc.1", "2.0.0", "3.0.0"),
                _CONTEXT,
            ),
        )

    assert route.call_count == 1
    body = json.loads(route.calls[0].request.content)
    assert "version" not in body["queries"][0]
    assert body["queries"][0]["package"] == {"name": "left-pad", "ecosystem": "npm"}
    assert decisions["1.0.0"].action is DecisionAction.BLOCK
    assert decisions["2.0.0-rc.1"].action is DecisionAction.BLOCK
    assert decisions["2.0.0"].action is DecisionAction.ALLOW
    assert decisions["3.0.0"].action is DecisionAction.ALLOW


@respx.mock
async def test_one_version_still_asks_osv_for_that_version() -> None:
    route = respx.post(f"{_BASE}/v1/querybatch").mock(
        return_value=httpx.Response(200, json={"results": [{"vulns": []}]})
    )
    settings = _settings()
    async with httpx.AsyncClient() as http:
        vulnerability, malware = build_osv_analyzers(http, settings)
        app = _app(vulnerability, malware)
        decisions = await decide_versions(
            app,
            settings,
            None,
            EnforcementTarget(Ecosystem.NPM, "left-pad", ("4.18.2",), _CONTEXT),
        )

    body = json.loads(route.calls[0].request.content)
    assert body["queries"][0]["version"] == "4.18.2"
    assert decisions["4.18.2"].action is DecisionAction.ALLOW


@respx.mock
async def test_unreadable_range_is_confirmed_in_one_batch() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        queries = payload["queries"]
        if any("version" in query for query in queries):
            return httpx.Response(
                200,
                json={"results": [{"vulns": []} for _ in queries]},
            )
        return httpx.Response(
            200,
            json={"results": [{"vulns": [{"id": "GHSA-warm-unknown"}]}]},
        )

    route = respx.post(f"{_BASE}/v1/querybatch").mock(side_effect=respond)
    respx.get(f"{_BASE}/v1/vulns/GHSA-warm-unknown").mock(
        return_value=httpx.Response(200, json=_UNKNOWN)
    )
    settings = _settings()
    async with httpx.AsyncClient() as http:
        client = OsvClient(http, settings)
        await client.warm(_versions("1.0.0", "1.1.0", "1.2.0"), _CONTEXT)
        for number in ("1.0.0", "1.1.0", "1.2.0"):
            lookup = await client.advisories_for(
                PackageRef.of(Ecosystem.NPM, "left-pad", number),
                context=_CONTEXT,
            )
            assert lookup.advisories == ()

    assert route.call_count == 2
    first = json.loads(route.calls[0].request.content)
    second = json.loads(route.calls[1].request.content)
    assert "version" not in first["queries"][0]
    assert [query["version"] for query in second["queries"]] == ["1.0.0", "1.1.0", "1.2.0"]


@respx.mock
async def test_a_failed_package_query_is_not_repeated_per_version() -> None:
    route = respx.post(f"{_BASE}/v1/querybatch").mock(side_effect=httpx.ConnectError("refused"))
    settings = _settings()
    async with httpx.AsyncClient() as http:
        client = OsvClient(http, settings)
        packages = _versions("1.0.0", "2.0.0")
        await client.warm(packages, _CONTEXT)
        with pytest.raises(OsvError):
            await client.advisories_for(packages[0], context=_CONTEXT)
        with pytest.raises(OsvError):
            await client.advisories_for(packages[1], context=_CONTEXT)

    assert route.call_count == 1
