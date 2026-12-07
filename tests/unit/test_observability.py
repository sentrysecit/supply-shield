"""Id de petición, métricas, caché observada y log de auditoría."""

import asyncio

import httpx
import pytest
import respx
import structlog
from fastapi import FastAPI
from prometheus_client import REGISTRY
from starlette.types import Message, Receive, Scope, Send

from supply_shield.api.request_id import RequestIdMiddleware
from supply_shield.cache import MemoryCache
from supply_shield.cache.observed import ObservedCache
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
from supply_shield.core.evaluator import EvaluationRequest, PackageEvaluator
from supply_shield.logging import (
    bind_request_id,
    clear_request_context,
    configure_logging,
    redact_secrets,
)
from supply_shield.main import create_app
from supply_shield.metrics import record_upstream_error
from supply_shield.policy import Policy
from supply_shield.proxy.upstream import UpstreamRequestError, upstream_get

_PACKAGE = PackageRef.of(Ecosystem.NPM, "left-pad", "1.0.0")
_CONTEXT = RequestContext(project="demo", build_id="build-7")
_TOKEN = "super-secret-token"  # noqa: S105 - valor de prueba, no es un secreto real


def _sample(name: str, labels: dict[str, str]) -> float:
    value = REGISTRY.get_sample_value(name, labels)
    return 0.0 if value is None else value


def test_redact_secrets_hides_tokens_and_keeps_the_request_id() -> None:
    event = redact_secrets(
        None,
        "info",
        {
            "event": "auth.checked",
            "request_id": "abc-123",
            "authorization": f"Bearer {_TOKEN}",
            "detail": f"Basic {_TOKEN}",
            "package": "left-pad",
        },
    )

    assert event["request_id"] == "abc-123"
    assert event["package"] == "left-pad"
    assert event["authorization"] == "[redacted]"
    assert event["detail"] == "Basic [redacted]"
    assert _TOKEN not in str(event)


@pytest.mark.parametrize(
    "fields",
    [
        {"header": f"bearer {_TOKEN}"},
        {"detail": f"Authorization: Bearer {_TOKEN}"},
        {"headers": {"Authorization": f"Bearer {_TOKEN}"}},
        {"url": f"https://user:{_TOKEN}@registry.example/pkg"},
    ],
)
def test_redaction_covers_nested_and_embedded_credentials(fields: dict[str, object]) -> None:
    event = redact_secrets(None, "info", {"event": "x", **fields})
    assert _TOKEN not in str(event)


def test_identifiers_are_not_mistaken_for_secrets() -> None:
    event = redact_secrets(
        None,
        "info",
        {"event": "admin.project_token_revoked", "token_id": "7c1e", "admin_token": _TOKEN},
    )
    assert event["token_id"] == "7c1e"  # noqa: S105 - identificador público, no un secreto
    assert event["admin_token"] == "[redacted]"  # noqa: S105 - el valor ya está tapado


def test_exception_text_is_redacted(capfd: pytest.CaptureFixture[str]) -> None:
    configure_logging(Settings(_env_file=None, environment="production"))
    try:
        try:
            raise RuntimeError(f"upstream said Authorization: Bearer {_TOKEN}")
        except RuntimeError:
            structlog.get_logger("supply_shield.test.redaction").exception("upstream.failed")
        assert _TOKEN not in capfd.readouterr().err
    finally:
        configure_logging(Settings(_env_file=None))


def test_an_unsafe_request_id_is_replaced() -> None:
    try:
        chosen = bind_request_id("bad\nid")
        assert "\n" not in chosen
        assert chosen != "bad\nid"
    finally:
        clear_request_context()


async def test_non_http_scopes_skip_the_request_id() -> None:
    seen: list[str] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        del receive, send
        seen.append(str(scope["type"]))

    middleware = RequestIdMiddleware(app)
    scope: Scope = {"type": "lifespan", "asgi": {"spec_version": "2.0", "version": "3.0"}}
    await middleware(scope, _receive, _send)

    assert seen == ["lifespan"]


async def test_request_id_is_echoed_and_metrics_are_exposed() -> None:
    app = create_app(Settings(_env_file=None))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            echoed = await client.get("/healthz", headers={"X-Request-Id": "req-health-1"})
            metrics = await client.get("/metrics")
    finally:
        await app.state.upstream_client.aclose()
        await app.state.osv_http.aclose()

    assert echoed.status_code == 200
    assert echoed.headers["x-request-id"] == "req-health-1"
    assert "supply_shield_http_request_duration_seconds" in metrics.text
    assert (
        _sample(
            "supply_shield_http_request_duration_seconds_count",
            {"route": "/healthz", "ecosystem": "api"},
        )
        >= 1
    )


async def test_an_unsafe_header_does_not_reach_the_response() -> None:
    sent: list[Message] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        del scope, receive
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/healthz",
        "raw_path": b"/healthz",
        "query_string": b"",
        "headers": [(b"x-request-id", b"bad\nid")],
        "client": ("127.0.0.1", 9),
        "server": ("test", 80),
    }

    async def send(message: Message) -> None:
        sent.append(message)

    await RequestIdMiddleware(app)(scope, _receive, send)

    start = next(message for message in sent if message["type"] == "http.response.start")
    raw = b"".join(value for name, value in start["headers"] if name.lower() == b"x-request-id")
    assert b"\n" not in raw
    assert raw != b"bad\nid"


async def test_a_500_keeps_the_request_id(capfd: pytest.CaptureFixture[str]) -> None:
    configure_logging(Settings(_env_file=None))
    app = FastAPI()

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("boom")

    app.add_middleware(RequestIdMiddleware)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/boom", headers={"X-Request-Id": "trace-500"})

    assert response.status_code == 500
    assert response.headers["x-request-id"] == "trace-500"
    logged = capfd.readouterr().err
    assert "http.unhandled_error" in logged
    assert "trace-500" in logged


async def test_a_block_is_counted_and_written_to_the_audit_log(
    capfd: pytest.CaptureFixture[str],
) -> None:
    class _Malware:
        rule = "known_malware"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            return [
                Finding(
                    rule="known_malware",
                    severity=Severity.CRITICAL,
                    source="osv",
                    detail="known malware",
                    package=package,
                    advisory_ids=("MAL-2024-0001",),
                )
            ]

    configure_logging(Settings(_env_file=None))
    bind_request_id("req-audit-1")
    try:
        before = _sample(
            "supply_shield_findings_total",
            {"rule": "known_malware", "mode": "block"},
        )
        before_decisions = _sample("supply_shield_decisions_total", {"action": "block"})
        evaluator = PackageEvaluator((_Malware(),), Policy())
        decision = await evaluator.evaluate_package(_PACKAGE, _CONTEXT)
    finally:
        clear_request_context()

    assert decision.action is DecisionAction.BLOCK
    assert (
        _sample(
            "supply_shield_findings_total",
            {"rule": "known_malware", "mode": "block"},
        )
        == before + 1
    )
    assert _sample("supply_shield_decisions_total", {"action": "block"}) == before_decisions + 1
    logged = capfd.readouterr().err
    assert "audit.decision" in logged
    assert "req-audit-1" in logged
    assert _PACKAGE.purl in logged
    assert "MAL-2024-0001" in logged
    assert _TOKEN not in logged


async def test_a_detector_failure_counts_its_on_failure_mode() -> None:
    class _Down:
        rule = "vulnerability"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del package, context
            raise RuntimeError("osv down")

    before = _sample(
        "supply_shield_findings_total",
        {"rule": "vulnerability", "mode": "warn"},
    )
    decision = await PackageEvaluator((_Down(),), Policy()).evaluate_package(_PACKAGE, _CONTEXT)

    assert decision.degraded is True
    assert (
        _sample(
            "supply_shield_findings_total",
            {"rule": "vulnerability", "mode": "warn"},
        )
        == before + 1
    )


def _malware(package: PackageRef, index: int) -> Finding:
    return Finding(
        rule="known_malware",
        severity=Severity.CRITICAL,
        source="osv",
        detail=f"known malware {index}",
        package=package,
        advisory_ids=(f"MAL-2024-000{index}",),
    )


async def test_five_findings_are_one_block() -> None:
    class _Many:
        rule = "known_malware"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            return [_malware(package, index) for index in range(5)]

    before_findings = _sample(
        "supply_shield_findings_total",
        {"rule": "known_malware", "mode": "block"},
    )
    before_decisions = _sample("supply_shield_decisions_total", {"action": "block"})
    decision = await PackageEvaluator((_Many(),), Policy()).evaluate_package(_PACKAGE, _CONTEXT)

    assert decision.action is DecisionAction.BLOCK
    assert (
        _sample(
            "supply_shield_findings_total",
            {"rule": "known_malware", "mode": "block"},
        )
        == before_findings + 5
    )
    assert _sample("supply_shield_decisions_total", {"action": "block"}) == before_decisions + 1


async def test_two_concurrent_calls_count_two_decisions_and_one_finding() -> None:
    started = 0
    release = asyncio.Event()

    class _Wait:
        rule = "known_malware"

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            nonlocal started
            del context
            started += 1
            await release.wait()
            return [_malware(package, 1)]

    evaluator = PackageEvaluator((_Wait(),), Policy())
    before_findings = _sample(
        "supply_shield_findings_total",
        {"rule": "known_malware", "mode": "block"},
    )
    before_decisions = _sample("supply_shield_decisions_total", {"action": "block"})

    async def both() -> None:
        await asyncio.gather(
            evaluator.evaluate_package(_PACKAGE, _CONTEXT),
            evaluator.evaluate_package(_PACKAGE, _CONTEXT),
        )

    pending = asyncio.create_task(both())
    for _ in range(50):
        if started == 1:
            await asyncio.sleep(0.05)
            break
        await asyncio.sleep(0.01)
    assert started == 1
    release.set()
    await pending

    assert (
        _sample(
            "supply_shield_findings_total",
            {"rule": "known_malware", "mode": "block"},
        )
        == before_findings + 1
    )
    assert _sample("supply_shield_decisions_total", {"action": "block"}) == before_decisions + 2


async def test_a_cache_hit_counts_the_decision_and_not_the_findings_again() -> None:
    class _Once:
        rule = "known_malware"
        decision_cacheable = True

        async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
            del context
            return [_malware(package, 1)]

    cache = MemoryCache.from_settings(Settings(_env_file=None))
    evaluator = PackageEvaluator(
        (_Once(),),
        Policy(),
        EvaluationRequest(cache=cache),
    )
    await evaluator.evaluate_package(_PACKAGE, _CONTEXT)
    findings = _sample(
        "supply_shield_findings_total",
        {"rule": "known_malware", "mode": "block"},
    )
    decisions = _sample("supply_shield_decisions_total", {"action": "block"})
    await evaluator.evaluate_package(_PACKAGE, _CONTEXT)

    assert (
        _sample(
            "supply_shield_findings_total",
            {"rule": "known_malware", "mode": "block"},
        )
        == findings
    )
    assert _sample("supply_shield_decisions_total", {"action": "block"}) == decisions + 1


async def test_observed_cache_counts_hits_and_misses() -> None:
    cache = ObservedCache(MemoryCache.from_settings(Settings(_env_file=None)))
    misses = _sample("supply_shield_cache_lookups_total", {"kind": "decisions", "result": "miss"})
    hits = _sample("supply_shield_cache_lookups_total", {"kind": "decisions", "result": "hit"})
    await cache.get("decision:demo:pkg:1")
    await cache.set("decision:demo:pkg:1", {"action": "allow"}, kind=CacheKind.DECISIONS)
    await cache.get("decision:demo:pkg:1")
    assert await cache.invalidate_package(_PACKAGE) == 0
    assert await cache.invalidate_advisory("MAL-2024-0001") == 0

    assert (
        _sample("supply_shield_cache_lookups_total", {"kind": "decisions", "result": "miss"})
        == misses + 1
    )
    assert (
        _sample("supply_shield_cache_lookups_total", {"kind": "decisions", "result": "hit"})
        == hits + 1
    )


def test_an_unusual_upstream_host_is_not_a_metric_label() -> None:
    labels = {"error": "RuntimeError", "host": "other"}
    before = _sample("supply_shield_upstream_errors_total", labels)
    record_upstream_error(RuntimeError("nope"), "not a host")
    assert _sample("supply_shield_upstream_errors_total", labels) == before + 1


@respx.mock
async def test_a_failed_upstream_get_is_counted() -> None:
    respx.get("https://registry.npmjs.org/express").mock(side_effect=httpx.ConnectError("down"))
    labels = {"error": "UpstreamRequestError", "host": "registry.npmjs.org"}
    before = _sample("supply_shield_upstream_errors_total", labels)
    settings = Settings(
        _env_file=None,
        upstream_max_retries=0,
        upstream_backoff_factor=0.001,
    )
    async with httpx.AsyncClient() as client:
        with pytest.raises(UpstreamRequestError):
            await upstream_get(client, "https://registry.npmjs.org/express", settings)

    assert _sample("supply_shield_upstream_errors_total", labels) == before + 1


async def _receive() -> dict[str, object]:
    return {"type": "http.request", "body": b"", "more_body": False}


async def _send(message: Message) -> None:
    del message
