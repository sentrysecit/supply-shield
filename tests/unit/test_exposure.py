"""Exposición de la app completa (D1-4): errores, rutas por defecto, métodos y logs.

Escenarios S88, S89, S91, S94, S96 y S97 de ``docs/stories/test-plan-D1-4.md``.
"""

import base64
import hashlib
from collections.abc import AsyncIterator

import httpx
import pytest
import respx
from fastapi import FastAPI
from prometheus_client import REGISTRY

from supply_shield.config import Settings
from supply_shield.main import create_app

_TOKEN = "exposure-test-token"  # noqa: S105 - token de prueba
_AUTH = {"Authorization": f"Bearer {_TOKEN}"}
_INTERNAL_DETAIL = "internal-detail-10.0.0.7"

_TARBALL_BYTES = bytes(range(256)) * 8
_TARBALL_URL = "https://registry.npmjs.org/express/-/express-4.18.2.tgz"
_PACKUMENT = {
    "name": "express",
    "versions": {
        "4.18.2": {
            "version": "4.18.2",
            "dist": {
                "tarball": _TARBALL_URL,
                "integrity": "sha512-"
                + base64.b64encode(hashlib.sha512(_TARBALL_BYTES).digest()).decode(),
            },
        }
    },
}


class _TokenStore:
    async def verify(self, token: str) -> str | None:
        return "exposure-tests" if token == _TOKEN else None


def _app() -> FastAPI:
    app = create_app(Settings(_env_file=None, upstream_max_retries=0))
    app.state.token_store = _TokenStore()
    # Se prueba la protección, no la política (D1-3): sin detectores no hay OSV.
    app.state.analyzers = ()

    @app.get("/__boom")
    async def boom() -> None:
        raise RuntimeError(_INTERNAL_DETAIL)

    return app


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    """Cliente contra la app completa; las excepciones llegan como respuesta 500."""
    transport = httpx.ASGITransport(app=_app(), raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http_client:
        yield http_client


# --- S88: 500 no controlado ------------------------------------------------------------


async def test_unhandled_error_is_generic_and_carries_security_headers(
    client: httpx.AsyncClient, capfd: pytest.CaptureFixture[str]
) -> None:
    response = await client.get("/__boom")
    assert response.status_code == 500
    assert response.text == "Internal Server Error"
    assert _INTERNAL_DETAIL not in response.text
    assert "Traceback" not in response.text
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    capfd.readouterr()


# --- S89: rutas por defecto ---------------------------------------------------------------


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"])
async def test_api_docs_are_not_exposed(client: httpx.AsyncClient, path: str) -> None:
    response = await client.get(path)
    assert response.status_code == 404


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
async def test_api_docs_open_only_when_configured(path: str) -> None:
    app = create_app(Settings(_env_file=None, expose_docs=True))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(path)
    assert response.status_code == 200


async def test_metrics_do_not_expose_projects(client: httpx.AsyncClient) -> None:
    await client.get("/npm/..%2fevil", headers=_AUTH)
    response = await client.get("/metrics")
    assert response.status_code == 200
    assert "exposure-tests" not in response.text
    assert _TOKEN not in response.text


# --- S91: métodos y CORS ----------------------------------------------------------------


@respx.mock
@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "TRACE"])
async def test_proxy_routes_only_accept_get(client: httpx.AsyncClient, method: str) -> None:
    for path in ("/npm/express", "/npm/express/-/express-4.18.2.tgz", "/pypi/simple/django/"):
        response = await client.request(method, path, headers=_AUTH)
        assert response.status_code == 405
    assert not respx.calls


async def test_cors_is_not_opened(client: httpx.AsyncClient) -> None:
    response = await client.options(
        "/npm/express",
        headers={"Origin": "https://evil.com", "Access-Control-Request-Method": "GET"},
    )
    assert response.status_code in {400, 405}
    assert "access-control-allow-origin" not in response.headers


# --- S94: integridad con negociación de contenido --------------------------------------


@respx.mock
@pytest.mark.parametrize(
    "headers",
    [
        {"Accept-Encoding": "gzip, br, deflate"},
        {"Range": "bytes=0-10"},
        {"If-None-Match": '"abc"', "If-Modified-Since": "Wed, 21 Oct 2015 07:28:00 GMT"},
    ],
)
async def test_tarball_bytes_survive_content_negotiation(
    client: httpx.AsyncClient, headers: dict[str, str]
) -> None:
    respx.get("https://registry.npmjs.org/express").respond(200, json=_PACKUMENT)
    respx.get(_TARBALL_URL).respond(200, content=_TARBALL_BYTES)
    response = await client.get("/npm/express/-/express-4.18.2.tgz", headers=_AUTH | headers)
    assert response.status_code == 200
    assert "content-encoding" not in response.headers
    assert response.content == _TARBALL_BYTES


# --- S96: cardinalidad de la métrica --------------------------------------------------


async def test_rejection_metric_has_bounded_labels(client: httpx.AsyncClient) -> None:
    for index in range(50):
        await client.get(f"/npm/..%2fevil{index}", headers=_AUTH)
    label_sets = {
        tuple(sorted(sample.labels.items()))
        for family in REGISTRY.collect()
        if family.name == "supply_shield_rejected_requests"
        for sample in family.samples
    }
    assert label_sets
    assert all({name for name, _ in labels} == {"reason"} for labels in label_sets)
    assert len(label_sets) <= 6 * 2  # cada reason expone _total y _created


# --- S97: inyección en logs -------------------------------------------------------------


async def test_rejected_input_is_escaped_and_truncated_in_logs(
    client: httpx.AsyncClient, capfd: pytest.CaptureFixture[str]
) -> None:
    capfd.readouterr()
    hostile = "evil%0A%1B%5B31mFAKE-LOG-LINE" + "a" * 10_000
    await client.get(f"/npm/{hostile}", headers=_AUTH)
    captured = capfd.readouterr()
    output = captured.out + captured.err
    assert "proxy.rejected" in output
    assert "\x1b[31m" not in output
    assert "\nFAKE-LOG-LINE" not in output
    assert "a" * 1_000 not in output
