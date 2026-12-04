"""Encabezados de seguridad e integridad de bytes con todos los middlewares (D1-4).

Escenarios S39-S43, S45 y S46 de ``docs/stories/test-plan-D1-4.md``. Se usa la app
completa de ``create_app`` para que el orden real de los middlewares quede probado.
"""

import base64
import hashlib
from collections.abc import AsyncIterator

import httpx
import pytest
import respx

from supply_shield.config import Settings
from supply_shield.main import create_app

_TOKEN = "headers-test-token"  # noqa: S105 - token de prueba
_MAX_BYTES = 64

_EXPECTED = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
}

_TARBALL_BYTES = bytes(range(256)) * 4  # binario, con bytes que un middleware podría alterar
_INTEGRITY = "sha512-" + base64.b64encode(hashlib.sha512(_TARBALL_BYTES).digest()).decode()
_PACKUMENT = {
    "name": "express",
    "versions": {
        "4.18.2": {
            "version": "4.18.2",
            "dist": {
                "tarball": "https://registry.npmjs.org/express/-/express-4.18.2.tgz",
                "integrity": _INTEGRITY,
            },
        }
    },
    "dist-tags": {"latest": "4.18.2"},
}
_WHEEL_BYTES = b"\x00PK\x03\x04wheel" * 32
_WHEEL_SHA = hashlib.sha256(_WHEEL_BYTES).hexdigest()
_WHEEL_URL = "https://files.pythonhosted.org/packages/ab/cd/Django-5.0-py3-none-any.whl"


class _TokenStore:
    async def verify(self, token: str) -> str | None:
        return "headers-tests" if token == _TOKEN else None


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    """Cliente contra la app completa, sin red ni ``.env``, con un token de proyecto."""
    app = create_app(Settings(_env_file=None, max_request_bytes=_MAX_BYTES, upstream_max_retries=0))
    app.state.token_store = _TokenStore()
    # Se prueba la protección, no la política (D1-3): sin detectores no hay OSV.
    app.state.analyzers = ()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http_client:
        yield http_client


def _assert_security_headers(response: httpx.Response) -> None:
    for header, value in _EXPECTED.items():
        assert response.headers.get(header) == value, header


_AUTH = {"Authorization": f"Bearer {_TOKEN}"}


# --- S39: respuestas correctas --------------------------------------------------


@respx.mock
async def test_success_responses_carry_the_headers(client: httpx.AsyncClient) -> None:
    respx.get("https://registry.npmjs.org/express").respond(200, json=_PACKUMENT)
    for response in (
        await client.get("/healthz"),
        await client.get("/npm/express", headers=_AUTH),
    ):
        assert response.status_code == 200
        _assert_security_headers(response)
        assert "cache-control" not in response.headers


# --- S40, S41: respuestas de error ---------------------------------------------


@respx.mock
@pytest.mark.parametrize(
    ("request_", "status"),
    [
        (httpx.Request("GET", "http://test/npm/..%2fevil", headers=_AUTH), 400),
        (httpx.Request("GET", "http://test/npm/express"), 401),
        (httpx.Request("GET", "http://test/pypi/simple/-bad-/", headers=_AUTH), 404),
        (httpx.Request("POST", "http://test/scan", content=b"x" * (_MAX_BYTES + 1)), 413),
    ],
)
async def test_error_responses_carry_the_headers_and_no_store(
    client: httpx.AsyncClient, request_: httpx.Request, status: int
) -> None:
    response = await client.send(request_)
    assert response.status_code == status
    _assert_security_headers(response)
    assert response.headers["cache-control"] == "no-store"


# --- S42, S43: integridad del artefacto -----------------------------------------


@respx.mock
async def test_npm_tarball_bytes_are_unchanged(client: httpx.AsyncClient) -> None:
    respx.get("https://registry.npmjs.org/express").respond(200, json=_PACKUMENT)
    respx.get("https://registry.npmjs.org/express/-/express-4.18.2.tgz").respond(
        200, content=_TARBALL_BYTES
    )
    response = await client.get("/npm/express/-/express-4.18.2.tgz", headers=_AUTH)
    assert response.status_code == 200
    assert hashlib.sha512(response.content).digest() == hashlib.sha512(_TARBALL_BYTES).digest()
    assert response.headers["content-type"] == "application/octet-stream"
    _assert_security_headers(response)


@respx.mock
async def test_pypi_wheel_bytes_are_unchanged(client: httpx.AsyncClient) -> None:
    respx.get(_WHEEL_URL).respond(200, content=_WHEEL_BYTES)
    respx.get("https://pypi.org/pypi/django/json").respond(404)  # sin metadata: sigue (D1-3)
    path = f"/pypi/packages/sha256/{_WHEEL_SHA}/ab/cd/Django-5.0-py3-none-any.whl"
    response = await client.get(path, headers=_AUTH)
    assert response.status_code == 200
    assert hashlib.sha256(response.content).hexdigest() == _WHEEL_SHA
    assert "content-length" not in response.headers
    _assert_security_headers(response)


# --- S45, S46: log de rechazos ---------------------------------------------------


@respx.mock
async def test_rejection_is_logged_without_the_token(
    client: httpx.AsyncClient, capfd: pytest.CaptureFixture[str]
) -> None:
    response = await client.get("/npm/..%2fevil", headers=_AUTH)
    assert response.status_code == 400
    captured = capfd.readouterr()
    output = captured.out + captured.err
    assert "proxy.rejected" in output
    assert "invalid_name" in output
    assert "headers-tests" in output  # proyecto
    assert _TOKEN not in output
