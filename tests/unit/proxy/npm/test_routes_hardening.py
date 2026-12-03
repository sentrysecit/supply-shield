"""Endurecimiento de las rutas npm (D1-4).

Escenarios S13, S15, S16, S44, S62, S64, S67-S69, S73, S93 y S101 de
``docs/stories/test-plan-D1-4.md``.
"""

import base64
import hashlib
from typing import Any

import httpx
import pytest
import respx
from prometheus_client import REGISTRY

PACKUMENT_URL = "https://registry.npmjs.org/express"
TARBALL_URL = "https://registry.npmjs.org/express/-/express-4.18.2.tgz"
TARBALL_BYTES = b"express-tarball"
INTEGRITY = "sha512-" + base64.b64encode(hashlib.sha512(TARBALL_BYTES).digest()).decode()


_FORBIDDEN_UPSTREAM_HEADERS = {
    "authorization",
    "cookie",
    "x-forwarded-for",
    "x-forwarded-host",
    "proxy-authorization",
}


def _rejections(reason: str) -> float:
    value = REGISTRY.get_sample_value("supply_shield_rejected_requests_total", {"reason": reason})
    return 0.0 if value is None else value


def _packument(tarball_url: object, name: str = "express") -> dict[str, Any]:
    return {
        "name": name,
        "versions": {
            "4.18.2": {
                "version": "4.18.2",
                "dist": {"tarball": tarball_url, "integrity": INTEGRITY},
            }
        },
        "dist-tags": {"latest": "4.18.2"},
    }


# --- S13, S62, S64: filename del tarball ---------------------------------------------


@respx.mock
@pytest.mark.parametrize(
    "path",
    [
        "/npm/express/-/express-4.18.2.tar",
        "/npm/express/-/express-4.18.2.tgz%3Fx%3D1",
        "/npm/express/-/express%00.tgz",
        "/npm/express/-/.tgz",
        "/npm/@types/node/-/node%5C..%5Cx.tgz",
        "/npm/express/-/express-4.18.2.tgz%0D%0AX-Injected:%201",
        "/npm/lodash/-/express-4.18.2.tgz",
        "/npm/@types/node/-/lodash-1.0.0.tgz",
    ],
)
async def test_unsafe_tarball_filename_is_400_without_upstream_call(
    client: httpx.AsyncClient, path: str
) -> None:
    before = _rejections("path_traversal")
    response = await client.get(path)
    assert response.status_code == 400
    assert response.json() == {"error": "invalid tarball filename"}
    assert not respx.calls
    assert _rejections("path_traversal") == before + 1


@respx.mock
async def test_crlf_in_the_package_name_is_400(client: httpx.AsyncClient) -> None:  # S64
    response = await client.get("/npm/express%0D%0AX-Injected:%201")
    assert response.status_code == 400
    assert "x-injected" not in response.headers
    assert not respx.calls


# --- S15, S16, S93: packument manipulado que apunta a un host interno ---------------


@respx.mock
@pytest.mark.parametrize(
    "tarball_url",
    [
        "http://169.254.169.254/express/-/express-4.18.2.tgz",
        "http://localhost:6379/express/-/express-4.18.2.tgz",
        "https://registry.npmjs.org@evil.com/express/-/express-4.18.2.tgz",
        "https://registry.npmjs.org:6379/express/-/express-4.18.2.tgz",
    ],
)
async def test_tarball_pointing_to_internal_host_is_403(
    client: httpx.AsyncClient, tarball_url: str
) -> None:
    respx.get(PACKUMENT_URL).respond(200, json=_packument(tarball_url))
    before = _rejections("ssrf")
    response = await client.get("/npm/express/-/express-4.18.2.tgz")
    assert response.status_code == 403
    assert response.json() == {"error": "upstream host not allowed"}
    assert [str(call.request.url) for call in respx.calls] == [PACKUMENT_URL]
    assert _rejections("ssrf") == before + 1


# --- S67: tipos raros en dist.tarball --------------------------------------------------


@respx.mock
@pytest.mark.parametrize(
    "tarball_url",
    [None, ["x"], 42, {"url": TARBALL_URL}, "https://registry.npmjs.org/" + "a" * 10_000],
    ids=["null", "list", "int", "dict", "10kb"],
)
async def test_odd_tarball_values_give_a_clean_error(
    client: httpx.AsyncClient, tarball_url: object
) -> None:
    respx.get(PACKUMENT_URL).respond(200, json=_packument(tarball_url))
    response = await client.get("/npm/express/-/express-4.18.2.tgz")
    assert response.status_code in {404, 502}
    assert set(response.json()) == {"error"}


@respx.mock
async def test_control_characters_in_tarball_url_are_rejected(client: httpx.AsyncClient) -> None:
    url = "https://registry.npmjs.org/express/-/x\r\nHost: evil.com/express-4.18.2.tgz"
    respx.get(PACKUMENT_URL).respond(200, json=_packument(url))
    response = await client.get("/npm/express/-/express-4.18.2.tgz")
    assert response.status_code in {403, 404, 502}
    assert [str(call.request.url) for call in respx.calls] == [PACKUMENT_URL]


# --- S68: no se filtran credenciales al upstream ---------------------------------------


@respx.mock
async def test_client_credentials_are_not_forwarded_upstream(client: httpx.AsyncClient) -> None:
    respx.get(PACKUMENT_URL).respond(200, json=_packument(TARBALL_URL))
    respx.get(TARBALL_URL).respond(200, content=TARBALL_BYTES)
    leaky = {
        "Cookie": "session=secret",
        "X-Forwarded-For": "10.0.0.1",
        "X-Forwarded-Host": "internal",
        "Proxy-Authorization": "Basic c2VjcmV0",
    }
    await client.get("/npm/express", headers=leaky)
    await client.get("/npm/express/-/express-4.18.2.tgz", headers=leaky)
    assert len(respx.calls) >= 2
    for call in respx.calls:
        sent = {name.lower() for name in call.request.headers}
        assert sent.isdisjoint(_FORBIDDEN_UPSTREAM_HEADERS)
        assert "npm-test-token" not in str(call.request.headers)


# --- S69: no se reenvían cabeceras peligrosas del upstream -----------------------------


@respx.mock
@pytest.mark.parametrize("upstream_status", [200, 404])
async def test_upstream_response_headers_are_not_forwarded(
    client: httpx.AsyncClient, upstream_status: int
) -> None:
    respx.get(PACKUMENT_URL).respond(
        upstream_status,
        json=_packument(TARBALL_URL),
        headers={
            "Set-Cookie": "tracker=1",
            "Location": "http://evil.com/",
            "Content-Security-Policy": "default-src *",
            "Access-Control-Allow-Origin": "*",
            "Connection": "keep-alive, X-Evil",
            "X-Evil": "1",
        },
    )
    response = await client.get("/npm/express")
    assert response.status_code == upstream_status
    for header in (
        "set-cookie",
        "location",
        "content-security-policy",
        "access-control-allow-origin",
        "x-evil",
    ):
        assert header not in response.headers


# --- S73: JSON patológico del upstream ------------------------------------------------


@respx.mock
@pytest.mark.parametrize(
    "content",
    [
        b"[" * 100_000 + b"]" * 100_000,
        b'{"a":' * 100_000 + b"1" + b"}" * 100_000,
        b"[1, 2, 3]",
        b"{not json",
    ],
    ids=["deep-array", "deep-object", "array", "invalid"],
)
async def test_pathological_packument_is_502(client: httpx.AsyncClient, content: bytes) -> None:
    respx.get(PACKUMENT_URL).respond(
        200, content=content, headers={"content-type": "application/json"}
    )
    for path in ("/npm/express", "/npm/express/-/express-4.18.2.tgz"):
        response = await client.get(path)
        assert response.status_code == 502
        assert response.json() == {"error": "invalid upstream response"}


# --- S44: los nombres inválidos cuentan en la métrica ---------------------------------


@respx.mock
async def test_invalid_name_is_counted(client: httpx.AsyncClient) -> None:
    before = _rejections("invalid_name")
    response = await client.get("/npm/..%2fevil")
    assert response.status_code == 400
    assert _rejections("invalid_name") == before + 1


# --- S101: tráfico legítimo por HTTP ---------------------------------------------------


@respx.mock
@pytest.mark.parametrize(
    ("path", "upstream"),
    [
        ("/npm/@angular%2fcore", "https://registry.npmjs.org/@angular/core"),
        ("/npm/@angular/core", "https://registry.npmjs.org/@angular/core"),
        ("/npm/socket.io", "https://registry.npmjs.org/socket.io"),
        ("/npm/lodash.merge", "https://registry.npmjs.org/lodash.merge"),
        ("/npm/JSONStream", "https://registry.npmjs.org/JSONStream"),
        ("/npm/3to2", "https://registry.npmjs.org/3to2"),
        ("/npm/a", "https://registry.npmjs.org/a"),
    ],
)
async def test_legitimate_packages_reach_the_canonical_upstream_url(
    client: httpx.AsyncClient, path: str, upstream: str
) -> None:
    respx.get(url__startswith="https://registry.npmjs.org/").respond(200, json={"versions": {}})
    response = await client.get(path)
    assert response.status_code == 200
    assert [str(call.request.url) for call in respx.calls] == [upstream]


@respx.mock
async def test_legitimate_scoped_tarball_is_served(client: httpx.AsyncClient) -> None:
    url = "https://registry.npmjs.org/@angular/core/-/core-17.0.0.tgz"
    packument = _packument(url, name="@angular/core")
    packument["versions"] = {"17.0.0": packument["versions"]["4.18.2"]}
    respx.get("https://registry.npmjs.org/@angular/core").respond(200, json=packument)
    respx.get(url).respond(200, content=TARBALL_BYTES)
    response = await client.get("/npm/@angular%2fcore/-/core-17.0.0.tgz")
    assert response.status_code == 200
    assert response.content == TARBALL_BYTES
