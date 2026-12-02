"""Endurecimiento de las rutas PyPI (D1-4).

Escenarios S10-S12, S44, S58-S60, S63, S70, S73, S101 y S102 de
``docs/stories/test-plan-D1-4.md``. Los ``../`` literales no se prueban por HTTP:
httpx quita los segmentos de punto antes de enviar, así que la petición ni llega a la
ruta (lo cubre ``test_validation.py``). Las formas codificadas sí llegan: el servidor
ASGI decodifica la ruta una sola vez y el validador ve ese valor.
"""

from hashlib import sha256
from urllib.parse import urlsplit

import httpx
import pytest
import respx
from prometheus_client import REGISTRY

from supply_shield.proxy.pypi.accept import JSON_MEDIA_TYPE
from supply_shield.proxy.pypi.registry import ProjectNotFoundError, PyPIRegistry

_DIGEST = "a" * 64
_FILES = "https://files.pythonhosted.org/packages"
_JSON_HEADERS = {"content-type": "application/vnd.pypi.simple.v1+json"}

_TRAVERSALS = [
    "%2e%2e/etc/passwd",
    "%2E%2E/etc/passwd",
    "..%2fetc%2fpasswd",
    "%2e%2e%2fetc%2fpasswd",
    "ab/%2e%2e/%2e%2e/etc/passwd",
    "%252e%252e/etc/passwd",
    "ab/cd%252fx.whl",
    ".%2e/x.whl",
    "ab%5C..%5Cx.whl",
    "ab/%00/x.whl",
    "ab/%0A/x.whl",
    "ab/cd%0D%0AX-Injected:%201",
    "ab/%2e/x.whl",
    "ab/cd/x.whl%3Fy%3D1",
    # S58: rutas que, unidas a un host, podrían cambiarlo
    "%2F%2Fevil.com/x",
    "/evil.com/x",
    "%5Cevil.com/x",
    "@evil.com/x",
    ":80@evil.com/x",
]


@pytest.fixture(autouse=True)
def _skip_pypi_json_api(monkeypatch: pytest.MonkeyPatch) -> None:
    """Estas pruebas miran la protección, no la política (D1-3): sin JSON API, un 404
    deja seguir con el índice y las llamadas upstream son solo las que se prueban."""

    async def _missing(self: object, name: str) -> None:
        raise ProjectNotFoundError(name)

    monkeypatch.setattr(PyPIRegistry, "fetch_metadata", _missing)


def _rejections(reason: str) -> float:
    value = REGISTRY.get_sample_value("supply_shield_rejected_requests_total", {"reason": reason})
    return 0.0 if value is None else value


# --- S10-S12, S58, S60: traversal y hosts en la ruta ------------------------------


@respx.mock
@pytest.mark.parametrize("suffix", _TRAVERSALS)
async def test_download_rejects_encoded_traversal(client: httpx.AsyncClient, suffix: str) -> None:
    before = _rejections("path_traversal")
    response = await client.get(f"/pypi/packages/{suffix}")
    assert response.status_code == 400
    assert response.json() == {"detail": "invalid file path"}
    assert not respx.calls
    assert _rejections("path_traversal") == before + 1


@respx.mock
@pytest.mark.parametrize("suffix", _TRAVERSALS)
async def test_verified_download_rejects_encoded_traversal(
    client: httpx.AsyncClient, suffix: str
) -> None:
    response = await client.get(f"/pypi/packages/sha256/{_DIGEST}/{suffix}")
    assert response.status_code == 400
    assert not respx.calls


# --- S59, S60, S101: la URL saliente es la canónica --------------------------------


@respx.mock
@pytest.mark.parametrize(
    ("requested", "upstream"),
    [
        ("ab/cd/x-1.0-py3-none-any.whl", f"{_FILES}/ab/cd/x-1.0-py3-none-any.whl"),
        (
            "ab/cd/torch-2.1.0+cu118-cp311-cp311-linux_x86_64.whl",
            f"{_FILES}/ab/cd/torch-2.1.0+cu118-cp311-cp311-linux_x86_64.whl",
        ),
        (
            "ab/cd/torch-2.1.0%2Bcu118-cp311-cp311-linux_x86_64.whl",
            f"{_FILES}/ab/cd/torch-2.1.0+cu118-cp311-cp311-linux_x86_64.whl",
        ),
        (
            "ab/cd/pkg-1.0.0b1+build.5-py3-none-any.whl",
            f"{_FILES}/ab/cd/pkg-1.0.0b1+build.5-py3-none-any.whl",
        ),
    ],
)
async def test_download_reaches_exactly_the_canonical_upstream_url(
    client: httpx.AsyncClient, requested: str, upstream: str
) -> None:
    respx.get(url__startswith=_FILES).respond(200, content=b"wheel")
    response = await client.get(f"/pypi/packages/{requested}")
    assert response.status_code == 200
    assert [str(call.request.url) for call in respx.calls] == [upstream]


# --- S63: digest de la ruta verificada ----------------------------------------------


@respx.mock
@pytest.mark.parametrize("digest", ["A" * 64, "a" * 63, "a" * 65, "g" * 64, "a" * 63 + "%2F"])
async def test_verified_download_rejects_a_malformed_digest(
    client: httpx.AsyncClient, digest: str
) -> None:
    response = await client.get(f"/pypi/packages/sha256/{digest}/ab/cd/x-1.0-py3-none-any.whl")
    assert response.status_code == 400
    assert not respx.calls


# --- S44, S61, S101: nombres de proyecto -------------------------------------------


@respx.mock
async def test_invalid_project_name_is_counted(client: httpx.AsyncClient) -> None:
    before = _rejections("invalid_name")
    response = await client.get("/pypi/simple/-bad-/")
    assert response.status_code == 404
    assert not respx.calls
    assert _rejections("invalid_name") == before + 1


@respx.mock
@pytest.mark.parametrize(
    ("name", "canonical"),
    [
        ("Flask-Cors", "flask-cors"),
        ("ruamel.yaml.clib", "ruamel-yaml-clib"),
        ("backports.zoneinfo", "backports-zoneinfo"),
        ("DJA__NGO", "dja-ngo"),
    ],
)
async def test_legitimate_projects_reach_the_normalized_upstream_url(
    client: httpx.AsyncClient, name: str, canonical: str
) -> None:
    payload = {"meta": {"api-version": "1.1"}, "name": canonical, "files": []}
    respx.get(url__startswith="https://pypi.org/simple/").respond(
        200, json=payload, headers=_JSON_HEADERS
    )
    response = await client.get(f"/pypi/simple/{name}/")
    assert response.status_code == 200
    assert [str(call.request.url) for call in respx.calls] == [
        f"https://pypi.org/simple/{canonical}/"
    ]


# --- S70: índice hostil del upstream -------------------------------------------------


@respx.mock
async def test_hostile_index_html_is_escaped_and_unsafe_links_dropped(
    client: httpx.AsyncClient,
) -> None:
    file_url = f"{_FILES}/ab/cd/x-1.0-py3-none-any.whl"
    hostile = (
        "<html><body>"
        f'<a href="{file_url}#sha256={_DIGEST}" '
        'data-requires-python="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;">'
        "x-1.0-py3-none-any.whl</a>"
        '<a href="javascript:alert(1)">x-2.0-py3-none-any.whl</a>'
        '<a href="data:text/html,&lt;script&gt;alert(1)&lt;/script&gt;">x-3.0.tar.gz</a>'
        '<a href="../../etc/passwd">x-4.0.tar.gz</a>'
        '<a href="&#x2e;&#x2e;/&#x2e;&#x2e;/etc/passwd">x-5.0.tar.gz</a>'
        "</body></html>"
    )
    respx.get("https://pypi.org/simple/x/").respond(
        200, text=hostile, headers={"content-type": "text/html"}
    )
    response = await client.get("/pypi/simple/x/")
    assert response.status_code == 200
    body = response.text.lower()
    assert "<script" not in body
    assert "javascript:" not in body
    assert "data:text" not in body
    assert "etc/passwd" not in body
    assert "x-1.0-py3-none-any.whl" in body


# --- S73: JSON patológico del upstream -----------------------------------------------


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
async def test_pathological_index_json_is_502(client: httpx.AsyncClient, content: bytes) -> None:
    respx.get("https://pypi.org/simple/x/").respond(200, content=content, headers=_JSON_HEADERS)
    response = await client.get("/pypi/simple/x/", headers={"Accept": JSON_MEDIA_TYPE})
    assert response.status_code == 502


# --- S102: round-trip índice → descarga ----------------------------------------------


@respx.mock
async def test_rewritten_link_downloads_the_same_bytes(client: httpx.AsyncClient) -> None:
    body = b"round-trip-wheel" * 16
    digest = sha256(body).hexdigest()
    filename = "torch-2.1.0+cu118-cp311-cp311-linux_x86_64.whl"
    file_url = f"{_FILES}/ab/cd/{filename}"
    payload = {
        "meta": {"api-version": "1.1"},
        "name": "torch",
        "files": [{"filename": filename, "url": file_url, "hashes": {"sha256": digest}}],
    }
    respx.get("https://pypi.org/simple/torch/").respond(200, json=payload, headers=_JSON_HEADERS)
    respx.get(file_url).respond(200, content=body)

    index = await client.get("/pypi/simple/torch/", headers={"Accept": JSON_MEDIA_TYPE})
    link = index.json()["files"][0]["url"]
    parts = urlsplit(link)
    download = await client.get(parts.path)

    assert download.status_code == 200
    assert sha256(download.content).hexdigest() == digest
    assert parts.fragment == f"sha256={digest}"
