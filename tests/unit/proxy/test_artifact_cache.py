"""El caché de artefactos sirve descargas ya verificadas sin tocar los bytes.

Fija los criterios de D5-7 y los invariantes (1)-(9) del plan: los bytes que ve
el cliente son los del upstream; la decisión de política corre antes que
cualquier consulta a la caché; una entrada corrupta en disco es un fallo de
caché que se vuelve a bajar; un cuerpo cuyo hash no cuadra nunca se publica; y
una entrada solo se sirve a la identidad que su decisión cubrió. Ninguna prueba
mide el tiempo: solo estados, cabeceras, cuerpos y llamadas al upstream.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
import structlog
from fastapi import FastAPI
from starlette.types import Message
from structlog.testing import LogCapture
from structlog.typing import EventDict

from supply_shield.cache import artifacts as artifacts_module
from supply_shield.cache.artifacts import ArtifactStore, ArtifactWriter
from supply_shield.config import Settings, get_settings
from supply_shield.core.enums import Ecosystem, Severity
from supply_shield.core.finding import Finding
from supply_shield.core.package_ref import PackageRef
from supply_shield.core.request_context import RequestContext
from supply_shield.proxy.download import UpstreamIntegrityError, download_writer
from supply_shield.proxy.enforcement import DECISION_HEADER
from supply_shield.proxy.npm import routes as npm_routes
from supply_shield.proxy.npm.routes import router as npm_router
from supply_shield.proxy.pypi import PyPIRegistry
from supply_shield.proxy.pypi import router as pypi_router
from supply_shield.proxy.pypi.registry import ProjectNotFoundError
from supply_shield.proxy.upstream import UpstreamRequestError, build_upstream_client
from supply_shield.sbom.observed import InMemoryObservedBuildStore

TOKEN = "artifact-cache-token"  # noqa: S105 - token de prueba
OTHER_TOKEN = "artifact-cache-other-token"  # noqa: S105 - token de prueba
PROJECT = "artifact-cache-tests"
OTHER_PROJECT = "artifact-cache-other-tests"

NPM_PACKAGE = "express"
NPM_FILENAME = "express-1.0.0.tgz"
NPM_PATH = f"/npm/{NPM_PACKAGE}/-/{NPM_FILENAME}"
NPM_PACKUMENT_URL = f"https://registry.npmjs.org/{NPM_PACKAGE}"
NPM_TARBALL_URL = f"https://registry.npmjs.org/{NPM_PACKAGE}/-/{NPM_FILENAME}"
NPM_BYTES = b"express-tarball-through-the-artifact-cache"
NPM_IDENTITY = f"npm:{NPM_PACKAGE}:{NPM_FILENAME}"
NPM_KEY = f"sha512:{hashlib.sha512(NPM_BYTES).hexdigest()}"

COPY_PACKAGE = "express-copy"
COPY_FILENAME = "express-copy-1.0.0.tgz"
COPY_PATH = f"/npm/{COPY_PACKAGE}/-/{COPY_FILENAME}"
COPY_PACKUMENT_URL = f"https://registry.npmjs.org/{COPY_PACKAGE}"
COPY_TARBALL_URL = f"https://registry.npmjs.org/{COPY_PACKAGE}/-/{COPY_FILENAME}"
COPY_IDENTITY = f"npm:{COPY_PACKAGE}:{COPY_FILENAME}"

PYPI_A_FILENAME = "alpha-1.0-py3-none-any.whl"
PYPI_A_ROUTE = "aa/bb/alpha-1.0-py3-none-any.whl"
PYPI_A_PATH = f"/pypi/packages/{PYPI_A_ROUTE}"
PYPI_A_HASHED = f"/pypi/packages/sha256/{hashlib.sha256(b'alpha').hexdigest()}/{PYPI_A_ROUTE}"
PYPI_B_FILENAME = "beta-2.0-py3-none-any.whl"
PYPI_B_ROUTE = "cc/dd/beta-2.0-py3-none-any.whl"


def _pypi_bytes(seed: str) -> tuple[bytes, str, str, str]:
    """Bytes de una wheel de prueba con su sha256, su clave y su ruta hasheada."""
    content = f"{seed}-wheel-bytes-through-the-cache".encode() * 8
    digest = hashlib.sha256(content).hexdigest()
    return content, digest, f"sha256:{digest}", f"/pypi/packages/sha256/{digest}/{{route}}"


PYPI_A_BYTES, PYPI_A_SHA, PYPI_A_KEY, _ = _pypi_bytes("alpha")
PYPI_B_BYTES, PYPI_B_SHA, PYPI_B_KEY, _ = _pypi_bytes("beta")
PYPI_A_URL = f"https://files.pythonhosted.org/packages/{PYPI_A_ROUTE}"
PYPI_B_URL = f"https://files.pythonhosted.org/packages/{PYPI_B_ROUTE}"
PYPI_A_HASHED_PATH = f"/pypi/packages/sha256/{PYPI_A_SHA}/{PYPI_A_ROUTE}"
PYPI_B_HASHED_PATH = f"/pypi/packages/sha256/{PYPI_B_SHA}/{PYPI_B_ROUTE}"
PYPI_A_IDENTITY = f"pypi:alpha:{PYPI_A_FILENAME}"
PYPI_B_IDENTITY = f"pypi:beta:{PYPI_B_FILENAME}"
MIXED_PATH = f"/pypi/packages/sha256/{PYPI_A_SHA}/{PYPI_B_ROUTE}"


class _TokenStore:
    """Almacén de tokens en memoria con dos proyectos, para decisiones independientes."""

    def __init__(self) -> None:
        self._projects = {TOKEN: PROJECT, OTHER_TOKEN: OTHER_PROJECT}

    async def verify(self, token: str) -> str | None:
        """Devuelve el proyecto del token, o ``None`` si no es de prueba."""
        return self._projects.get(token)


class _BlockingAnalyzer:
    """Bloquea un paquete concreto como malware conocido (la política de fábrica bloquea)."""

    rule = "known_malware"

    def __init__(self, ecosystem: Ecosystem, name: str, version: str) -> None:
        self._ecosystem = ecosystem
        self._name = name
        self._version = version

    async def analyze(self, package: PackageRef, context: RequestContext) -> list[Finding]:
        """Un hallazgo crítico solo para esa versión de ese paquete."""
        del context
        blocked = (
            package.ecosystem is self._ecosystem
            and package.name == self._name
            and package.version == self._version
        )
        if not blocked:
            return []
        return [
            Finding(
                rule="known_malware",
                severity=Severity.CRITICAL,
                source="test",
                detail="blocked by this test",
                package=package,
                advisory_ids=("TEST-0001",),
            )
        ]


def _npm_packument(package: str, filename: str, url: str, content: bytes) -> dict[str, Any]:
    """Packument con una versión cuyo ``integrity`` es el digest de ``content``."""
    integrity = f"sha512-{base64.b64encode(hashlib.sha512(content).digest()).decode()}"
    return {
        "name": package,
        "versions": {
            "1.0.0": {"version": "1.0.0", "dist": {"tarball": url, "integrity": integrity}},
        },
        "dist-tags": {"latest": "1.0.0"},
    }


def _settings(root: Path, **overrides: object) -> Settings:
    """Ajustes sin ``.env``, con la caché de artefactos activada sobre ``root``."""
    values: dict[str, object] = {
        "_env_file": None,
        "upstream_max_retries": 0,
        "upstream_backoff_factor": 0.001,
        "proxy_base_url": "http://testserver",
        "artifact_cache_enabled": True,
        "artifacts_dir": str(root),
    }
    values.update(overrides)
    return Settings.model_validate(values)


def _build_app(settings: Settings, upstream: httpx.AsyncClient) -> FastAPI:
    """App con los dos routers, el almacén de artefactos y sin detectores de red."""
    app = FastAPI()
    app.dependency_overrides[get_settings] = lambda: settings
    app.state.token_store = _TokenStore()
    app.state.upstream_client = upstream
    app.state.pypi_registry = PyPIRegistry(upstream, settings)
    app.state.artifact_store = ArtifactStore(settings) if settings.artifact_cache_enabled else None
    app.include_router(npm_router)
    app.include_router(pypi_router)
    return app


@dataclass(frozen=True, slots=True)
class _Proxy:
    """Cliente autenticado contra la app, con su almacén de artefactos."""

    client: httpx.AsyncClient
    app: FastAPI
    store: ArtifactStore | None


def _entry_path(root: Path, key: str) -> Path:
    """Ruta en disco de la entrada ``key`` dentro de la raíz del almacén."""
    algorithm, _, digest = key.partition(":")
    return root / algorithm / digest[:2] / digest


def _empty_store(root: Path) -> bool:
    """``True`` si la raíz no se creó o no guardó nada (ni temporales pendientes)."""
    return not root.exists() or not list(root.iterdir())


async def _stored(store: ArtifactStore, key: str, identity: str) -> bytes | None:
    """Bytes que el almacén devuelve verificado para ``(key, identity)``."""
    artifact = await store.open_verified(key, identity)
    if artifact is None:
        return None
    try:
        return b"".join([chunk async for chunk in artifact.iter_chunks()])
    finally:
        await artifact.close()


@pytest.fixture(autouse=True)
def _skip_pypi_json_api(monkeypatch: pytest.MonkeyPatch) -> None:
    """La JSON API de PyPI no hace falta aquí: sin ella decide el índice simple."""

    async def _missing(self: object, name: str) -> None:
        raise ProjectNotFoundError(name)

    monkeypatch.setattr(PyPIRegistry, "fetch_metadata", _missing)


@pytest.fixture
def store_logs(monkeypatch: pytest.MonkeyPatch) -> list[EventDict]:
    """Eventos de log del almacén, capturados sin depender del pipeline global."""
    capture = LogCapture()
    monkeypatch.setattr(artifacts_module, "_log", structlog.wrap_logger(None, processors=[capture]))
    return capture.entries


MakeProxy = Callable[..., AbstractAsyncContextManager[_Proxy]]


@pytest.fixture
def make_proxy(tmp_path: Path) -> MakeProxy:
    """Fábrica de apps sobre un mismo directorio de artefactos (un reinicio la reusa)."""

    @asynccontextmanager
    async def factory(
        root: Path, *, token: str = TOKEN, **overrides: object
    ) -> AsyncIterator[_Proxy]:
        settings = _settings(root, **overrides)
        upstream = build_upstream_client(settings)
        app = _build_app(settings, upstream)
        headers = {"Authorization": f"Bearer {token}"}
        transport = httpx.ASGITransport(app=app)
        try:
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver", headers=headers
            ) as client:
                yield _Proxy(client=client, app=app, store=app.state.artifact_store)
        finally:
            await upstream.aclose()

    return factory


@respx.mock
async def test_a_second_download_of_the_same_tarball_does_not_refetch(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """(a) Dos GET seguidos del mismo tarball dejan el upstream con una sola llamada."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    tarball = respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    async with make_proxy(tmp_path / "artifacts") as proxy:
        first = await proxy.client.get(NPM_PATH)
        second = await proxy.client.get(NPM_PATH)
    assert first.status_code == 200
    assert second.status_code == 200
    assert first.content == second.content == NPM_BYTES
    assert tarball.call_count == 1


@respx.mock
async def test_a_new_app_instance_serves_the_stored_artifact(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """(b) Una segunda app sobre el mismo directorio lo sirve sin ir al upstream."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    tarball = respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as first_app:
        assert (await first_app.client.get(NPM_PATH)).content == NPM_BYTES
    async with make_proxy(root) as restarted_app:
        assert restarted_app.store is not None
        response = await restarted_app.client.get(NPM_PATH)
    assert response.status_code == 200
    assert response.content == NPM_BYTES
    assert hashlib.sha256(response.content).digest() == hashlib.sha256(NPM_BYTES).digest()
    assert tarball.call_count == 1


@respx.mock
async def test_a_corrupted_stored_file_is_refetched_and_repaired(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """(c) Un archivo corrupto es un fallo de caché: una sola ida más al upstream."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    tarball = respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        assert proxy.store is not None
        assert (await proxy.client.get(NPM_PATH)).content == NPM_BYTES
        _entry_path(root, NPM_KEY).write_bytes(b"corrupted-on-disk")
        repaired = await proxy.client.get(NPM_PATH)
        again = await proxy.client.get(NPM_PATH)
        stored = await _stored(proxy.store, NPM_KEY, NPM_IDENTITY)
    assert repaired.status_code == 200
    assert repaired.content == NPM_BYTES
    assert again.content == NPM_BYTES
    assert tarball.call_count == 2
    assert stored == NPM_BYTES


@respx.mock
async def test_a_pypi_file_is_served_from_the_store_on_the_second_request(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """La misma garantía en la ruta de archivos de PyPI."""
    wheel = respx.get(PYPI_A_URL).respond(200, content=PYPI_A_BYTES)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        assert proxy.store is not None
        first = await proxy.client.get(PYPI_A_HASHED_PATH)
        second = await proxy.client.get(PYPI_A_HASHED_PATH)
        stored = await _stored(proxy.store, PYPI_A_KEY, PYPI_A_IDENTITY)
    assert first.content == second.content == PYPI_A_BYTES
    assert first.status_code == second.status_code == 200
    assert wheel.call_count == 1
    assert stored == PYPI_A_BYTES


@respx.mock
async def test_a_cache_hit_answers_with_the_upstream_headers(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """Un acierto de caché responde con las mismas cabeceras que el camino upstream."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    async with make_proxy(tmp_path / "artifacts") as proxy:
        miss = await proxy.client.get(NPM_PATH)
        hit = await proxy.client.get(NPM_PATH)
    assert dict(miss.headers) == dict(hit.headers)
    assert hit.headers["content-type"] == "application/octet-stream"
    assert hit.headers[DECISION_HEADER] == "allow"
    assert "content-length" not in hit.headers


@respx.mock
async def test_a_disabled_store_never_caches(tmp_path: Path, make_proxy: MakeProxy) -> None:
    """Con la caché desactivada no se escribe nada en disco y se baja siempre."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    tarball = respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    async with make_proxy(tmp_path / "artifacts", artifact_cache_enabled=False) as proxy:
        assert proxy.store is None
        first = await proxy.client.get(NPM_PATH)
        second = await proxy.client.get(NPM_PATH)
    assert first.content == second.content == NPM_BYTES
    assert tarball.call_count == 2


@respx.mock
async def test_cached_and_uncached_bodies_are_the_upstream_bytes(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """(1) Acierto y fallo de caché entregan los mismos bytes que el upstream."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    expected = hashlib.sha256(NPM_BYTES).hexdigest()
    async with make_proxy(tmp_path / "artifacts") as proxy:
        uncached = await proxy.client.get(NPM_PATH)
        cached = await proxy.client.get(NPM_PATH)
    assert hashlib.sha256(uncached.content).hexdigest() == expected
    assert hashlib.sha256(cached.content).hexdigest() == expected
    assert uncached.content == cached.content == NPM_BYTES


@respx.mock
async def test_a_blocked_version_is_refused_before_the_cache_is_touched(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """(2) Una versión bloqueada responde 403 aunque su artefacto ya esté guardado."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    tarball = respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        assert proxy.store is not None
        assert (await proxy.client.get(NPM_PATH)).status_code == 200
        stored_before = await _stored(proxy.store, NPM_KEY, NPM_IDENTITY)
        proxy.app.state.analyzers = (_BlockingAnalyzer(Ecosystem.NPM, NPM_PACKAGE, "1.0.0"),)
        blocked = await proxy.client.get(NPM_PATH)
        stored_after = await _stored(proxy.store, NPM_KEY, NPM_IDENTITY)
    assert blocked.status_code == 403
    assert blocked.headers[DECISION_HEADER] == "block"
    assert tarball.call_count == 1
    assert stored_before == stored_after == NPM_BYTES
    digest = NPM_KEY.partition(":")[2]
    assert sorted(path.name for path in _entry_path(root, NPM_KEY).parent.iterdir()) == [
        digest,
        f"{digest}.ids",
    ]


@respx.mock
async def test_a_blocked_pypi_file_is_refused_before_the_cache_is_touched(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """(2) Lo mismo en la ruta de PyPI: el bloqueo manda sobre la caché."""
    wheel = respx.get(PYPI_A_URL).respond(200, content=PYPI_A_BYTES)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        assert proxy.store is not None
        assert (await proxy.client.get(PYPI_A_HASHED_PATH)).status_code == 200
        stored_before = await _stored(proxy.store, PYPI_A_KEY, PYPI_A_IDENTITY)
        proxy.app.state.analyzers = (_BlockingAnalyzer(Ecosystem.PYPI, "alpha", "1.0"),)
        blocked = await proxy.client.get(PYPI_A_HASHED_PATH)
        stored_after = await _stored(proxy.store, PYPI_A_KEY, PYPI_A_IDENTITY)
    assert blocked.status_code == 403
    assert blocked.headers[DECISION_HEADER] == "block"
    assert wheel.call_count == 1
    assert stored_before == stored_after == PYPI_A_BYTES


@respx.mock
async def test_an_upstream_hash_mismatch_is_never_committed(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """(4) El tarball cortado por el hash no deja nada en el almacén."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    tarball = respx.get(NPM_TARBALL_URL).respond(200, content=b"tampered-tarball")
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        with pytest.raises(UpstreamIntegrityError):
            await proxy.client.get(NPM_PATH)
    assert tarball.call_count == 1
    assert not _entry_path(root, NPM_KEY).exists()
    assert _empty_store(root)


@respx.mock
async def test_a_client_that_disconnects_mid_stream_commits_nothing(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """(5) Si el envío falla a mitad, el temporal se descarta y no queda entrada."""
    content = b"stream-bytes-" * 4096
    key = f"sha512:{hashlib.sha512(content).hexdigest()}"
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, content)
    )
    tarball = respx.get(NPM_TARBALL_URL).respond(200, content=content)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        assert proxy.store is not None
        stream_started = False
        client_left = asyncio.Event()

        async def receive() -> Message:
            """El cliente no manda nada más: queda esperando, como uno desconectado."""
            await client_left.wait()
            return {"type": "http.disconnect"}

        async def send(message: Message) -> None:
            nonlocal stream_started
            if message["type"] != "http.response.body" or stream_started:
                return
            stream_started = True
            raise ConnectionResetError("the client stopped reading")

        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": NPM_PATH,
            "raw_path": NPM_PATH.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": [
                (b"host", b"testserver"),
                (b"authorization", f"Bearer {TOKEN}".encode()),
            ],
            "client": ("testclient", 50000),
            "server": ("testserver", 80),
        }
        with pytest.raises(ConnectionResetError):
            await proxy.app(scope, receive, send)

    assert stream_started
    assert tarball.call_count == 1
    assert not _entry_path(root, key).exists()
    assert _empty_store(root)


@respx.mock
async def test_two_packages_get_independent_decisions_on_the_same_bytes(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """(6) Los mismos bytes cacheados no comparten decisión entre dos paquetes."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    express = respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    respx.get(COPY_PACKUMENT_URL).respond(
        200, json=_npm_packument(COPY_PACKAGE, COPY_FILENAME, COPY_TARBALL_URL, NPM_BYTES)
    )
    copy_tarball = respx.get(COPY_TARBALL_URL).respond(200, content=NPM_BYTES)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        assert proxy.store is not None
        assert (await proxy.client.get(NPM_PATH)).content == NPM_BYTES
        assert (await proxy.client.get(COPY_PATH)).content == NPM_BYTES
        assert express.call_count == copy_tarball.call_count == 1
        assert await _stored(proxy.store, NPM_KEY, COPY_IDENTITY) == NPM_BYTES
        proxy.app.state.analyzers = (_BlockingAnalyzer(Ecosystem.NPM, NPM_PACKAGE, "1.0.0"),)
        blocked = await proxy.client.get(NPM_PATH)
        still_allowed = await proxy.client.get(COPY_PATH)
    assert blocked.status_code == 403
    assert still_allowed.status_code == 200
    assert still_allowed.content == NPM_BYTES
    assert copy_tarball.call_count == 1


@respx.mock
async def test_a_writer_failure_never_changes_the_response(
    tmp_path: Path, make_proxy: MakeProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(7) Un OSError del escritor desactiva la caché y el cliente recibe los bytes."""

    async def _no_space(self: ArtifactWriter, chunk: bytes) -> None:
        del self, chunk
        raise OSError("no space left on device")

    monkeypatch.setattr(ArtifactWriter, "write", _no_space)
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        response = await proxy.client.get(NPM_PATH)
    assert response.status_code == 200
    assert response.content == NPM_BYTES
    assert response.headers[DECISION_HEADER] == "allow"
    assert not _entry_path(root, NPM_KEY).exists()


@respx.mock
async def test_a_full_store_serves_the_download_and_logs_once(
    tmp_path: Path,
    make_proxy: MakeProxy,
    store_logs: list[EventDict],
) -> None:
    """(8) Al alcanzar el tope no se cachea, se sirve y se avisa una sola vez."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    tarball = respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    root = tmp_path / "artifacts"
    async with make_proxy(root, artifacts_max_bytes=len(NPM_BYTES) - 1) as proxy:
        first = await proxy.client.get(NPM_PATH)
        second = await proxy.client.get(NPM_PATH)
    assert first.status_code == second.status_code == 200
    assert first.content == second.content == NPM_BYTES
    assert tarball.call_count == 2
    assert not _entry_path(root, NPM_KEY).exists()
    full = [entry for entry in store_logs if entry.get("event") == "artifact_cache.full"]
    assert len(full) == 1


@respx.mock
async def test_the_pypi_digest_route_never_serves_another_artifact(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """(9) Con A guardada, el digest de A con la ruta de B se corta por el hash."""
    alpha = respx.get(PYPI_A_URL).respond(200, content=PYPI_A_BYTES)
    beta = respx.get(PYPI_B_URL).respond(200, content=PYPI_B_BYTES)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        assert proxy.store is not None
        assert (await proxy.client.get(PYPI_A_HASHED_PATH)).content == PYPI_A_BYTES
        primed = await _stored(proxy.store, PYPI_A_KEY, PYPI_A_IDENTITY)
        with pytest.raises(UpstreamIntegrityError):
            await proxy.client.get(MIXED_PATH)
        after = await _stored(proxy.store, PYPI_A_KEY, PYPI_A_IDENTITY)
    assert primed == after == PYPI_A_BYTES
    assert alpha.call_count == 1
    assert beta.call_count == 1
    assert not _entry_path(root, PYPI_B_KEY).exists()


@respx.mock
async def test_a_cache_hit_records_the_observed_build_download(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """Un acierto de caché registra el artefacto en su build observado, como el fallo."""
    observed = InMemoryObservedBuildStore()
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )
    tarball = respx.get(NPM_TARBALL_URL).respond(200, content=NPM_BYTES)
    async with make_proxy(tmp_path / "artifacts") as proxy:
        proxy.app.state.observed_builds = observed
        miss = await proxy.client.get(NPM_PATH, headers={"X-Build-Id": "build-miss"})
        hit = await proxy.client.get(NPM_PATH, headers={"X-Build-Id": "build-hit"})
        missed = await observed.get_artifacts(PROJECT, "build-miss")
        hitted = await observed.get_artifacts(PROJECT, "build-hit")
    assert miss.status_code == hit.status_code == 200
    assert miss.content == hit.content == NPM_BYTES
    assert tarball.call_count == 1
    expected = f"sha512:{hashlib.sha512(NPM_BYTES).hexdigest()}"
    assert [artifact.digest for artifact in missed] == [expected]
    assert [artifact.digest for artifact in hitted] == [expected]


@respx.mock
async def test_a_cache_hit_records_the_observed_build_pypi_file(
    tmp_path: Path, make_proxy: MakeProxy
) -> None:
    """El acierto de caché también registra el archivo PyPI en su build observado."""
    observed = InMemoryObservedBuildStore()
    respx.get(PYPI_A_URL).respond(200, content=PYPI_A_BYTES)
    async with make_proxy(tmp_path / "artifacts") as proxy:
        proxy.app.state.observed_builds = observed
        miss = await proxy.client.get(PYPI_A_HASHED_PATH, headers={"X-Build-Id": "build-miss"})
        hit = await proxy.client.get(PYPI_A_HASHED_PATH, headers={"X-Build-Id": "build-hit"})
        missed = await observed.get_artifacts(PROJECT, "build-miss")
        hitted = await observed.get_artifacts(PROJECT, "build-hit")
    assert miss.status_code == hit.status_code == 200
    assert miss.content == hit.content == PYPI_A_BYTES
    expected = f"sha256:{PYPI_A_SHA}"
    assert [artifact.digest for artifact in missed] == [expected]
    assert [artifact.digest for artifact in hitted] == [expected]


async def test_download_writer_skips_cache_when_occupancy_scan_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Un fallo al medir ocupación degrada a upstream sin caché, nunca a 500."""
    store = ArtifactStore(_settings(tmp_path))

    def fail_occupied() -> int:
        raise OSError("cache volume unavailable")

    monkeypatch.setattr(store, "_occupied", fail_occupied)
    writer = await download_writer(store, "sha256", "a" * 64, "npm:x:x-1.0.0.tgz")
    assert writer is None


async def test_download_writer_opens_the_temporary_off_the_event_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """El temporal se abre fuera del event loop: el hilo que lo crea no es el principal."""
    store = ArtifactStore(_settings(tmp_path))
    seen: list[threading.Thread] = []
    original_open = store.open_writer

    def spied_open_writer(key: str, identity: str) -> ArtifactWriter:
        seen.append(threading.current_thread())
        return original_open(key, identity)

    monkeypatch.setattr(store, "open_writer", spied_open_writer)
    writer = await download_writer(store, "sha256", "a" * 64, "npm:x:x-1.0.0.tgz")
    assert writer is not None
    assert seen
    assert all(thread is not threading.main_thread() for thread in seen)
    await writer.abort()


@respx.mock
async def test_a_cancelled_upstream_open_leaves_no_temporary(
    tmp_path: Path, make_proxy: MakeProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Una cancelación al abrir el tarball aborta el escritor y no deja temporal."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )

    async def cancelled_open(*args: object, **kwargs: object) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(npm_routes, "open_tarball", cancelled_open)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        with pytest.raises(asyncio.CancelledError):
            await proxy.client.get(NPM_PATH)
    assert _empty_store(root)


@respx.mock
async def test_an_unhandled_upstream_open_error_leaves_no_temporary(
    tmp_path: Path, make_proxy: MakeProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Una excepción no mapeada al abrir el tarball también aborta y no deja temporal."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )

    async def broken_open(*args: object, **kwargs: object) -> None:
        raise RuntimeError("unexpected upstream failure")

    monkeypatch.setattr(npm_routes, "open_tarball", broken_open)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        with pytest.raises(RuntimeError, match="unexpected upstream failure"):
            await proxy.client.get(NPM_PATH)
    assert _empty_store(root)


@respx.mock
async def test_a_handled_upstream_open_error_keeps_its_http_mapping(
    tmp_path: Path, make_proxy: MakeProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Control: un error mapeado sigue dando 502 con su JSON y tampoco deja temporal."""
    respx.get(NPM_PACKUMENT_URL).respond(
        200, json=_npm_packument(NPM_PACKAGE, NPM_FILENAME, NPM_TARBALL_URL, NPM_BYTES)
    )

    async def refused_open(*args: object, **kwargs: object) -> None:
        raise UpstreamRequestError("registry unreachable")

    monkeypatch.setattr(npm_routes, "open_tarball", refused_open)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        response = await proxy.client.get(NPM_PATH)
    assert response.status_code == 502
    assert response.json() == {"error": "upstream unavailable"}
    assert _empty_store(root)


@respx.mock
async def test_a_cancelled_pypi_open_leaves_no_temporary(
    tmp_path: Path, make_proxy: MakeProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lo mismo en PyPI: la cancelación al abrir la descarga no deja temporal."""
    respx.get(PYPI_A_URL).respond(200, content=PYPI_A_BYTES)

    async def cancelled_open(*args: object, **kwargs: object) -> None:
        raise asyncio.CancelledError

    router_module = importlib.import_module("supply_shield.proxy.pypi.router")
    monkeypatch.setattr(router_module, "open_upstream_download", cancelled_open)
    root = tmp_path / "artifacts"
    async with make_proxy(root) as proxy:
        with pytest.raises(asyncio.CancelledError):
            await proxy.client.get(PYPI_A_HASHED_PATH)
    assert _empty_store(root)
