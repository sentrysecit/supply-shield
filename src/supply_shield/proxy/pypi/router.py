"""Rutas HTTP del espejo de PyPI, montadas bajo ``/pypi`` (ADR 0013).

Con ``index-url`` apuntando a ``<proxy>/pypi/simple``, pip y uv piden el índice en
``/pypi/simple/<nombre>/`` (HTML o JSON según ``Accept``) y descargan los artefactos
por las rutas reescritas ``/pypi/packages/...``. Todas las rutas exigen el token de
proyecto (ADR 0006). Sin barra final el índice se sirve igual, sin redirigir: no
hay ``Location`` que se pueda armar con datos del cliente (D1-4).
Antes de responder, cada versión pasa por la política (D1-3): las bloqueadas
salen del índice y el archivo directo responde 403.
"""

import re
from typing import Annotated

import httpx
import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.convertors import Convertor, register_url_convertor

from supply_shield.api.auth import get_request_context
from supply_shield.core.enums import DecisionAction, Ecosystem
from supply_shield.core.package_ref import PackageRef
from supply_shield.core.request_context import RequestContext
from supply_shield.core.upstream_metadata import UpstreamMetadata
from supply_shield.metrics import record_rejection
from supply_shield.proxy.download import (
    cached_artifact,
    cached_response,
    download_writer,
    open_upstream_download,
    verified_response,
)
from supply_shield.proxy.enforcement import (
    DECISION_HEADER,
    EnforcementTarget,
    blocked_response,
    blocked_versions,
    decide_versions,
    index_versions,
    metadata_from_simple,
    parsed_distribution,
    strictest_action,
    without_blocked_releases,
)
from supply_shield.proxy.pypi.accept import JSON_MEDIA_TYPE, choose_index_format
from supply_shield.proxy.pypi.models import IndexFormat
from supply_shield.proxy.pypi.registry import (
    InvalidProjectNameError,
    ProjectNotFoundError,
    PyPIRegistry,
)
from supply_shield.proxy.pypi.render import render_html, render_json
from supply_shield.proxy.pypi.urls import upstream_file_url
from supply_shield.proxy.upstream import (
    UpstreamHostError,
    UpstreamRequestError,
    UpstreamTooLargeError,
)
from supply_shield.proxy.validation import validate_artifact_path, validate_package_name
from supply_shield.sbom.observed import make_verified_recorder


class _AnyPathConvertor(Convertor[str]):
    """Como ``path`` pero también captura saltos de línea.

    Con ``.*`` una ruta con ``%0A`` no casaría (404) o perdería el salto final sin
    avisar; así llega entera a ``validate_artifact_path``, que la rechaza con 400.
    """

    regex = r"[\s\S]*"

    def convert(self, value: str) -> str:
        return value

    def to_string(self, value: str) -> str:
        return value


register_url_convertor("anypath", _AnyPathConvertor())

router = APIRouter(prefix="/pypi", tags=["pypi"])
_log = structlog.get_logger(__name__)

_HEX256 = re.compile(r"^[0-9a-f]{64}$")
_METADATA_SUFFIX = ".metadata"

# Cómo responde el proxy a cada error del upstream: status y mensaje para el cliente.
_UPSTREAM_ERRORS: tuple[tuple[type[Exception], int, str], ...] = (
    (UpstreamHostError, status.HTTP_403_FORBIDDEN, "upstream host not allowed"),
    (UpstreamTooLargeError, status.HTTP_502_BAD_GATEWAY, "upstream response too large"),
    (UpstreamRequestError, status.HTTP_502_BAD_GATEWAY, "upstream registry error"),
)
_HANDLED_ERRORS: tuple[type[Exception], ...] = tuple(error for error, _, _ in _UPSTREAM_ERRORS)

AuthDep = Annotated[RequestContext, Depends(get_request_context)]


def get_pypi_registry(request: Request) -> PyPIRegistry:
    """Dependencia que devuelve el cliente del espejo desde el estado de la app."""
    registry: object = getattr(request.app.state, "pypi_registry", None)
    if not isinstance(registry, PyPIRegistry):
        msg = "PyPI registry not initialized"
        raise RuntimeError(msg)
    return registry


RegistryDep = Annotated[PyPIRegistry, Depends(get_pypi_registry)]


def _http_error(error: Exception, event: str, **fields: str) -> HTTPException:
    """Registra un error del upstream y lo traduce a su respuesta HTTP."""
    if isinstance(error, UpstreamHostError):
        record_rejection("ssrf", ecosystem="pypi", project=fields.get("project"))
    for error_type, status_code, message in _UPSTREAM_ERRORS:
        if isinstance(error, error_type):
            _log.warning(event, reason=type(error).__name__, status=status_code, **fields)
            return HTTPException(status_code=status_code, detail=message)
    raise error


@router.get("/simple/{project}/")
@router.get("/simple/{project}")
async def simple_index(
    request: Request,
    project: str,
    registry: RegistryDep,
    context: AuthDep,
) -> Response:
    """Sirve el índice simple del proyecto en HTML (PEP 503) o JSON (PEP 691).

    Un nombre que no cumple la PEP 503 responde 404, como un proyecto inexistente,
    sin consultar el upstream.
    """
    try:
        validate_package_name(Ecosystem.PYPI, project)
    except ValueError as error:
        record_rejection("invalid_name", value=project, ecosystem="pypi", project=context.project)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="invalid package name",
        ) from error
    _log.info("pypi.index.request", package=project, project=context.project)
    try:
        parsed = await registry.fetch_index(project)
    except ProjectNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"package {project!r} not found upstream",
        ) from error
    except _HANDLED_ERRORS as error:
        raise _http_error(
            error, "pypi.index.upstream_error", package=project, project=context.project
        ) from error
    fetched = await _optional_metadata(registry, parsed.name)
    metadata = fetched if fetched is not None else metadata_from_simple(parsed)
    names = list(
        dict.fromkeys(
            [*index_versions(parsed), *(release.version for release in metadata.versions)]
        )
    )
    decisions = await decide_versions(
        request.app,
        registry.settings,
        metadata,
        EnforcementTarget(Ecosystem.PYPI, parsed.name, tuple(names), context),
    )
    blocked = blocked_versions(decisions)
    if blocked:
        _log.info("pypi.index.versions_blocked", package=parsed.name, versions=sorted(blocked))
    visible = without_blocked_releases(parsed, blocked)
    headers = {DECISION_HEADER: strictest_action(decisions.values()).value}
    base_url = registry.settings.proxy_base_url
    files_base_url = registry.settings.pypi_files_base_url
    if choose_index_format(request.headers.get("accept")) is IndexFormat.JSON:
        return JSONResponse(
            render_json(visible, base_url, files_base_url),
            media_type=JSON_MEDIA_TYPE,
            headers=headers,
        )
    return HTMLResponse(render_html(visible, base_url, files_base_url), headers=headers)


async def _optional_metadata(registry: PyPIRegistry, name: str) -> UpstreamMetadata | None:
    """JSON API de PyPI. Si no responde, las heurísticas siguen con el índice simple."""
    try:
        return await registry.fetch_metadata(name)
    except (
        ProjectNotFoundError,
        InvalidProjectNameError,
        UpstreamHostError,
        UpstreamRequestError,
        UpstreamTooLargeError,
        httpx.HTTPError,
        ValueError,
    ) as error:
        _log.warning("pypi.metadata.unavailable", package=name, reason=type(error).__name__)
        return None


async def _serve_file(
    request: Request,
    registry: PyPIRegistry,
    path: str,
    expected_sha256: str | None,
    context: RequestContext,
) -> Response:
    """Abre la descarga upstream, la valida y la reenvía byte a byte.

    La metadata PEP 658 (``.metadata``) no se verifica con el hash del archivo:
    es otro contenido y el cliente la comprueba con el hash de ``data-core-metadata``.
    """
    try:
        validate_artifact_path(path)
    except ValueError as error:
        record_rejection("path_traversal", value=path, ecosystem="pypi", project=context.project)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid file path"
        ) from error
    parsed = parsed_distribution(path)
    if parsed is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="invalid distribution filename",
        )
    name, version = parsed
    metadata = await _optional_metadata(registry, name)
    decisions = await decide_versions(
        request.app,
        registry.settings,
        metadata,
        EnforcementTarget(Ecosystem.PYPI, name, (version,), context),
    )
    decision = decisions.get(version)
    if decision is not None and decision.action is DecisionAction.BLOCK:
        _log.info("pypi.file.blocked", path=path, version=version, project=context.project)
        return blocked_response(PackageRef.of(Ecosystem.PYPI, name, version), decision)
    is_metadata = path.endswith(_METADATA_SUFFIX)
    if is_metadata:
        expected_sha256 = None
    action = DecisionAction.ALLOW if decision is None else decision.action
    on_verified = (
        None
        if is_metadata
        else make_verified_recorder(
            request.app,
            context,
            PackageRef.of(Ecosystem.PYPI, name, version),
            decision,
        )
    )
    _log.info("pypi.file.request", path=path, project=context.project)
    # La decisión ya está tomada: recién ahora se consulta la caché. La identidad
    # es el nombre normalizado y el archivo del nombre parseado, nunca el digest
    # de la ruta: con el digest del cliente, una entrada ajena se podría servir
    # con otro nombre.
    store = getattr(request.app.state, "artifact_store", None)
    identity = f"pypi:{name}:{path.rsplit('/', 1)[-1]}"
    cached = await cached_artifact(store, "sha256", expected_sha256, identity)
    if cached is not None:
        _log.info("pypi.file.cache_hit", path=path, version=version, project=context.project)
        return cached_response(cached, headers={DECISION_HEADER: action.value})
    writer = download_writer(store, "sha256", expected_sha256, identity)
    try:
        download = await open_upstream_download(
            registry.client,
            upstream_file_url(f"packages/{path}", registry.settings.pypi_files_base_url),
            expected_sha256,
            registry.artifact_settings,
            algorithm="sha256",
            writer=writer,
        )
    except _HANDLED_ERRORS as error:
        if writer is not None:
            await writer.abort()
        raise _http_error(
            error, "pypi.file.upstream_error", path=path, project=context.project
        ) from error
    return verified_response(
        download, headers={DECISION_HEADER: action.value}, on_verified=on_verified
    )


@router.get("/packages/sha256/{digest}/{path:anypath}")
async def download_verified(
    request: Request, digest: str, path: str, registry: RegistryDep, context: AuthDep
) -> Response:
    """Reenvía el artefacto verificando su SHA-256 contra el de la ruta."""
    if _HEX256.fullmatch(digest) is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="sha256 must be a 64-character lowercase hex digest",
        )
    return await _serve_file(request, registry, path, digest, context)


@router.get("/packages/{path:anypath}")
async def download_artifact(
    request: Request, path: str, registry: RegistryDep, context: AuthDep
) -> Response:
    """Reenvía el artefacto upstream byte a byte, sin verificar (el índice no trajo hash)."""
    return await _serve_file(request, registry, path, None, context)
