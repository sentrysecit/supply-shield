"""Rutas FastAPI del espejo del registro npm (packuments y tarballs).

Todas las rutas exigen el token de proyecto (ADR 0006): npm lo envía si el
``.npmrc`` tiene ``//<host>/npm/:_authToken=...``. El nombre del paquete llega ya
decodificado una vez por el servidor ASGI y no se vuelve a decodificar.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any

import httpx
import structlog
from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse

from supply_shield.api.auth import get_request_context
from supply_shield.config import Settings, get_settings
from supply_shield.core.enums import DecisionAction, Ecosystem
from supply_shield.core.package_ref import PackageRef
from supply_shield.core.request_context import RequestContext
from supply_shield.metrics import record_rejection
from supply_shield.proxy.dependencies import get_upstream_client
from supply_shield.proxy.download import (
    cached_artifact,
    cached_response,
    download_writer,
    verified_response,
)
from supply_shield.proxy.enforcement import (
    DECISION_HEADER,
    EnforcementTarget,
    _is_stable_semver,
    blocked_response,
    blocked_versions,
    decide_versions,
    drop_blocked_npm_versions,
    newest_version,
    strictest_action,
)
from supply_shield.proxy.npm.packument import (
    IntegrityUnavailableError,
    InvalidPackumentError,
    fetch_packument,
    parse_packument,
    rewrite_tarballs,
    to_upstream_metadata,
    versions_of,
)
from supply_shield.proxy.npm.tarball import TarballNotFoundError, open_tarball, resolve_tarball
from supply_shield.proxy.upstream import (
    UpstreamHostError,
    UpstreamRequestError,
    UpstreamTooLargeError,
)
from supply_shield.proxy.validation import validate_package_name, validate_tarball_filename
from supply_shield.sbom.observed import make_verified_recorder

router = APIRouter(prefix="/npm", tags=["npm"])
_log = structlog.get_logger(__name__)

# Cómo responde el proxy a cada error del upstream: status y mensaje para el cliente.
_UPSTREAM_ERRORS: tuple[tuple[type[Exception], int, str], ...] = (
    (UpstreamHostError, status.HTTP_403_FORBIDDEN, "upstream host not allowed"),
    (TarballNotFoundError, status.HTTP_404_NOT_FOUND, "tarball not found"),
    (InvalidPackumentError, status.HTTP_502_BAD_GATEWAY, "invalid upstream response"),
    (IntegrityUnavailableError, status.HTTP_502_BAD_GATEWAY, "invalid upstream response"),
    (UpstreamTooLargeError, status.HTTP_502_BAD_GATEWAY, "upstream response too large"),
    (UpstreamRequestError, status.HTTP_502_BAD_GATEWAY, "upstream unavailable"),
)
_HANDLED_ERRORS: tuple[type[Exception], ...] = tuple(error for error, _, _ in _UPSTREAM_ERRORS)


@dataclass(frozen=True, slots=True)
class _ProxyRequest:
    """Lo que necesita cada ruta npm: ajustes, cliente upstream y proyecto autenticado."""

    settings: Settings
    client: httpx.AsyncClient
    context: RequestContext


def _proxy_request(
    settings: Annotated[Settings, Depends(get_settings)],
    client: Annotated[httpx.AsyncClient, Depends(get_upstream_client)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> _ProxyRequest:
    """Dependencia que autentica la petición y reúne lo que usan las rutas."""
    return _ProxyRequest(settings=settings, client=client, context=context)


ProxyRequestDep = Annotated[_ProxyRequest, Depends(_proxy_request)]


def _error(message: str, status_code: int) -> JSONResponse:
    """Respuesta de error JSON con la forma que usan todas las rutas npm."""
    return JSONResponse({"error": message}, status_code=status_code)


def _invalid_name(package: str, project: str) -> JSONResponse | None:
    """Valida el nombre antes de cualquier E/S; devuelve el 400 si no es válido."""
    try:
        validate_package_name(Ecosystem.NPM, package)
    except ValueError:
        record_rejection("invalid_name", value=package, ecosystem="npm", project=project)
        return _error("invalid package name", status.HTTP_400_BAD_REQUEST)
    return None


def _upstream_error(error: Exception, event: str, **fields: Any) -> JSONResponse:
    """Registra un error del upstream y lo traduce a su respuesta HTTP."""
    if isinstance(error, UpstreamHostError):
        record_rejection("ssrf", ecosystem="npm", project=fields.get("project"))
    for error_type, status_code, message in _UPSTREAM_ERRORS:
        if isinstance(error, error_type):
            _log.warning(event, reason=type(error).__name__, status=status_code, **fields)
            return _error(message, status_code)
    raise error


async def _serve_packument(package: str, request: Request, proxy: _ProxyRequest) -> Response:
    """Lógica compartida para servir el packument de un paquete (scoped o no)."""
    project = proxy.context.project
    if (rejected := _invalid_name(package, project)) is not None:
        return rejected
    accept = request.headers.get("accept")
    _log.info("npm.packument.request", package=package, accept=accept, project=project)
    try:
        upstream_response = await fetch_packument(
            proxy.client, package, proxy.settings, accept=accept
        )
        packument = (
            parse_packument(upstream_response)
            if upstream_response.status_code == status.HTTP_200_OK
            else None
        )
        action = DecisionAction.ALLOW.value
        if packument is not None:
            action = await _apply_npm_policy(request, proxy, package, packument)
            rewrite_tarballs(packument, proxy.settings.proxy_base_url)
    except _HANDLED_ERRORS as error:
        return _upstream_error(
            error, "npm.packument.upstream_error", package=package, project=project
        )

    media_type = upstream_response.headers.get("content-type", "application/json")
    if packument is not None:
        _log.info("npm.packument.served", package=package, status=status.HTTP_200_OK)
        return JSONResponse(
            content=packument,
            media_type=media_type,
            headers={DECISION_HEADER: action},
        )

    _log.info(
        "npm.packument.upstream_status",
        package=package,
        status=upstream_response.status_code,
    )
    return Response(
        content=upstream_response.content,
        status_code=upstream_response.status_code,
        media_type=media_type,
    )


@router.get("/{package}")
async def get_packument(package: str, request: Request, proxy: ProxyRequestDep) -> Response:
    """Sirve el packument de un paquete npm sin scope (p. ej. `express`)."""
    return await _serve_packument(package, request, proxy)


@router.get("/{scope}/{name}")
async def get_scoped_packument(
    scope: str,
    name: str,
    request: Request,
    proxy: ProxyRequestDep,
) -> Response:
    """Sirve el packument de un paquete npm con scope (p. ej. `@types/node`).

    Si ``scope`` no empieza por ``@`` el nombre no es válido y se responde 400: así
    rutas del registro como ``/express/latest`` no se reenvían al upstream.
    """
    return await _serve_packument(f"{scope}/{name}", request, proxy)


async def _apply_npm_policy(
    request: Request,
    proxy: _ProxyRequest,
    package: str,
    packument: dict[str, Any],
) -> str:
    """Quita las versiones bloqueadas y devuelve la acción más estricta de la respuesta."""
    metadata = to_upstream_metadata(packument, package)
    tags = packument.get("dist-tags")
    tagged = (
        [version for version in tags.values() if isinstance(version, str)]
        if isinstance(tags, dict)
        else []
    )
    time_data = packument.get("time", {}) if isinstance(packument.get("time"), dict) else {}
    all_versions = list(versions_of(packument).keys())
    untagged = [v for v in all_versions if v not in tagged]

    def _version_time(version: str) -> datetime:
        t = time_data.get(version)
        if isinstance(t, str):
            try:
                return datetime.fromisoformat(t.replace("Z", "+00:00"))
            except ValueError:
                pass
        return datetime.min.replace(tzinfo=UTC)

    untagged_sorted = sorted(untagged, key=_version_time, reverse=True)
    prioritized = tuple(dict.fromkeys([*tagged, *untagged_sorted]))
    decisions = await decide_versions(
        request.app,
        proxy.settings,
        metadata,
        EnforcementTarget(
            Ecosystem.NPM,
            package,
            prioritized,
            proxy.context,
        ),
    )
    if isinstance(tags, dict):
        latest = tags.get("latest")
        for tag, version in list(tags.items()):
            if isinstance(version, str) and (
                version not in decisions or decisions[version].degraded
            ):
                del tags[tag]
        if isinstance(latest, str) and (
            latest not in decisions
            or decisions[latest].degraded
            or decisions[latest].action is DecisionAction.BLOCK
        ):
            tags.pop("latest", None)
            allowed = [
                version
                for version, decision in decisions.items()
                if decision.action is not DecisionAction.BLOCK and not decision.degraded
            ]
            stable_allowed = [v for v in allowed if _is_stable_semver(v)]
            if stable_allowed:
                replacement = newest_version(stable_allowed)
                if replacement is not None:
                    tags["latest"] = replacement
    blocked = blocked_versions(decisions)
    if blocked:
        _log.info("npm.packument.versions_blocked", package=package, versions=sorted(blocked))
    drop_blocked_npm_versions(packument, blocked)
    return strictest_action(decisions.values()).value


async def _serve_tarball(
    package: str, filename: str, request: Request, proxy: _ProxyRequest
) -> Response:
    """Lógica compartida para resolver y servir un tarball (scoped o no).

    La descarga upstream se abre y se valida antes de responder, así que un error
    del upstream llega al cliente como 403, 404 o 502 y no como un 200 cortado.
    """
    project = proxy.context.project
    if (rejected := _invalid_name(package, project)) is not None:
        return rejected
    try:
        validate_tarball_filename(package, filename)
    except ValueError:
        record_rejection("path_traversal", value=filename, ecosystem="npm", project=project)
        return _error("invalid tarball filename", status.HTTP_400_BAD_REQUEST)
    _log.info("npm.tarball.request", package=package, filename=filename, project=project)
    store = getattr(request.app.state, "artifact_store", None)
    identity: str | None = None
    writer = None
    try:
        tarball = await resolve_tarball(proxy.client, package, filename, proxy.settings)
        decisions = await decide_versions(
            request.app,
            proxy.settings,
            tarball.metadata,
            EnforcementTarget(Ecosystem.NPM, package, (tarball.version,), proxy.context),
        )
        decision = decisions.get(tarball.version)
        if decision is not None and decision.action is DecisionAction.BLOCK:
            _log.info(
                "npm.tarball.blocked",
                package=package,
                filename=filename,
                version=tarball.version,
            )
            refused = PackageRef.of(Ecosystem.NPM, package, tarball.version)
            return blocked_response(refused, decision)
        action = DecisionAction.ALLOW if decision is None else decision.action
        on_verified = make_verified_recorder(
            request.app,
            proxy.context,
            PackageRef.of(Ecosystem.NPM, package, tarball.version),
            decision,
        )
        identity = f"{PackageRef.of(Ecosystem.NPM, package, tarball.version).identity}:{filename}"
        algorithm = tarball.digest.algorithm
        digest = tarball.digest.hex
        cached = await cached_artifact(store, algorithm, digest, identity)
        if cached is not None:
            _log.info(
                "npm.tarball.cache_hit",
                package=package,
                filename=filename,
                project=project,
            )
            return cached_response(
                cached, headers={DECISION_HEADER: action.value}, on_verified=on_verified
            )
        writer = await download_writer(store, algorithm, digest, identity)
        download = await open_tarball(proxy.client, tarball, proxy.settings, writer=writer)
    except _HANDLED_ERRORS as error:
        if writer is not None:
            await writer.abort()
        return _upstream_error(
            error,
            "npm.tarball.upstream_error",
            package=package,
            filename=filename,
            project=project,
        )
    except BaseException:
        if writer is not None:
            await writer.abort()
        raise
    _log.info("npm.tarball.streaming", package=package, filename=filename)
    return verified_response(
        download, headers={DECISION_HEADER: action.value}, on_verified=on_verified
    )


@router.get("/{package}/-/{filename}")
async def get_tarball(
    package: str, filename: str, request: Request, proxy: ProxyRequestDep
) -> Response:
    """Sirve un tarball de un paquete sin scope, verificando su integridad."""
    return await _serve_tarball(package, filename, request, proxy)


@router.get("/{scope}/{name}/-/{filename}")
async def get_scoped_tarball(
    scope: str,
    name: str,
    filename: str,
    request: Request,
    proxy: ProxyRequestDep,
) -> Response:
    """Sirve un tarball de un paquete con scope, verificando su integridad."""
    return await _serve_tarball(f"{scope}/{name}", filename, request, proxy)
