"""API de builds (D2-4): ``GET /api/v1/builds/{build_id}/sbom``."""

from __future__ import annotations

import json
from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select

from supply_shield.api.admin.sboms import CYCLONEDX_MEDIA_TYPE
from supply_shield.api.auth import get_request_context
from supply_shield.core.request_context import RequestContext
from supply_shield.db import session as db_session
from supply_shield.db.models import Build, Project, Sbom
from supply_shield.sbom.observed import (
    ObservedBuildStore,
    build_observed_sbom,
    observed_store_from,
)

_log = structlog.get_logger(__name__)
_MAX_BUILD_ID_LENGTH = 255

router = APIRouter(prefix="/api/v1/builds", tags=["builds"])


def _get_observed_store(request: Request) -> ObservedBuildStore:
    store = observed_store_from(request.app)
    if store is None:
        msg = "Observed build store not initialized"
        raise RuntimeError(msg)
    return store


async def _persist_observed_sbom(project_name: str, build_id: str, sbom_json: str) -> None:
    """Guarda el SBOM observado en BD de forma *best-effort* (sin fallar si no hay BD)."""
    try:
        session_factory = db_session.get_session_factory()
    except RuntimeError:
        return
    try:
        async with session_factory() as session:
            project = await session.scalar(select(Project).where(Project.name == project_name))
            if project is None:
                project = Project(name=project_name)
                session.add(project)
                await session.flush()
            build = await session.scalar(
                select(Build).where(Build.project_id == project.id, Build.build_id == build_id)
            )
            if build is None:
                session.add(Build(project_id=project.id, build_id=build_id))
            session.add(
                Sbom(
                    project_id=project.id,
                    build_id=build_id,
                    sbom_json=json.loads(sbom_json),
                )
            )
            await session.commit()
    except Exception:
        _log.warning(
            "builds.sbom.persist_failed",
            project=project_name,
            build_id=build_id,
            exc_info=True,
        )


async def _load_stored_sbom(project_name: str, build_id: str) -> dict[str, object] | None:
    """Respaldo *best-effort* en BD si el build ya no está en memoria."""
    try:
        session_factory = db_session.get_session_factory()
    except RuntimeError:
        return None
    try:
        async with session_factory() as session:
            row = await session.scalar(
                select(Sbom)
                .join(Project, Project.id == Sbom.project_id)
                .where(Project.name == project_name, Sbom.build_id == build_id)
                .order_by(Sbom.created_at.desc())
                .limit(1)
            )
            if row is None or not isinstance(row.sbom_json, dict):
                return None
            return dict(row.sbom_json)
    except Exception:
        _log.warning(
            "builds.sbom.db_lookup_failed",
            project=project_name,
            build_id=build_id,
            exc_info=True,
        )
        return None


@router.get(
    "/{build_id}/sbom",
    summary="Obtener el SBOM observado de un build",
    responses={
        200: {
            "description": "SBOM CycloneDX 1.6 con los artefactos descargados en ese build.",
            "content": {CYCLONEDX_MEDIA_TYPE: {"schema": {"type": "object"}}},
        },
        400: {"description": "Identificador de build inválido."},
        401: {"description": "Token de proyecto ausente o inválido."},
        404: {"description": "No se encontraron descargas registradas para ese build."},
    },
)
async def get_build_sbom(
    build_id: str,
    context: Annotated[RequestContext, Depends(get_request_context)],
    store: Annotated[ObservedBuildStore, Depends(_get_observed_store)],
) -> Response:
    """Devuelve el SBOM CycloneDX 1.6 observado para ``build_id`` del proyecto autenticado."""
    clean_id = build_id.strip()
    if not clean_id or len(clean_id) > _MAX_BUILD_ID_LENGTH:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"build_id must be between 1 and {_MAX_BUILD_ID_LENGTH} characters",
        )
    artifacts = await store.get_artifacts(context.project, clean_id)
    if artifacts:
        sbom_json = build_observed_sbom(context.project, clean_id, artifacts)
        await _persist_observed_sbom(context.project, clean_id, sbom_json)
        _log.info(
            "builds.sbom.served",
            project=context.project,
            build_id=clean_id,
            packages=len(artifacts),
            source="memory",
        )
        return Response(
            content=sbom_json,
            media_type=CYCLONEDX_MEDIA_TYPE,
            headers={"Cache-Control": "no-store"},
        )

    stored = await _load_stored_sbom(context.project, clean_id)
    if stored is not None:
        _log.info(
            "builds.sbom.served",
            project=context.project,
            build_id=clean_id,
            source="database",
        )
        return JSONResponse(
            content=stored,
            media_type=CYCLONEDX_MEDIA_TYPE,
            headers={"Cache-Control": "no-store"},
        )

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"No observed downloads found for build {clean_id!r}",
    )
