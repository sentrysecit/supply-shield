"""Fábrica de la aplicación del servicio Supply-Shield."""

import asyncio
import contextlib
import hashlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import redis.asyncio as redis
import structlog
from fastapi import FastAPI

from supply_shield import __version__
from supply_shield.analyzers.dependency_confusion import DependencyConfusionAnalyzer
from supply_shield.analyzers.typosquatting import SeverityThresholds, TyposquattingAnalyzer
from supply_shield.analyzers.vulnerabilities import build_osv_analyzers
from supply_shield.analyzers.vulnerabilities.client import build_osv_http_client
from supply_shield.api import admin, auth, builds, health, scan
from supply_shield.api.admin.sync import refresh_loop, safe_refresh
from supply_shield.api.limits import RequestLimitsMiddleware
from supply_shield.api.metrics import router as metrics_router
from supply_shield.api.rate_limit import (
    CounterStore,
    MemoryCounterStore,
    RateLimiter,
    RedisCounterStore,
)
from supply_shield.api.request_id import RequestIdMiddleware
from supply_shield.api.security_headers import SecurityHeadersMiddleware
from supply_shield.cache import MemoryCache
from supply_shield.cache.artifacts import ArtifactStore
from supply_shield.cache.observed import ObservedCache
from supply_shield.cache.redis import RedisCache
from supply_shield.config import Settings, get_settings
from supply_shield.core.evaluator import EvaluationGate
from supply_shield.db import get_session_factory, init_engine
from supply_shield.db.project_tokens import ProjectTokenRepository, SqlProjectTokenRepository
from supply_shield.db.repository import AdminRepository, SqlAdminRepository
from supply_shield.logging import configure_logging
from supply_shield.policy import PolicyHolder, default_source, read_policy_file
from supply_shield.policy.models import Policy
from supply_shield.proxy.npm import routes as npm_routes
from supply_shield.proxy.pypi import PyPIRegistry
from supply_shield.proxy.pypi import router as pypi_router
from supply_shield.proxy.upstream import build_upstream_client
from supply_shield.sbom.observed import InMemoryObservedBuildStore

_logger = structlog.get_logger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construye la aplicación FastAPI y registra sus routers."""
    settings = settings or get_settings()
    configure_logging(settings)

    # /docs, /redoc y /openapi.json solo con SUPPLY_SHIELD_EXPOSE_DOCS (ADR 0017).
    docs = settings.expose_docs
    app = FastAPI(
        title="Supply-Shield",
        version=__version__,
        lifespan=_lifespan,
        docs_url="/docs" if docs else None,
        redoc_url="/redoc" if docs else None,
        openapi_url="/openapi.json" if docs else None,
        # Starlette construiría el Location con el Host del cliente (redirección abierta).
        redirect_slashes=False,
    )
    app.include_router(health.router)
    app.include_router(metrics_router)
    app.include_router(npm_routes.router)
    app.include_router(admin.router)
    app.include_router(pypi_router)
    app.include_router(scan.router)
    app.include_router(builds.router)
    _init_token_store(app, settings)
    _init_upstream_client(app, settings)
    _init_policy(app, settings)
    _init_admin(app, settings)
    _init_typosquatting(app, settings)
    _init_pypi(app, settings)
    _init_analyzers(app, settings)
    app.state.observed_builds = InMemoryObservedBuildStore(
        max_builds=settings.observed_builds_max_entries
    )
    _init_rate_limiter(app, settings)
    # El último añadido es el más externo: encabezados → id de petición → límites.
    app.add_middleware(
        RequestLimitsMiddleware,
        max_request_bytes=settings.max_request_bytes,
        timeout_seconds=settings.request_timeout_seconds,
        write_timeout_seconds=settings.response_write_timeout_seconds,
        response_max_seconds=settings.download_max_seconds,
    )
    app.add_middleware(RequestIdMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    return app


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Carga las excepciones de la base al arrancar y las refresca mientras corre.

    Si la base no responde al arrancar, el servicio arranca igual con la política
    del archivo: sin esas excepciones la política solo es más estricta. Al apagarse
    cierra el cliente upstream compartido.
    """
    holder: PolicyHolder = app.state.policy_holder
    repository: AdminRepository | None = app.state.admin_repository
    config: admin.AdminConfig = app.state.admin_config
    task: asyncio.Task[None] | None = None
    if repository is not None:
        await safe_refresh(holder, repository, app=app)
        task = asyncio.create_task(
            refresh_loop(holder, repository, interval_seconds=config.refresh_seconds, app=app),
            name="policy-exceptions-refresh",
        )
    try:
        yield
    finally:
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        upstream_client: httpx.AsyncClient | None = getattr(app.state, "upstream_client", None)
        if upstream_client is not None:
            await upstream_client.aclose()
        osv_http: httpx.AsyncClient | None = getattr(app.state, "osv_http", None)
        if osv_http is not None:
            await osv_http.aclose()
        rate_limit_redis: redis.Redis | None = getattr(app.state, "rate_limit_redis", None)
        if rate_limit_redis is not None:
            await rate_limit_redis.aclose()
        decision_cache: ObservedCache | None = getattr(app.state, "decision_cache", None)
        if decision_cache is not None:
            await decision_cache.close()


def _file_digest(path: Path | str) -> str:
    """SHA256 de un archivo, o ``missing`` si no existe (sin lanzar excepción)."""
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:16]
    except (FileNotFoundError, OSError):
        return "missing"


def _dir_digest(path: Path | str) -> str:
    """SHA256 de todos los archivos de un directorio, ordenados por ruta relativa.

    Directorio ausente -> ``missing``. Nunca lanza excepción.
    """
    root = Path(path)
    if not root.is_dir():
        return "missing"
    h = hashlib.sha256()
    for file in sorted(p for p in root.rglob("*") if p.is_file()):
        try:
            rel = file.relative_to(root)
            h.update(str(rel).encode())
            h.update(file.read_bytes())
        except OSError:
            continue
    return h.hexdigest()[:16]


def _analyzer_identity(settings: Settings) -> str:
    """Identidad determinista de todo lo que mueve un hallazgo de analizador.

    Se calcula una vez al arranque (no por petición) y agrupa umbrales de
    typosquatting, dias de cooldown y de paquete nuevo, version maxima de
    paquete nuevo, lista de proyectos, lista de paquetes populares y
    allowlist de typosquatting.
    """
    thresholds = (
        settings.typosquatting_report_threshold,
        settings.typosquatting_medium_threshold,
        settings.typosquatting_high_threshold,
        settings.typosquatting_critical_threshold,
    )
    parts = [
        f"cooldown_days={settings.heuristics_cooldown_days}",
        f"new_package_days={settings.heuristics_new_package_days}",
        f"new_package_max_versions={settings.heuristics_new_package_max_versions}",
        f"typosquatting_thresholds={thresholds}",
        f"projects={_file_digest(settings.projects_file)}",
        f"popular={_dir_digest(settings.popular_packages_dir)}",
        f"allowlist={_file_digest(settings.typosquatting_allowlist_file)}",
    ]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def _init_analyzers(app: FastAPI, settings: Settings) -> None:
    """Registra los analizadores del escaneo de lockfiles.

    Typosquatting y los dos detectores de OSV. Dependency confusion se decide
    en el proxy al resolver (nombre interno pedido al registro público); un
    lockfile ya resolvió sus URLs y marcarlo ahí sería falso positivo (ADR 0011).
    Las heurísticas necesitan la metadata del registro, que este escaneo no baja.
    """
    osv_http = build_osv_http_client(settings)
    app.state.osv_http = osv_http
    vulnerability, malware = build_osv_analyzers(osv_http, settings)
    app.state.osv_client = vulnerability.client
    app.state.analyzers = (app.state.typosquatting_analyzer, vulnerability, malware)
    app.state.dependency_confusion = DependencyConfusionAnalyzer(settings.projects_file)
    if settings.cache_backend == "redis":
        decision_cache = ObservedCache(RedisCache.from_settings(settings))
    else:
        decision_cache = ObservedCache(MemoryCache.from_settings(settings))
    app.state.decision_cache = decision_cache
    app.state.artifact_store = ArtifactStore(settings) if settings.artifact_cache_enabled else None
    app.state.evaluation_gate = EvaluationGate()
    app.state.analyzer_timeout_seconds = settings.analyzer_timeout_seconds
    app.state.analyzer_identity = _analyzer_identity(settings)


def _init_rate_limiter(app: FastAPI, settings: Settings) -> None:
    """Crea el rate limit por proyecto (ADR 0017); ``get_request_context`` lo aplica.

    Con ``memory`` el límite es por proceso; con ``redis`` se comparte entre réplicas.
    Crear el cliente Redis no abre conexión: si falla o no responde a tiempo, decide
    ``fail_open``.
    """
    store: CounterStore
    if settings.rate_limit_backend == "redis":
        timeout = settings.rate_limit_store_timeout_seconds
        client = redis.Redis.from_url(
            settings.redis_url, socket_timeout=timeout, socket_connect_timeout=timeout
        )
        app.state.rate_limit_redis = client
        store = RedisCounterStore(client)
    else:
        store = MemoryCounterStore()
    app.state.rate_limiter = RateLimiter(
        store,
        limit=settings.rate_limit_per_minute,
        fail_open=settings.rate_limit_fail_open,
        timeout_seconds=settings.rate_limit_store_timeout_seconds,
    )


def _init_pypi(app: FastAPI, settings: Settings) -> None:
    """Construye el espejo de PyPI sobre el cliente upstream compartido (ADR 0005)."""
    app.state.pypi_registry = PyPIRegistry(app.state.upstream_client, settings)


def _init_typosquatting(app: FastAPI, settings: Settings) -> None:
    """Carga las listas de paquetes populares y construye el detector de typosquatting.

    Si falta una lista o un archivo es inválido, el error detiene el arranque:
    sin listas el detector no protege nada y no debe fallar en silencio.
    """
    thresholds = SeverityThresholds(
        report=settings.typosquatting_report_threshold,
        medium=settings.typosquatting_medium_threshold,
        high=settings.typosquatting_high_threshold,
        critical=settings.typosquatting_critical_threshold,
    )
    analyzer = TyposquattingAnalyzer.from_files(
        settings.popular_packages_dir,
        settings.typosquatting_allowlist_file,
        thresholds=thresholds,
    )
    for ecosystem, index in analyzer.indexes.items():
        _logger.info(
            "typosquatting.loaded",
            ecosystem=ecosystem.value,
            packages=len(index),
            allowed=len(analyzer.allowlist.entries(ecosystem)),
            generated_at=index.popular.generated_at.isoformat(),
        )
    app.state.typosquatting_analyzer = analyzer


def _init_policy(app: FastAPI, settings: Settings) -> None:
    """Carga la política configurada; sin archivo, usa la de fábrica.

    Una política inválida lanza ``PolicyLoadError`` y detiene el arranque: es
    preferible no servir paquetes a servirlos con reglas que nadie escribió. La
    política queda en ``app.state.policy_holder``, que la API de administración
    puede recargar sin reiniciar.
    """
    try:
        policy, source = read_policy_file(settings.policy_file)
    except FileNotFoundError:
        _logger.warning("policy.file_missing", path=str(settings.policy_file))
        policy, source = Policy(), default_source(settings.policy_file)
    _logger.info(
        "policy.loaded",
        projects=len(policy.projects),
        exceptions=len(policy.exceptions),
        sha256=source.sha256,
    )
    app.state.policy_holder = PolicyHolder(policy, source)


def _init_admin(app: FastAPI, settings: Settings) -> None:
    """Prepara la API de administración.

    Sin ``SUPPLY_SHIELD_ADMIN_TOKEN_HASH`` la API queda deshabilitada (503) y no se
    abre la base. Un hash con un formato que ``hash_token`` no produce detiene el
    arranque: es casi seguro que se pegó el token en claro en lugar de su hash.
    """
    secret = settings.admin_token_hash
    token_hash = secret if secret is not None and secret.get_secret_value() else None
    if token_hash is not None and not auth.is_token_hash(token_hash.get_secret_value()):
        msg = (
            "SUPPLY_SHIELD_ADMIN_TOKEN_HASH must be a hash produced by "
            "supply_shield.api.auth.hash_token, not the token itself"
        )
        raise ValueError(msg)
    app.state.admin_config = admin.AdminConfig(
        token_hash=token_hash,
        exception_max_days=settings.admin_exception_max_days,
        policy_file=settings.policy_file,
        refresh_seconds=settings.policy_exceptions_refresh_seconds,
    )
    repository: AdminRepository | None = None
    project_tokens: ProjectTokenRepository | None = None
    if token_hash is None:
        _logger.warning("admin.disabled", reason="SUPPLY_SHIELD_ADMIN_TOKEN_HASH not set")
    else:
        init_engine(settings)
        repository = SqlAdminRepository(get_session_factory())
        project_tokens = SqlProjectTokenRepository(get_session_factory())
        _logger.info("admin.enabled")
    app.state.admin_repository = repository
    app.state.project_token_repository = project_tokens


def _init_upstream_client(app: FastAPI, settings: Settings) -> None:
    """Crea el cliente upstream único de la app (ADR 0005); el ``lifespan`` lo cierra.

    Compartirlo hace que el pool de conexiones y el límite de
    ``SUPPLY_SHIELD_UPSTREAM_MAX_CONNECTIONS`` valgan para todas las peticiones.
    """
    app.state.upstream_client = build_upstream_client(settings)


def _init_token_store(app: FastAPI, settings: Settings) -> None:
    """Carga el almacén de tokens desde el YAML configurado; vacío si no existe."""
    try:
        store = auth.YamlTokenStore.from_file(settings.projects_file)
    except FileNotFoundError:
        store = auth.YamlTokenStore([])
    app.state.token_store = store
