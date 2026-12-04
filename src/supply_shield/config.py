"""Ajustes de la aplicación, cargados desde variables de entorno ``SUPPLY_SHIELD_*``."""

from functools import lru_cache
from pathlib import Path
from typing import Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Tiempo máximo de cada detector al evaluar un paquete. El escaneo lo usa
# cuando quien llama no pasa otro valor.
DEFAULT_ANALYZER_TIMEOUT_SECONDS = 15.0
_MAX_TIMEOUT_SECONDS = 3600


class Settings(BaseSettings):
    """Configuración de ejecución: única fuente de cada valor ajustable."""

    model_config = SettingsConfigDict(
        env_prefix="SUPPLY_SHIELD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    # In-memory cache. Findings live longer than metadata or decisions because
    # advisory data changes on the order of hours, not minutes.
    cache_max_entries: int = Field(default=1024, ge=1)
    cache_metadata_ttl_seconds: int = Field(default=300, ge=1)
    cache_findings_ttl_seconds: int = Field(default=21_600, ge=1)
    cache_decisions_ttl_seconds: int = Field(default=300, ge=1)

    # Project authentication: YAML file with project names and hashed tokens.
    projects_file: Path = Field(default=Path("config/projects.yaml"))

    # Política de bloqueo (D4-3). Si el archivo no existe se usa la política de
    # fábrica; si existe pero es inválido, la aplicación no arranca.
    policy_file: Path = Field(default=Path("config/policy.yaml"))

    # Detector de typosquatting (D4-4). Sin las listas o con un archivo inválido, la
    # aplicación no arranca. Los umbrales traducen el puntaje 0-1 a una severidad.
    popular_packages_dir: Path = Field(default=Path("data/popular"))
    typosquatting_allowlist_file: Path = Field(default=Path("data/typosquatting/allowlist.yaml"))
    typosquatting_report_threshold: float = Field(default=0.60, ge=0, le=1)
    typosquatting_medium_threshold: float = Field(default=0.70, ge=0, le=1)
    typosquatting_high_threshold: float = Field(default=0.85, ge=0, le=1)
    typosquatting_critical_threshold: float = Field(default=0.95, ge=0, le=1)

    # Cliente del registro upstream (D1-1). La allowlist de hosts es la frontera SSRF:
    # toda petición saliente debe apuntar a uno de estos hosts. Se override por env
    # como un array JSON, p. ej. SUPPLY_SHIELD_UPSTREAM_HOSTS='["registry.npmjs.org"]'.
    upstream_hosts: tuple[str, ...] = (
        "registry.npmjs.org",
        "pypi.org",
        "files.pythonhosted.org",
    )
    upstream_max_response_bytes: int = Field(default=536_870_912, ge=1)  # 512 MiB
    # Límite propio para las wheels y sdists de PyPI, que se reenvían en streaming
    # sin cargarse en memoria: las de torch o CUDA pasan de 512 MiB.
    pypi_max_artifact_bytes: int = Field(default=4_294_967_296, ge=1)  # 4 GiB
    upstream_connect_timeout_seconds: float = Field(
        default=10.0, gt=0, le=_MAX_TIMEOUT_SECONDS, allow_inf_nan=False
    )
    upstream_read_timeout_seconds: float = Field(
        default=30.0, gt=0, le=_MAX_TIMEOUT_SECONDS, allow_inf_nan=False
    )
    upstream_max_retries: int = Field(default=3, ge=0)
    upstream_backoff_factor: float = Field(default=0.5, gt=0)
    upstream_max_connections: int = Field(default=100, ge=1)

    # URL base del proxy (D1-2). Solo esquema, host y puerto, sin prefijo de
    # ecosistema; cada adaptador le añade su propio prefijo (p. ej. "/npm/") al
    # reescribir las URLs de descarga. La barra final se quita. Ver ADR 0013.
    proxy_base_url: str = "http://localhost:8000"
    # URLs base de los registros upstream. Por defecto apuntan a los registros
    # públicos oficiales; se sobreescriben en entornos locales (p. ej. Verdaccio
    # y pypiserver en E2E). Cada host debe figurar además en ``upstream_hosts``.
    npm_registry_url: str = "https://registry.npmjs.org"
    pypi_registry_url: str = "https://pypi.org"
    pypi_files_base_url: str = "https://files.pythonhosted.org"
    osv_base_url: str = "https://api.osv.dev"
    osv_timeout_seconds: float = Field(
        default=10.0, gt=0, le=_MAX_TIMEOUT_SECONDS, allow_inf_nan=False
    )
    osv_max_retries: int = Field(default=2, ge=0)
    osv_backoff_factor: float = Field(default=0.5, gt=0)
    osv_max_concurrency: int = Field(default=8, ge=1)
    # Tiempo máximo de cada detector en una evaluación. Es independiente del
    # timeout de OSV: si un detector se cuelga, los demás siguen.
    analyzer_timeout_seconds: float = Field(
        default=DEFAULT_ANALYZER_TIMEOUT_SECONDS, gt=0, le=_MAX_TIMEOUT_SECONDS, allow_inf_nan=False
    )

    # Protección del proxy (D1-4, ADR 0017). Todos los límites rechazan inf/nan y
    # tienen tope superior: un valor absurdo apagaría el límite sin avisar.
    max_request_bytes: int = Field(default=10_485_760, ge=1, le=1_073_741_824)  # 10 MiB
    request_timeout_seconds: float = Field(
        default=60.0, gt=0, le=_MAX_TIMEOUT_SECONDS, allow_inf_nan=False
    )
    # Duración máxima de una descarga upstream entera (el timeout de lectura es por chunk);
    # también acota cuánto dura cualquier respuesta ya empezada.
    download_max_seconds: float = Field(default=3600.0, gt=0, le=86_400, allow_inf_nan=False)
    # Tiempo máximo que puede tardar el cliente en aceptar cada trozo de la respuesta:
    # un cliente que deja de leer no retiene la conexión upstream.
    response_write_timeout_seconds: float = Field(
        default=30.0, gt=0, le=_MAX_TIMEOUT_SECONDS, allow_inf_nan=False
    )
    # Peticiones por minuto y proyecto. Debe admitir un ``npm ci`` con miles de paquetes.
    rate_limit_per_minute: int = Field(default=10_000, ge=1, le=1_000_000)
    rate_limit_fail_open: bool = True
    # Si el almacén del rate limit no responde en este tiempo, se aplica ``fail_open``.
    rate_limit_store_timeout_seconds: float = Field(
        default=0.25, gt=0, le=_MAX_TIMEOUT_SECONDS, allow_inf_nan=False
    )
    # ``memory`` limita por proceso; con varias réplicas usa ``redis``.
    rate_limit_backend: Literal["memory", "redis"] = "memory"
    # /docs, /redoc y /openapi.json solo se montan si se pide (cerrados en producción).
    expose_docs: bool = False

    # Heuristic risk rules. Thresholds live here so they can be changed without
    # touching the rule implementations.
    heuristics_cooldown_days: int = Field(default=30, ge=1)
    heuristics_new_package_days: int = Field(default=90, ge=1)
    heuristics_new_package_max_versions: int = Field(default=5, ge=1)

    # API de administración (D4-5). El token se guarda como hash pbkdf2 (igual que los
    # de proyecto, ver ``supply_shield.api.auth.hash_token``); sin hash, la API responde
    # 503 y no se cargan excepciones de la base. Una excepción no puede durar más de
    # ``admin_exception_max_days`` días, y cada proceso relee las excepciones de la
    # base cada ``policy_exceptions_refresh_seconds`` segundos para ver las que
    # crearon o revocaron otras réplicas.
    admin_token_hash: SecretStr | None = None
    admin_exception_max_days: int = Field(default=90, ge=1, le=365)
    policy_exceptions_refresh_seconds: int = Field(default=30, ge=1)

    # Base de datos PostgreSQL y Redis.
    database_url: str = Field(
        default="postgresql+asyncpg://supply_shield:supply_shield@localhost:5432/supply_shield"
    )
    redis_url: str = Field(default="redis://localhost:6379/0")

    # Directorio para almacenamiento de artefactos direccionado por hash.
    artifacts_dir: str = Field(default=".artifacts")

    # SBOM observado por build (D2-4): máximo de builds retenidos en memoria
    # (política LRU por pareja proyecto/build).
    observed_builds_max_entries: int = Field(default=1024, ge=1)

    # Caché de artefactos en disco (D5-7). Activada, una descarga ya verificada
    # no se vuelve a bajar; desactivada por defecto.
    artifact_cache_enabled: bool = False
    # Bytes totales que puede ocupar la caché de disco; sin evicción: al llegar
    # al tope, los nuevos artefactos simplemente no se cachean. Por defecto, 2 GiB.
    artifacts_max_bytes: int = Field(default=2 * 1024**3, ge=1)

    # Backend de la caché de decisiones: "memory" limita cada proceso, "redis"
    # la comparte entre réplicas usando SUPPLY_SHIELD_REDIS_URL.
    cache_backend: Literal["memory", "redis"] = "memory"
    # Socket y connect timeout, en segundos, del cliente de Redis de caché.
    cache_redis_timeout_seconds: float = Field(
        default=0.25, gt=0, le=_MAX_TIMEOUT_SECONDS, allow_inf_nan=False
    )


    @field_validator(
        "proxy_base_url",
        "npm_registry_url",
        "pypi_registry_url",
        "pypi_files_base_url",
    )
    @classmethod
    def _normalize_origin_url(cls, value: str, info: ValidationInfo) -> str:
        """Exige una URL HTTP(S) absoluta, sin credenciales, query ni fragmento.

        Se quita la barra final: las URLs construidas a partir de estos valores se
        arman como ``{base}/...`` y una doble barra no coincidiría con las rutas.
        """
        field_name = info.field_name or "url"
        candidate = value.strip()
        parts = urlsplit(candidate)
        try:
            port = parts.port
        except ValueError as error:
            msg = f"{field_name} has an invalid port"
            raise ValueError(msg) from error
        if parts.scheme not in {"http", "https"} or not parts.hostname or port == 0:
            msg = f"{field_name} must be an absolute http(s) URL, e.g. http://proxy:8000"
            raise ValueError(msg)
        if parts.username or parts.password or parts.query or parts.fragment:
            msg = f"{field_name} must not include credentials, a query or a fragment"
            raise ValueError(msg)
        return candidate.rstrip("/")

    @model_validator(mode="after")
    def _typosquatting_thresholds_ascend(self) -> Self:
        thresholds = (
            self.typosquatting_report_threshold,
            self.typosquatting_medium_threshold,
            self.typosquatting_high_threshold,
            self.typosquatting_critical_threshold,
        )
        if list(thresholds) != sorted(thresholds):
            msg = "typosquatting thresholds must satisfy report <= medium <= high <= critical"
            raise ValueError(msg)
        return self

    @field_validator("redis_url")
    @classmethod
    def _require_redis_scheme(cls, value: str) -> str:
        """Exige una URL ``redis://``, ``rediss://`` (TLS) o ``unix://`` con destino."""
        parts = urlsplit(value.strip())
        if parts.scheme not in {"redis", "rediss", "unix"} or not (parts.hostname or parts.path):
            msg = "redis_url must be a redis://, rediss:// or unix:// URL"
            raise ValueError(msg)
        return value.strip()

    @model_validator(mode="after")
    def _production_redis_is_protected(self) -> Self:
        """En producción, el Redis compartido va con TLS y contraseña.

        Aplica al almacén del rate limit y a la caché de decisiones cuando su
        backend es redis; sin ellas, cualquiera en la red podría leer o borrar
        contadores y decisiones, y saltarse los límites.
        """
        if self.environment != "production":
            return self
        if self.rate_limit_backend != "redis" and self.cache_backend != "redis":
            return self
        parts = urlsplit(self.redis_url)
        if parts.scheme != "rediss" or not parts.password:
            msg = "in production redis_url must use rediss:// and include a password"
            raise ValueError(msg)
        return self


@lru_cache
def get_settings() -> Settings:
    """Devuelve la instancia de ajustes de todo el proceso."""
    return Settings()
