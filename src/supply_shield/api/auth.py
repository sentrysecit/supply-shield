"""Autenticación por proyecto mediante tokens de acceso.

Los tokens se guardan como hash (pbkdf2-hmac-sha256) en un archivo YAML.
Se aceptan por Bearer o por Basic auth, que es como los envían npm (.npmrc)
y pip (pip.conf).  El token nunca se registra en logs.
"""

import asyncio
import base64
import hashlib
import hmac
import secrets
from pathlib import Path
from typing import Annotated, Protocol, Self, runtime_checkable

import structlog
import yaml
from fastapi import Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field, SecretStr

from supply_shield.api.rate_limit import RateLimiter, RateLimitUnavailableError
from supply_shield.core.model_config import FROZEN
from supply_shield.core.request_context import RequestContext
from supply_shield.metrics import record_rejection

_logger = structlog.get_logger(__name__)

_ALGORITHM = "pbkdf2_sha256"
_ITERATIONS = 100_000
_SALT_BYTES = 16
_HASH_BYTES = 32
_HASH_PARTS = 4

PROJECT_TOKEN_PREFIX = "ssp_"  # nosec B105  # noqa: S105 - prefijo público, no un secreto
_KEY_ID_BYTES = 8
# Un token más largo no llega al pbkdf2 (D1-4): hashearlo por proyecto sería un DoS barato.
_MAX_TOKEN_LENGTH = 4096
_SECRET_BYTES = 32
# Verificaciones pbkdf2 simultáneas: acota la CPU que puede gastar un flood de tokens.
_MAX_CONCURRENT_VERIFICATIONS = 4
_MAX_CACHED_TOKENS = 1024


def hash_token(token: str) -> str:
    """Hashea un token con pbkdf2-hmac-sha256 y devuelve la representación almacenable."""
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", token.encode("utf-8"), salt, _ITERATIONS, _HASH_BYTES)
    return f"{_ALGORITHM}${_ITERATIONS}${salt.hex()}${digest.hex()}"


def is_token_hash(stored: str) -> bool:
    """Indica si ``stored`` tiene la forma que produce ``hash_token``."""
    parts = stored.split("$")
    if len(parts) != _HASH_PARTS or parts[0] != _ALGORITHM:
        return False
    _algorithm, iterations, salt_hex, hash_hex = parts
    try:
        return int(iterations) > 0 and bool(bytes.fromhex(salt_hex) and bytes.fromhex(hash_hex))
    except ValueError:
        return False


def verify_token(token: str, stored: str) -> bool:
    """Verifica un token contra su hash almacenado en tiempo constante."""
    try:
        algorithm, iterations_str, salt_hex, hash_hex = stored.split("$")
    except ValueError:
        return False
    if algorithm != _ALGORITHM:
        return False
    try:
        iterations = int(iterations_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", token.encode("utf-8"), salt, iterations, len(expected))
    return hmac.compare_digest(digest, expected)


class IssuedProjectToken(BaseModel):
    """Token de proyecto recién generado, con su identificador público y su hash.

    ``token`` es un ``SecretStr`` para que no aparezca por accidente en un log o en
    un ``repr``: solo se muestra una vez, a quien lo pidió.
    """

    model_config = FROZEN

    token: SecretStr
    key_id: str
    token_hash: str

    @property
    def hint(self) -> str:
        """Parte pública del token, para reconocerlo sin mostrar el secreto."""
        return project_token_hint(self.key_id)


def project_token_hint(key_id: str) -> str:
    """Comienzo visible de un token de proyecto: ``ssp_<key_id>_…``."""
    return f"{PROJECT_TOKEN_PREFIX}{key_id}_…"


def issue_project_token() -> IssuedProjectToken:
    """Genera un token de proyecto ``ssp_<key_id>_<secreto>`` y su hash pbkdf2.

    ``key_id`` (16 caracteres hexadecimales) es público y único: permite encontrar
    el token en la base sin probar el hash contra todos, e identificar un token
    filtrado sin conocer el secreto. El secreto son 256 bits aleatorios. El hash
    cubre el token completo. Calcularlo tarda decenas de milisegundos: en un
    servidor, llámalo desde un hilo aparte.
    """
    key_id = secrets.token_hex(_KEY_ID_BYTES)
    token = f"{PROJECT_TOKEN_PREFIX}{key_id}_{secrets.token_urlsafe(_SECRET_BYTES)}"
    return IssuedProjectToken(token=SecretStr(token), key_id=key_id, token_hash=hash_token(token))


class Project(BaseModel):
    """Un proyecto y el hash de su token de acceso."""

    model_config = FROZEN
    name: str = Field(min_length=1)
    token_hash: str = Field(min_length=1)
    internal_scopes: tuple[str, ...] = ()
    internal_names: tuple[str, ...] = ()


class ProjectsFile(BaseModel):
    """Estructura del archivo YAML de proyectos."""

    model_config = FROZEN
    projects: list[Project] = Field(min_length=1)


@runtime_checkable
class TokenStore(Protocol):
    """Almacén de tokens verificables por proyecto."""

    async def verify(self, token: str) -> str | None:
        """Devuelve el nombre del proyecto si el token es válido, o ``None``."""
        ...


@runtime_checkable
class ProjectCatalog(Protocol):
    """Fuente de los nombres de proyecto que existen."""

    def project_names(self) -> frozenset[str]:
        """Nombres de todos los proyectos configurados."""
        ...


class YamlTokenStore:
    """Almacén de tokens cargado desde un archivo YAML.

    pbkdf2 corre en un hilo y con concurrencia acotada para que un flood de tokens
    inválidos no bloquee el event loop (auditoría D1-4). Los tokens válidos se
    recuerdan por su HMAC con una clave del proceso: no vuelven a pagar el hash y el
    token en claro no queda en memoria. Los inválidos no se recuerdan (serían memoria
    gratis para un atacante). El YAML no cambia mientras corre el proceso, así que la
    caché no puede quedar desfasada.
    """

    def __init__(self, projects: list[Project]) -> None:
        self._projects = projects
        self._cache_key = secrets.token_bytes(_HASH_BYTES)
        self._verified: dict[bytes, str] = {}
        self._verifications = asyncio.Semaphore(_MAX_CONCURRENT_VERIFICATIONS)

    def project_names(self) -> frozenset[str]:
        """Nombres de todos los proyectos del archivo."""
        return frozenset(project.name for project in self._projects)

    @classmethod
    def from_file(cls, path: Path) -> Self:
        """Carga los proyectos desde un archivo YAML."""
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        file = ProjectsFile.model_validate(data)
        return cls(list(file.projects))

    async def verify(self, token: str) -> str | None:
        """Devuelve el nombre del proyecto cuyo token coincide, o ``None``."""
        key = hmac.new(self._cache_key, token.encode("utf-8"), hashlib.sha256).digest()
        if (project := self._verified.get(key)) is not None:
            return project
        async with self._verifications:
            project = await asyncio.to_thread(self._verify_sync, token)
        if project is not None:
            if len(self._verified) >= _MAX_CACHED_TOKENS:
                self._verified.clear()
            self._verified[key] = project
        return project

    def _verify_sync(self, token: str) -> str | None:
        """Prueba ``token`` contra el hash de cada proyecto (CPU: corre en un hilo)."""
        for project in self._projects:
            if verify_token(token, project.token_hash):
                return project.name
        return None


def _extract_token(authorization: str | None) -> str | None:
    """Extrae el token de un header ``Authorization`` (Bearer o Basic).

    Un token de más de ``_MAX_TOKEN_LENGTH`` caracteres o con espacios no es válido.
    """
    # Basic codifica en base64 (4/3 del tamaño): este tope cubre ambos esquemas.
    if not authorization or len(authorization) > 2 * _MAX_TOKEN_LENGTH:
        return None
    scheme, _, value = authorization.partition(" ")
    scheme_lower = scheme.lower()
    if not value or scheme_lower not in ("bearer", "basic"):
        return None
    if scheme_lower == "bearer":
        token = value.strip()
    else:
        try:
            decoded = base64.b64decode(value, validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
        _username, separator, password = decoded.partition(":")
        token = (password if separator else decoded).strip()
    if not token or len(token) > _MAX_TOKEN_LENGTH or len(token.split()) != 1:
        return None
    return token


def get_token_store(request: Request) -> TokenStore:
    """Dependencia que devuelve el almacén de tokens desde el estado de la app."""
    store: object = getattr(request.app.state, "token_store", None)
    if not isinstance(store, TokenStore):
        msg = "Token store not initialized"
        raise RuntimeError(msg)
    return store


async def get_request_context(
    request: Request,
    store: Annotated[TokenStore, Depends(get_token_store)],
    authorization: Annotated[str | None, Header()] = None,
    x_build_id: Annotated[str | None, Header(alias="X-Build-Id")] = None,
) -> RequestContext:
    """Construye el contexto de la petición a partir del token de proyecto.

    Con el proyecto ya verificado se aplica el rate limit (si la app tiene uno), antes
    de la lógica de la ruta: una petición que luego dé 400 también gasta cuota.
    """
    # Dos ``Authorization`` son ambiguos: cada capa podría leer uno distinto.
    duplicated = len(request.headers.getlist("authorization")) > 1
    token = None if duplicated else _extract_token(authorization)
    if token is None:
        _logger.info("auth.missing_token")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication token",
            headers={"WWW-Authenticate": "Bearer, Basic"},
        )
    project = await store.verify(token)
    if project is None:
        _logger.info("auth.invalid_token")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token",
            headers={"WWW-Authenticate": "Bearer, Basic"},
        )
    await _enforce_rate_limit(request, project)
    user_agent = request.headers.get("user-agent")
    _logger.info("auth.authenticated", project=project)
    return RequestContext(
        project=project,
        build_id=x_build_id,
        client=user_agent,
    )


async def _enforce_rate_limit(request: Request, project: str) -> None:
    """Cuenta la petición del proyecto; 429 con ``Retry-After`` si pasó el límite."""
    limiter: object = getattr(request.app.state, "rate_limiter", None)
    if not isinstance(limiter, RateLimiter):
        return
    try:
        retry_after = await limiter.check(project)
    except RateLimitUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="rate limiter unavailable",
        ) from error
    if retry_after is not None:
        record_rejection("rate_limited", project=project)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
